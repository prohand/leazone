package dnssrv

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// The lookup tool never uses the slots of the client it stands for.
func TestLookupToolSlots(t *testing.T) {
	e := New(quiet, 0)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, slowNames{}))}, dnsconf.DefaultSettings())
	client := netip.MustParseAddr("192.168.1.5")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan LookupResult)
	const n = maxToolLookups + 5
	for i := range n {
		go func() { done <- e.Lookup(ctx, fmt.Sprintf("slow%d.example", i), dns.TypeA, client) }()
	}
	for range n - maxToolLookups { // refused at once
		<-done
	}
	e.clientMu.Lock()
	held := len(e.perCli)
	e.clientMu.Unlock()
	if held != 0 || len(e.inflight) != 0 || len(e.lookups) != maxToolLookups {
		t.Errorf("slots: %d clients, %d queries, %d lookups", held, len(e.inflight), len(e.lookups))
	}
	if m := ask(t, e, "www.example", dns.TypeA, client.String()); m.Rcode != dns.RcodeSuccess {
		t.Errorf("client refused: %v", m)
	}
	cancel()
	for range maxToolLookups {
		<-done
	}
}

// One user only has a few lookups at once, those it gave up included; the
// others still have theirs.
func TestLookupToolPerUser(t *testing.T) {
	e := New(quiet, 0)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, slowNames{}))}, dnsconf.DefaultSettings())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	for i := range maxToolLookupsUser + 3 {
		go func() {
			_, err := e.LookupAs(ctx, "bob", fmt.Sprintf("slow%d.example", i), dns.TypeA, netip.Addr{})
			done <- err
		}()
	}
	for range 3 { // refused at once
		if err := <-done; err != ErrUserLookups {
			t.Errorf("over the limit: %v", err)
		}
	}
	other := func() error {
		_, err := e.LookupAs(context.Background(), "alice", "www.example", dns.TypeA, netip.Addr{})
		return err
	}
	if err := other(); err != nil {
		t.Errorf("another user refused: %v", err)
	}
	if r, err := e.LookupAs(ctx, "bob", "www.example", dns.TypeA, netip.Addr{}); err != nil || r.Source != SourceCache {
		t.Errorf("answer of the cache: %v %+v", err, r)
	}
	// The request goes away, the resolution goes on: it still counts.
	cancel()
	for range maxToolLookupsUser {
		if err := <-done; err != nil {
			t.Errorf("lookup given up: %v", err)
		}
	}
	if _, err := e.LookupAs(context.Background(), "bob", "new.example", dns.TypeA, netip.Addr{}); err != ErrUserLookups {
		t.Errorf("lookups given up not counted: %v", err)
	}
	for i := 0; ; i++ {
		_, err := e.LookupAs(context.Background(), "bob", "new.example", dns.TypeA, netip.Addr{})
		if err == nil {
			break
		}
		if i > 200 {
			t.Fatalf("slots not given back: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(e.perUser) != 0 || len(e.lookups) != 0 {
		t.Errorf("slots kept: %v, %d", e.perUser, len(e.lookups))
	}
	// All of them taken, by nobody in particular.
	for range maxToolLookups {
		e.lookups <- struct{}{}
	}
	if _, err := e.LookupAs(context.Background(), "alice", "other.example", dns.TypeA, netip.Addr{}); err != ErrLookups {
		t.Errorf("no slot left: %v", err)
	}
}

// The addresses of one IPv6 network cannot take every slot, and the last ones
// are for the clients with few queries.
func TestRecursionSlotsShared(t *testing.T) {
	e := New(quiet, 0)
	v6 := func(net, host int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("fd00:0:0:%x::%x", net, host)) }
	var free []func()
	taken := 0
	for i := range 20 * maxInflightClient {
		if f, ok := e.acquireRecursion(v6(1, i/maxInflightClient+1)); ok {
			free = append(free, f)
			taken++
		}
	}
	if taken != maxInflightNet {
		t.Fatalf("one /64 took %d slots", taken)
	}
	for i := range maxInflight {
		if f, ok := e.acquireRecursion(netip.AddrFrom4([4]byte{10, 0, 0, byte(i / maxInflightClient)})); ok {
			free = append(free, f)
		}
	}
	if len(e.inflight) >= maxInflight {
		t.Fatal("no slot left for the others")
	}
	if f, ok := e.acquireRecursion(netip.MustParseAddr("192.168.1.2")); !ok {
		t.Fatal("client with no query waiting refused")
	} else {
		free = append(free, f)
	}
	for _, f := range free {
		f()
	}
	if len(e.perCli) != 0 || len(e.perNet) != 0 || len(e.inflight) != 0 {
		t.Fatalf("slots kept: %d, %d, %d", len(e.perCli), len(e.perNet), len(e.inflight))
	}
}

// A refresh left running behind an expired answer counts for its client.
func TestStaleRefreshCounted(t *testing.T) {
	e, up, advance := staleEngine(t, dnsconf.DefaultSettings())
	const n = 5
	for i := range n {
		askDO(e, fmt.Sprintf("n%d.example", i), dns.TypeA)
	}
	advance(400 * time.Second)
	up.mode.Store("drop")
	client := netip.MustParseAddr("192.168.1.2")
	ctx := context.WithValue(context.Background(), recursionSlotKey{}, &recursionSlot{client: client})
	ctx = context.WithValue(ctx, staleTimerKey{}, time.Now()) // already waited
	for i := range n {
		_, _, src, err := e.forward(ctx, dns.Question{Name: fmt.Sprintf("n%d.example.", i), Qtype: dns.TypeA, Qclass: dns.ClassINET}, true, false)
		if src != SourceStale || err != nil {
			t.Fatalf("%s %v", src, err)
		}
	}
	e.clientMu.Lock()
	c := e.perCli[client]
	e.clientMu.Unlock()
	if c != n+1 { // the query and what it left
		t.Fatalf("%d resolutions counted, want %d", c, n+1)
	}
	for i := 0; ; i++ {
		e.clientMu.Lock()
		c = e.perCli[client]
		e.clientMu.Unlock()
		if c == 1 {
			break
		}
		if i > 200 {
			t.Fatalf("%d resolutions still counted", c)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Answers that cost much more to keep than their size on the wire are not.
func TestCacheRefusesHugeAnswers(t *testing.T) {
	c := newCache()
	c.configure(10000, 0, 86400, 900, 0)
	q := dns.Question{Name: "a.example.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET}
	m := new(dns.Msg)
	m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: make([]string, 60000)}}
	c.set(q, false, false, m)
	if c.len() != 0 || memSize(m) < 60000*16 {
		t.Fatalf("%d entries, %d bytes", c.len(), memSize(m))
	}
	q.Qtype = dns.TypeA
	many := func(n int) *dns.Msg {
		m := new(dns.Msg)
		for i := range n {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(10, 0, byte(i>>8), byte(i)).To4()})
		}
		return m
	}
	c.set(q, false, false, many(4000))
	if c.len() != 0 {
		t.Fatal("answer of 4000 records kept")
	}
	c.set(q, false, false, many(300))
	if m := cached(c, q, false, false); m == nil || len(m.Answer) != 300 {
		t.Fatal("answer of 300 records not kept")
	}
}

// The text of a record with a huge list is not made for the query log.
func TestQueryLogHugeRecord(t *testing.T) {
	types := make([]uint16, 65536)
	for i := range types {
		types[i] = uint16(i)
	}
	rr := &dns.NSEC{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET}, NextDomain: "b.example.", TypeBitMap: types}
	start := time.Now()
	if s := shortValue(rr) + recordText(rr); len(s) > 300 || time.Since(start) > time.Second {
		t.Fatalf("%d characters in %s", len(s), time.Since(start))
	}
	if s := shortValue(mustRR(t, "a.example. 60 IN A 192.0.2.1")); s != "192.0.2.1" {
		t.Fatalf("value %q", s)
	}
}

// countingBlocker counts the names looked up in the lists.
type countingBlocker struct {
	nameBlocker
	n *int
}

func (b countingBlocker) Filter(name string, c, l netip.Addr, count bool) (bool, bool) {
	*b.n++
	return b.nameBlocker.Filter(name, c, l, count)
}

func TestCNAMECloakingBounded(t *testing.T) {
	links := 0
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for i := range links {
			m.Answer = append(m.Answer, mustRR(t, fmt.Sprintf("c%d.example. 60 IN CNAME c%d.example.", i, i+1)))
		}
		_ = w.WriteMsg(m)
	})
	n := 0
	e := New(quiet, 0)
	e.SetBlocker(countingBlocker{"tracker.example.", &n})
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "tcp", "127.0.0.1", startUDPTCP(t, h))}, dnsconf.DefaultSettings())
	links = 10
	if m := ask(t, e, "c0.example", dns.TypeA, "192.168.1.2"); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 10 {
		t.Fatalf("chain of 10: %v", m)
	}
	e.FlushCache("")
	links, n = 400, 0
	if m := ask(t, e, "c0.example", dns.TypeA, "192.168.1.2"); m.Rcode != dns.RcodeServerFailure || n > maxFilteredCNAMEs+1 {
		t.Fatalf("%d names looked up: %v", n, m.Rcode)
	}
}

// Over TCP, an answer that fits once compressed is given, and one that never
// fits fails at once.
func TestHugeAnswerOverTCP(t *testing.T) {
	e := New(quiet, 0)
	z, r := testZones()
	name := strings.Repeat("n", 60)
	for i := range 700 {
		r["z1"] = append(r["z1"], &dnsconf.Record{Name: name, Type: "MX", Data: dnsconf.RecordData{Preference: uint16(i), Exchange: name + ".maison.lan."}})
	}
	for i := range 20 {
		r["z1"] = append(r["z1"], &dnsconf.Record{Name: "big", Type: "TXT", Data: dnsconf.RecordData{Text: strings.Repeat("x", 3900) + strconv.Itoa(i)}})
	}
	e.Load(z, r, nil, dnsconf.DefaultSettings())
	c := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	for _, q := range []struct {
		name         string
		qtype        uint16
		rcode, count int
	}{{name, dns.TypeMX, dns.RcodeSuccess, 700}, {"big", dns.TypeTXT, dns.RcodeServerFailure, 0}} {
		m := new(dns.Msg)
		m.SetQuestion(q.name+".maison.lan.", q.qtype)
		m.SetEdns0(1232, false)
		got, _, err := c.Exchange(m, "127.0.0.1:"+strconv.Itoa(startUDPTCP(t, e)))
		if err != nil || got.Rcode != q.rcode || len(got.Answer) != q.count || got.Truncated {
			t.Errorf("%.10s: %v %v", q.name, err, got)
		}
	}
}
