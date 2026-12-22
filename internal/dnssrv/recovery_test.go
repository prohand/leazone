package dnssrv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// An answer that failed validation must not stay for its whole TTL: once the
// upstream gives a good one again, the name works.
func TestBogusAnswerNotKept(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
	var bad atomic.Bool
	bad.Store(true)
	h := &forger{auth: auth, target: "www.maison.lan.", edit: func(resp *dns.Msg) {
		for _, rr := range resp.Answer {
			if a, ok := rr.(*dns.A); ok && bad.Load() {
				a.A = net.IPv4(6, 6, 6, 6).To4()
			}
		}
	}}
	e := validatingEngine(t, h, ksk, dnsconf.DefaultSettings())
	if m := askDO(e, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("forged answer accepted: %v", m)
	}
	bad.Store(false)
	later := func() time.Time { return time.Now().Add(time.Minute) }
	e.cache.now, e.validator.Load().now = later, later
	if m := askDO(e, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData {
		t.Fatalf("a minute after the upstream was fixed: %v", m)
	}
}

// A zone whose keys were forged once recovers too, not only the name asked.
func TestBogusKeysNotKept(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
	var bad atomic.Bool
	bad.Store(true)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		resp, _ := auth.handle(context.Background(), r, netip.MustParseAddr("127.0.0.1"))
		if r.Question[0].Qtype == dns.TypeDNSKEY && bad.Load() {
			other, _ := dnssec.Generate("maison.lan", dnssec.KSK, dns.ED25519)
			resp.Answer = []dns.RR{other.DNSKEY}
		}
		_ = w.WriteMsg(resp)
	})
	e := validatingEngine(t, h, ksk, dnsconf.DefaultSettings())
	if m := askDO(e, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("zone with forged keys accepted: %v", m)
	}
	bad.Store(false)
	later := func() time.Time { return time.Now().Add(61 * time.Second) }
	e.cache.now, e.validator.Load().now = later, later
	if m := askDO(e, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeSuccess {
		t.Fatalf("a minute after the upstream was fixed: %v", m)
	}
}

// Keys that could not be fetched once do not make the zone bogus.
func TestKeyFetchFailureNotKept(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
	var fail atomic.Bool
	fail.Store(true)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		resp, _ := auth.handle(context.Background(), r, netip.MustParseAddr("127.0.0.1"))
		if r.Question[0].Qtype == dns.TypeDNSKEY && fail.Load() {
			resp = new(dns.Msg)
			resp.SetRcode(r, dns.RcodeServerFailure)
		}
		_ = w.WriteMsg(resp)
	})
	e := validatingEngine(t, h, ksk, dnsconf.DefaultSettings())
	if m := askDO(e, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answer accepted without the keys: %v", m)
	}
	fail.Store(false)
	later := func() time.Time { return time.Now().Add(fetchFailWait) }
	e.cache.now, e.validator.Load().now = later, later
	for _, n := range []string{"www.maison.lan", "maison.lan"} { // the same name, then another
		if m := askDO(e, n, dns.TypeA); m.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s after one failure of the upstream: %v", n, m)
		}
	}
}

// fetchFailWait is a little more than what a failed fetch may cost.
const fetchFailWait = 3 * time.Second

// resolveA resolves a name from the roots.
func resolveA(it *iterator, name string) error {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	r, err := it.resolve(context.Background(), q)
	if err == nil && (r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0) {
		err = fmt.Errorf("answer: %v", r)
	}
	return err
}

// A delegation without glue: the other name server is used when the one
// kept goes down.
func TestIterativeOtherNameServer(t *testing.T) {
	it, n, srv := testInternet(t)
	srv["com"].zones["com."] = append(srv["com"].zones["com."], mustRR(t, "other.com. 172800 IN NS ns2.provider.net."))
	srv["net"].zones["net."] = append(srv["net"].zones["net."], mustRR(t, "ns2.provider.net. 172800 IN A 192.0.2.6"))
	srv["provider"].zones["provider.net."] = append(srv["provider"].zones["provider.net."], mustRR(t, "ns2.provider.net. 3600 IN A 192.0.2.6"))
	n.servers[netip.MustParseAddr("192.0.2.6")] = srv["provider"]
	if err := resolveA(it, "www.other.com."); err != nil {
		t.Fatal(err)
	}
	// Down for this zone only: the address of the other one is still found.
	down := it.cuts["other.com."].addrs[0]
	next := it.exchange
	it.exchange = func(ctx context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
		if to.Addr() == down && strings.HasSuffix(m.Question[0].Name, "other.com.") {
			return nil, errors.New("i/o timeout")
		}
		return next(ctx, m, to)
	}
	if err := resolveA(it, "www.other.com."); err != nil {
		t.Fatalf("%s down, the other server is fine: %v", down, err)
	}
}

// A zone that changed its servers: the parent is asked again.
func TestIterativeMovedZone(t *testing.T) {
	it, n, srv := testInternet(t)
	if err := resolveA(it, "www.example.com."); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	for i, rr := range srv["com"].zones["com."] {
		if a, ok := rr.(*dns.A); ok && a.Hdr.Name == "ns1.example.com." {
			srv["com"].zones["com."][i] = mustRR(t, "ns1.example.com. 172800 IN A 192.0.2.9")
		}
	}
	n.servers[netip.MustParseAddr("192.0.2.9")] = srv["example"]
	delete(n.servers, netip.MustParseAddr("192.0.2.3"))
	n.mu.Unlock()
	if err := resolveA(it, "www.example.com."); err != nil {
		t.Fatalf("old servers kept: %v", err)
	}
}

// Flushing a name also forgets the servers of its zone.
func TestFlushNameForgetsServers(t *testing.T) {
	e := New(quiet, 0)
	a := []netip.Addr{netip.MustParseAddr("192.0.2.3")}
	for _, z := range []string{"com.", "example.com.", "sub.www.example.com.", "other.com."} {
		e.iter.learn(z, a, 3600)
	}
	e.FlushCache("WWW.example.com")
	if len(e.iter.cuts) != 1 || e.iter.cuts["other.com."].addrs == nil {
		t.Fatalf("zone cuts after the flush: %v", e.iter.cuts)
	}
}

// Without IPv4, the IPv6 servers are tried although they come last.
func TestIterativeIPv6Only(t *testing.T) {
	it := newIterator()
	v6 := 0
	it.exchange = func(_ context.Context, _ *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
		if to.Addr().Is4() {
			return nil, &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
		}
		v6++
		return nil, errors.New("i/o timeout")
	}
	_ = resolveA(it, "example.com.")
	if v6 != iterServerTries {
		t.Fatalf("%d IPv6 servers tried, want %d", v6, iterServerTries)
	}
}

// slowNames never answers for the names in slow*, and at once for the others.
type slowNames struct{}

func (slowNames) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if !strings.HasPrefix(r.Question[0].Name, "slow") {
		(&upstreamHandler{ip: "10.0.0.1"}).ServeDNS(w, r)
	}
}

// A client with too many queries waiting still gets what is in the cache.
func TestCachedAnswerWhenLimited(t *testing.T) {
	e := New(quiet, 0)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, slowNames{}))}, dnsconf.DefaultSettings())
	client := netip.MustParseAddr("192.168.1.5")
	ask(t, e, "cached.example", dns.TypeA, client.String())
	for range maxInflightClient {
		release, ok := e.acquireRecursion(client)
		if !ok {
			t.Fatal("setup: no slot")
		}
		defer release()
	}
	if m := ask(t, e, "cached.example", dns.TypeA, client.String()); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("cached answer refused: %v", m)
	}
	// Anything else is still refused, and counted.
	if m := ask(t, e, "new.example", dns.TypeA, client.String()); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("limit not applied: %v", m)
	}
	if n := e.limited.Load(); n != 1 {
		t.Fatalf("%d queries counted as limited, want 1", n)
	}
}

// A local alias of an outside name: its local part is given even then.
func TestLocalCNAMEWhenLimited(t *testing.T) {
	z, recs := testZones()
	recs["z1"] = append(recs["z1"], &dnsconf.Record{Name: "out", Type: "CNAME", Data: dnsconf.RecordData{Target: "www.example."}})
	e := New(quiet, 0)
	e.Load(z, recs, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, slowNames{}))}, dnsconf.DefaultSettings())
	client := netip.MustParseAddr("192.168.1.5")
	for range maxInflightClient {
		release, _ := e.acquireRecursion(client)
		defer release()
	}
	m := ask(t, e, "out."+z[0].Name, dns.TypeA, client.String())
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || e.limited.Load() != 1 {
		t.Fatalf("limited %d, %v", e.limited.Load(), m)
	}
}

// Each query gives its slot back, whatever it needed.
func TestRecursionSlotsGivenBack(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
	e := validatingEngine(t, auth, ksk, dnsconf.DefaultSettings())
	for _, n := range []string{"www.maison.lan", "missing.maison.lan", "www.maison.lan"} {
		askDO(e, n, dns.TypeA)
	}
	if n := len(e.inflight); n != 0 || len(e.perCli) != 0 {
		t.Fatalf("%d slots kept, %d clients", n, len(e.perCli))
	}
}

// One lost packet does not fail the query, even with a single forwarder.
func TestForwardLostPacket(t *testing.T) {
	var n atomic.Int32
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if n.Add(1) > 1 {
			(&upstreamHandler{ip: "10.0.0.1"}).ServeDNS(w, r)
		}
	})
	e := New(quiet, 0)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, h))}, dnsconf.DefaultSettings())
	if m := ask(t, e, "www.example", dns.TypeA, "192.168.1.5"); m.Rcode != dns.RcodeSuccess {
		t.Fatalf("after one lost packet: %v", m)
	}
	if !e.Health()["f"].Healthy {
		t.Fatal("forwarder in failure after one lost packet")
	}
}

// An answer still awaited from the previous upstream when the forwarders
// change is not kept, nor given to those who ask after the change.
func TestInflightAnswerAfterForwarderChange(t *testing.T) {
	asked, answer := make(chan struct{}), make(chan struct{})
	old := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		asked <- struct{}{}
		<-answer
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeNameError)
		m.Ns = []dns.RR{mustRR(t, ". 86400 IN SOA a. b. 1 1 1 1 86400")}
		_ = w.WriteMsg(m)
	})
	global := fwd("g", "", "tcp", "127.0.0.1", startUDPTCP(t, old))
	corp := fwd("c", "corp.local", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.9.9.9"}))
	st := dnsconf.DefaultSettings()
	e := New(quiet, 0)
	e.Load(nil, nil, []*dnsconf.Forwarder{global}, st)
	first := make(chan struct{})
	go func() {
		askDO(e, "srv.corp.local", dns.TypeA)
		close(first)
	}()
	<-asked
	e.Load(nil, nil, []*dnsconf.Forwarder{global, corp}, st)
	go func() {
		time.Sleep(200 * time.Millisecond)
		close(answer)
	}()
	if m := askDO(e, "srv.corp.local", dns.TypeA); m.Rcode != dns.RcodeSuccess {
		t.Errorf("asked after the change: %v", m)
	}
	<-first
	if m := askDO(e, "srv.corp.local", dns.TypeA); m.Rcode != dns.RcodeSuccess {
		t.Errorf("late answer of the previous upstream kept: %v", m)
	}
}

// updaterFunc is an Updater made of a function.
type updaterFunc func() int

func (f updaterFunc) Update(context.Context, string, *dns.Msg, netip.Addr) int { return f() }

// A client that sends its update again before the answer gets the answer of
// the update, not a REFUSED for a signature used twice.
func TestUpdateRetransmitted(t *testing.T) {
	e := New(quiet, 0)
	k := TSIGKey{ID: "k", Name: "k.", Algorithm: dns.HmacSHA256, Secret: []byte("0123456789abcdef0123456789abcdef")}
	e.SetTSIGKeys([]TSIGKey{k})
	started, finish := make(chan struct{}, 2), make(chan struct{})
	var applied atomic.Int32
	e.SetUpdater(updaterFunc(func() int {
		applied.Add(1)
		started <- struct{}{}
		<-finish
		return dns.RcodeSuccess
	}))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: e, TsigProvider: e.TsigProvider(), MsgAcceptFunc: AcceptMsg}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	m := new(dns.Msg)
	m.SetUpdate("maison.lan.")
	m.Insert([]dns.RR{mustRR(t, "a.maison.lan. 60 IN A 192.0.2.1")})
	m.SetTsig("k.", dns.HmacSHA256, 300, time.Now().Unix())
	raw, _, err := dns.TsigGenerateWithProvider(m, k, "", false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	answer := func(wait time.Duration) string {
		buf := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(wait))
		n, err := c.Read(buf)
		if err != nil {
			return "none"
		}
		r := new(dns.Msg)
		if err := r.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		return dns.RcodeToString[r.Rcode]
	}
	_, _ = c.Write(raw)
	<-started
	_, _ = c.Write(raw)
	if a := answer(300 * time.Millisecond); a != "none" {
		t.Errorf("answer to the second copy while the update runs: %s", a)
	}
	close(finish)
	if a := answer(5 * time.Second); a != "NOERROR" {
		t.Errorf("answer to the update: %s", a)
	}
	if n := applied.Load(); n != 1 {
		t.Errorf("update applied %d times", n)
	}
}

// Reloading for a record (each DHCP lease does) keeps the keys already
// checked; changing the forwarders does not.
func TestValidatorKeptAcrossReload(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
	var keys atomic.Int32
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Question[0].Qtype == dns.TypeDNSKEY {
			keys.Add(1)
		}
		resp, _ := auth.handle(context.Background(), r, netip.MustParseAddr("127.0.0.1"))
		_ = w.WriteMsg(resp)
	})
	st := dnsconf.DefaultSettings()
	e := validatingEngine(t, h, ksk, st)
	askDO(e, "www.maison.lan", dns.TypeA)
	v := e.validator.Load()
	f := *e.st.Load().fwd.all["f1"]
	e.Load(nil, nil, []*dnsconf.Forwarder{&f.cfg}, st)
	if e.validator.Load() != v || len(v.keys) == 0 {
		t.Fatal("validator lost by a reload without change")
	}
	other := fwd("f1", "", "udp", "127.0.0.1", startUDPTCP(t, h))
	e.Load(nil, nil, []*dnsconf.Forwarder{other}, st)
	if e.validator.Load() == v {
		t.Fatal("validator kept with other forwarders")
	}
	if m := askDO(e, "www.maison.lan", dns.TypeA); !m.AuthenticatedData || keys.Load() != 2 {
		t.Fatalf("after the change: %d DNSKEY queries, %v", keys.Load(), m)
	}
	e.SetDNSSEC(DNSSECConfig{})
	e.Load(nil, nil, []*dnsconf.Forwarder{other}, st)
	if e.validator.Load() != nil {
		t.Fatal("validation still on")
	}
}
