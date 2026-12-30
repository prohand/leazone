package dnssrv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// A referral with thousands of name servers and addresses: a few are kept.
func TestReferralBounded(t *testing.T) {
	it, _, srv := testInternet(t)
	srv["root"].tamper = func(r *dns.Msg) {
		r.Authoritative, r.Rcode, r.Answer, r.Ns, r.Extra = false, dns.RcodeSuccess, nil, nil, nil
		for i := range 1000 {
			r.Ns = append(r.Ns, mustRR(t, "evil. 60 IN NS n.evil."))
			r.Ns = append(r.Ns, mustRR(t, fmt.Sprintf("evil. 60 IN NS n%d.evil.", i)))
			r.Extra = append(r.Extra, mustRR(t, fmt.Sprintf("n.evil. 60 IN A 198.51.%d.%d", i/256, i%256)))
		}
	}
	_ = resolveA(it, "www.evil.")
	if n := len(it.cuts["evil."].addrs); n == 0 || n > maxServerAddrs {
		t.Fatalf("%d addresses kept", n)
	}
	b := &run{}
	extra := []dns.RR{mustRR(t, "n.evil. 60 IN A 192.0.2.1"), mustRR(t, "n.evil. 60 IN A 192.0.2.1")}
	if a := it.glue(b, extra, "evil.", []string{"n.evil."}); len(a) != 1 {
		t.Fatalf("repeated address kept: %v", a)
	}
}

// A delegation to names of somebody else's zone: few of them are asked for.
func TestDelegationAmplification(t *testing.T) {
	it, n, srv := testInternet(t)
	for i := range 40 {
		srv["com"].zones["com."] = append(srv["com"].zones["com."], mustRR(t, fmt.Sprintf("bad.com. 60 IN NS x%d.provider.net.", i)))
	}
	if err := resolveA(it, "www.bad.com."); err == nil {
		t.Fatal("resolved")
	}
	if c := n.count("192.0.2.5"); c == 0 || c > 2*maxNSLookups {
		t.Fatalf("%d queries to the servers of the other zone", c)
	}
}

// All the lookups of one client query share a number of queries.
func TestClientQueryBudget(t *testing.T) {
	it, n, _ := testInternet(t)
	s := &recursionSlot{}
	s.queries.Store(5)
	ctx := context.WithValue(context.Background(), recursionSlotKey{}, s)
	var err error
	for i := 0; i < 10 && err == nil; i++ {
		it.flush()
		q := new(dns.Msg)
		q.SetQuestion("www.example.com.", dns.TypeA)
		_, err = it.resolve(ctx, q)
	}
	total := 0
	for _, c := range n.asked {
		total += c
	}
	if !errors.Is(err, errQueryBudget) || total > 5 {
		t.Fatalf("%d queries, %v", total, err)
	}
}

// A public delegation does not make the server talk to the local network, nor
// to itself.
func TestDelegationToPrivateAddress(t *testing.T) {
	it, n, srv := testInternet(t)
	it.own = func(a netip.Addr) bool { return a == netip.MustParseAddr("198.51.100.53") }
	for i, a := range []string{"192.168.1.5", "10.0.0.1", "fd00::1", "100.64.0.1", "198.51.100.53"} {
		zone, rtype := fmt.Sprintf("h%d.com.", i), "A"
		if strings.Contains(a, ":") {
			rtype = "AAAA"
		}
		srv["com"].zones["com."] = append(srv["com"].zones["com."],
			mustRR(t, zone+" 60 IN NS ns."+zone), mustRR(t, "ns."+zone+" 60 IN "+rtype+" "+a))
		if err := resolveA(it, "www."+zone); err == nil || !strings.Contains(err.Error(), "adresse privée") {
			t.Errorf("%s: %v", a, err)
		}
		if n.count(a) != 0 {
			t.Errorf("%s was asked", a)
		}
	}
}

// recursiveEngine resolves from the fake root servers.
func recursiveEngine(t *testing.T, zones []*dnsconf.Zone, recs map[string][]*dnsconf.Record, fwds ...*dnsconf.Forwarder) (*Engine, *fakeNet) {
	t.Helper()
	it, n, _ := testInternet(t)
	e := New(quiet, 0)
	e.iter = it
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	e.Load(zones, recs, fwds, st)
	return e, n
}

func (n *fakeNet) total() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	sum := 0
	for _, c := range n.asked {
		sum += c
	}
	return sum
}

// Private names stay here with recursive resolution, unless a forwarder
// serves them.
func TestPrivateNamesNotLeaked(t *testing.T) {
	corp := &upstreamHandler{ip: "10.0.0.9"}
	e, n := recursiveEngine(t, nil, nil, fwd("c", "1.168.192.in-addr.arpa", "udp", "127.0.0.1", startUDPTCP(t, corp)))
	for _, name := range []string{"5.30.168.192.in-addr.arpa", "1.0.0.10.in-addr.arpa", "9.9.31.172.in-addr.arpa", "printer.local", "nas.internal",
		strings.Repeat("0.", 30) + "d.f.ip6.arpa"} {
		m := ask(t, e, name, dns.TypePTR, "192.168.1.2")
		if m.Rcode != dns.RcodeNameError || len(m.Ns) != 1 {
			t.Errorf("%s: %v", name, m)
		}
	}
	if n.total() != 0 {
		t.Fatalf("private names sent out: %v", n.asked)
	}
	ask(t, e, "5.1.168.192.in-addr.arpa", dns.TypePTR, "192.168.1.2")
	if corp.count.Load() != 1 {
		t.Fatal("conditional forwarder not used")
	}
	for _, name := range []string{"8.8.8.8.in-addr.arpa.", "1.32.172.in-addr.arpa.", "www.example.com.", "local.example.com."} {
		if z := privateZone(name); z != "" {
			t.Errorf("%s taken for a name of %s", name, z)
		}
	}
}

// An alias into a sub-zone delegated by a local zone is not looked up from the
// root servers.
func TestLocalCNAMEToDelegation(t *testing.T) {
	z, recs := testZones() // sub.maison.lan is delegated
	recs["z1"] = append(recs["z1"], &dnsconf.Record{Name: "app", Type: "CNAME", Data: dnsconf.RecordData{Target: "host.sub.maison.lan."}})
	e, n := recursiveEngine(t, z, recs)
	// Nobody to ask: the client gets the servers of the sub-zone.
	for _, client := range []string{"192.168.1.2", "203.0.113.1"} {
		m := ask(t, e, "app.maison.lan", dns.TypeA, client)
		if m.Rcode != dns.RcodeSuccess || !m.Authoritative || len(m.Answer) != 1 || n.total() != 0 {
			t.Fatalf("%s: %d queries sent, %v", client, n.total(), m)
		}
		if len(m.Ns) != 1 || m.Ns[0].Header().Rrtype != dns.TypeNS || m.Ns[0].Header().Name != "sub.maison.lan." {
			t.Fatalf("%s: no referral: %v", client, m)
		}
	}
	// With a forwarder for the sub-zone, it is resolved.
	e, _ = recursiveEngine(t, z, recs, fwd("c", "sub.maison.lan", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.0.0.9"})))
	if m := ask(t, e, "app.maison.lan", dns.TypeA, "192.168.1.2"); len(m.Answer) != 2 || len(m.Ns) != 0 {
		t.Fatalf("with a forwarder: %v", m)
	}
}

// In a signed zone, the referral after an alias comes with the proof that the
// sub-zone is not signed. The answer also goes through the wire, with an empty
// text and a name with a "/".
func TestSignedCNAMEToDelegation(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		zsk, err := dnssec.Generate("maison.lan", dnssec.ZSK, dns.ED25519)
		if err != nil {
			t.Fatal(err)
		}
		zsk.State = dnssec.StateActive
		z, recs := testZones()
		recs["z1"] = append(recs["z1"], &dnsconf.Record{Name: "app", Type: "CNAME", Data: dnsconf.RecordData{Target: "host.sub.maison.lan."}},
			&dnsconf.Record{Name: "vide", Type: "TXT"}, &dnsconf.Record{Name: "0/26", Type: "TXT", Data: dnsconf.RecordData{Text: "x"}})
		e := New(quiet, 0)
		e.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": {zsk}}, NSECMode: map[string]string{"z1": mode}})
		e.Load(z, recs, nil, dnsconf.DefaultSettings())
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(startUDPTCP(t, e)))
		get := func(name string, qtype uint16) *dns.Msg {
			q := new(dns.Msg)
			q.SetQuestion(name, qtype)
			q.SetEdns0(4096, true)
			m, _, err := (&dns.Client{}).Exchange(q, addr)
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		m := get("app.maison.lan.", dns.TypeA)
		proof := dns.TypeNSEC
		if mode == "nsec3" {
			proof = dns.TypeNSEC3
		}
		if len(m.Answer) != 2 || !hasRR(m.Ns, dns.TypeNS) || !hasRR(m.Ns, proof) || !hasRR(m.Ns, dns.TypeRRSIG) || hasRR(m.Ns, dns.TypeSOA) || !hasRR(m.Extra, dns.TypeA) {
			t.Fatalf("%s: %v", mode, m)
		}
		for name, want := range map[string]string{"vide.maison.lan.": `""`, "0/26.maison.lan.": `"x"`} {
			if m := get(name, dns.TypeTXT); len(m.Answer) != 2 || dnsconf.RRValue(m.Answer[0]) != want {
				t.Fatalf("%s: %v", name, m)
			}
		}
	}
}

// Without the RD bit, nothing is asked elsewhere.
func TestNoRecursionWithoutRD(t *testing.T) {
	z, recs := testZones()
	e, n := recursiveEngine(t, z, recs)
	get := func(name string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		q.RecursionDesired = false
		m, _ := e.handle(context.Background(), q, netip.MustParseAddr("192.168.1.2"))
		return m
	}
	if m := get("www.example.com."); m.Rcode != dns.RcodeRefused || n.total() != 0 {
		t.Fatalf("%d queries sent, %v", n.total(), m)
	}
	if m := get("www.maison.lan."); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("local name: %v", m)
	}
}

// A UDP answer must repeat the question; others are ignored.
func TestForwarderAnswerQuestionChecked(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			for _, name := range []string{"other.example.", q.Question[0].Name} {
				r := new(dns.Msg)
				r.SetReply(q)
				r.Question = []dns.Question{{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}}
				ip := "6.6.6.6"
				if name != "other.example." {
					ip = "192.0.2.1"
				}
				r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}}
				b, _ := r.Pack()
				_, _ = pc.WriteTo(b, from)
			}
		}
	}()
	e := New(quiet, 0)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", pc.LocalAddr().(*net.UDPAddr).Port)}, dnsconf.DefaultSettings())
	if m := ask(t, e, "www.example", dns.TypeA, "192.168.1.2"); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "192.0.2.1" {
		t.Fatalf("answer to another question used: %v", m)
	}
}

// An answer with an extended error code is an error: its records do not reach
// the client, with or without validation.
func TestExtendedRcodeAnswer(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
	for _, rcode := range []int{dns.RcodeBadVers, dns.RcodeServerFailure} {
		h := &forger{auth: auth, target: "www.maison.lan.", edit: func(resp *dns.Msg) {
			resp.Rcode = rcode
			resp.SetEdns0(1232, true)
		}}
		val := validatingEngine(t, h, ksk, dnsconf.DefaultSettings())
		if m := askDO(val, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
			t.Fatalf("code %d: %v", rcode, m)
		}
	}
}
