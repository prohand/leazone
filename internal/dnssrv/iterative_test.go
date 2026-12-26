package dnssrv

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/dnsconf"
)

// fakeAuth is a tiny authoritative server for one or more zones, given as
// zone files. NS records below a zone apex are delegations.
type fakeAuth struct {
	zones map[string][]dns.RR // apex -> records
	// tamper changes every answer (poisoning tests).
	tamper func(r *dns.Msg)
}

func newFakeAuth(t *testing.T, zones map[string]string) *fakeAuth {
	t.Helper()
	f := &fakeAuth{zones: map[string][]dns.RR{}}
	for apex, text := range zones {
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			rr, err := dns.NewRR(strings.TrimSpace(line))
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			f.zones[apex] = append(f.zones[apex], rr)
		}
	}
	return f
}

func (f *fakeAuth) answer(q *dns.Msg) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(q)
	qn, qt := strings.ToLower(q.Question[0].Name), q.Question[0].Qtype
	apex := ""
	for z := range f.zones {
		if dns.IsSubDomain(z, qn) && len(z) > len(apex) {
			apex = z
		}
	}
	if apex == "" {
		r.Rcode = dns.RcodeRefused
		return r
	}
	rrs := f.zones[apex]
	var soa dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeSOA {
			soa = rr
		}
	}
	// Delegation: NS below the apex on the way to qname (DS stays here).
	cut := ""
	for _, rr := range rrs {
		o := rr.Header().Name
		if rr.Header().Rrtype == dns.TypeNS && o != apex && dns.IsSubDomain(o, qn) && !(qt == dns.TypeDS && o == qn) && len(o) > len(cut) {
			cut = o
		}
	}
	if cut != "" {
		for _, rr := range rrs {
			if rr.Header().Name == cut && rr.Header().Rrtype == dns.TypeNS {
				r.Ns = append(r.Ns, rr)
				for _, g := range rrs {
					if g.Header().Name == rr.(*dns.NS).Ns && (g.Header().Rrtype == dns.TypeA || g.Header().Rrtype == dns.TypeAAAA) {
						r.Extra = append(r.Extra, g)
					}
				}
			}
		}
	} else {
		r.Authoritative = true
		exists := false
		for _, rr := range rrs {
			if rr.Header().Name != qn {
				continue
			}
			exists = true
			if rr.Header().Rrtype == qt || rr.Header().Rrtype == dns.TypeCNAME {
				r.Answer = append(r.Answer, rr)
			}
		}
		if len(r.Answer) == 0 {
			r.Ns = []dns.RR{soa}
			if !exists {
				r.Rcode = dns.RcodeNameError
			}
		}
	}
	if f.tamper != nil {
		f.tamper(r)
	}
	return r
}

// fakeNet routes queries to fake servers by address and counts them.
type fakeNet struct {
	mu      sync.Mutex
	servers map[netip.Addr]*fakeAuth
	asked   map[netip.Addr]int
}

func (n *fakeNet) exchange(_ context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked[to.Addr()]++
	s := n.servers[to.Addr()]
	if s == nil {
		return nil, errors.New("i/o timeout")
	}
	if m.RecursionDesired {
		return nil, errors.New("RD set on an iterative query")
	}
	return s.answer(m), nil
}

func (n *fakeNet) count(a string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.asked[netip.MustParseAddr(a)]
}

// testInternet: root -> com, net; com -> example.com (glue) and other.com
// (name server in net, no glue); a dead root server first in the hints.
func testInternet(t *testing.T) (*iterator, *fakeNet, map[string]*fakeAuth) {
	t.Helper()
	srv := map[string]*fakeAuth{
		"root": newFakeAuth(t, map[string]string{".": `
. 86400 IN SOA a.root. admin. 1 1800 900 604800 86400
com. 172800 IN NS a.gtld.com.
a.gtld.com. 172800 IN A 192.0.2.2
net. 172800 IN NS a.gtld.net.
a.gtld.net. 172800 IN A 192.0.2.4`}),
		"com": newFakeAuth(t, map[string]string{"com.": `
com. 900 IN SOA a.gtld.com. admin. 1 1800 900 604800 86400
example.com. 172800 IN NS ns1.example.com.
ns1.example.com. 172800 IN A 192.0.2.3
example.com. 86400 IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
other.com. 172800 IN NS ns.provider.net.`}),
		"net": newFakeAuth(t, map[string]string{"net.": `
net. 900 IN SOA a.gtld.net. admin. 1 1800 900 604800 86400
provider.net. 172800 IN NS ns.provider.net.
ns.provider.net. 172800 IN A 192.0.2.5`}),
		"example": newFakeAuth(t, map[string]string{"example.com.": `
example.com. 3600 IN SOA ns1.example.com. admin. 1 1800 900 604800 300
www.example.com. 300 IN A 198.51.100.1
alias.example.com. 300 IN CNAME www.other.com.
inner.example.com. 300 IN CNAME www.example.com.`}),
		"provider": newFakeAuth(t, map[string]string{"provider.net.": `
provider.net. 3600 IN SOA ns.provider.net. admin. 1 1800 900 604800 300
ns.provider.net. 3600 IN A 192.0.2.5`, "other.com.": `
other.com. 3600 IN SOA ns.provider.net. admin. 1 1800 900 604800 300
www.other.com. 300 IN A 198.51.100.7`}),
	}
	n := &fakeNet{asked: map[netip.Addr]int{}, servers: map[netip.Addr]*fakeAuth{
		netip.MustParseAddr("192.0.2.1"): srv["root"],
		netip.MustParseAddr("192.0.2.2"): srv["com"],
		netip.MustParseAddr("192.0.2.3"): srv["example"],
		netip.MustParseAddr("192.0.2.4"): srv["net"],
		netip.MustParseAddr("192.0.2.5"): srv["provider"],
	}}
	it := newIterator()
	it.roots = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::dead")}
	it.exchange = n.exchange
	return it, n, srv
}

func iterAsk(t *testing.T, it *iterator, name string, qtype uint16) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.SetEdns0(1232, false)
	r, err := it.resolve(context.Background(), q)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

func answers(r *dns.Msg) string {
	var out []string
	for _, rr := range r.Answer {
		f := strings.Fields(rr.String())
		out = append(out, f[0]+" "+f[3]+" "+f[4])
	}
	return strings.Join(out, " | ")
}

func TestIterativeResolve(t *testing.T) {
	it, n, _ := testInternet(t)
	r := iterAsk(t, it, "www.example.com.", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || answers(r) != "www.example.com. A 198.51.100.1" || !r.Response || r.Authoritative {
		t.Fatalf("www: %v", r)
	}
	// The zone cut is kept: the next name of the zone goes straight to its server.
	root, com := n.count("192.0.2.1"), n.count("192.0.2.2")
	r = iterAsk(t, it, "inner.example.com.", dns.TypeA)
	if answers(r) != "inner.example.com. CNAME www.example.com. | www.example.com. A 198.51.100.1" {
		t.Fatalf("inner: %s", answers(r))
	}
	if n.count("192.0.2.1") != root || n.count("192.0.2.2") != com {
		t.Fatal("cached zone cut not used")
	}
}

// The only server of a zone is older than EDNS: it is asked again without.
func TestIterativeServerWithoutEDNS(t *testing.T) {
	for _, rcode := range []int{dns.RcodeFormatError, dns.RcodeNotImplemented} {
		it, n, _ := testInternet(t)
		it.exchange = func(ctx context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
			r, err := n.exchange(ctx, m, to)
			if to.Addr() == netip.MustParseAddr("192.0.2.3") && m.IsEdns0() != nil {
				r = new(dns.Msg)
				r.SetRcode(m, rcode)
			}
			return r, err
		}
		if got := answers(iterAsk(t, it, "www.example.com.", dns.TypeA)); got != "www.example.com. A 198.51.100.1" {
			t.Fatalf("%s: %q", dns.RcodeToString[rcode], got)
		}
	}
	// A server that refuses both is not asked for ever.
	it, n, _ := testInternet(t)
	it.exchange = func(ctx context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
		r, err := n.exchange(ctx, m, to)
		if to.Addr() == netip.MustParseAddr("192.0.2.3") {
			r = new(dns.Msg)
			r.SetRcode(m, dns.RcodeFormatError)
		}
		return r, err
	}
	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeA)
	if r, err := it.resolve(context.Background(), q); err == nil {
		t.Fatalf("answer: %v", r)
	}
	if c := n.count("192.0.2.3"); c > 6 {
		t.Fatalf("%d queries to a server that refuses everything", c)
	}
}

func TestIterativeCNAMEAndNoGlue(t *testing.T) {
	it, _, _ := testInternet(t)
	// The CNAME leads to another zone whose server has no glue (resolved
	// through net.).
	r := iterAsk(t, it, "alias.example.com.", dns.TypeA)
	if answers(r) != "alias.example.com. CNAME www.other.com. | www.other.com. A 198.51.100.7" {
		t.Fatalf("alias: %s", answers(r))
	}
}

func TestIterativeNegative(t *testing.T) {
	it, _, _ := testInternet(t)
	r := iterAsk(t, it, "nope.example.com.", dns.TypeA)
	if r.Rcode != dns.RcodeNameError || len(r.Ns) != 1 || r.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("nxdomain: %v", r)
	}
	r = iterAsk(t, it, "www.example.com.", dns.TypeMX)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Fatalf("nodata: %v", r)
	}
}

func TestIterativeDS(t *testing.T) {
	it, n, _ := testInternet(t)
	iterAsk(t, it, "www.example.com.", dns.TypeA) // learn the example.com cut
	ex := n.count("192.0.2.3")
	r := iterAsk(t, it, "example.com.", dns.TypeDS)
	if len(r.Answer) != 1 || r.Answer[0].Header().Rrtype != dns.TypeDS {
		t.Fatalf("ds: %v", r)
	}
	if n.count("192.0.2.3") != ex {
		t.Fatal("DS asked to the child zone")
	}
}

func TestIterativePoisoning(t *testing.T) {
	it, _, srv := testInternet(t)
	// The example.com server adds records outside its zone: an answer for
	// another name and a glue address for the other.com name server.
	srv["example"].tamper = func(r *dns.Msg) {
		evil, _ := dns.NewRR("www.other.com. 86400 IN A 203.0.113.66")
		glue, _ := dns.NewRR("ns.provider.net. 86400 IN A 203.0.113.66")
		r.Answer = append(r.Answer, evil)
		r.Extra = append(r.Extra, glue)
	}
	// A com referral naming an out-of-zone server with glue: ignored too.
	srv["com"].zones["com."] = append(srv["com"].zones["com."], mustRR(t, "bad.com. 3600 IN NS ns.evil.org."), mustRR(t, "ns.evil.org. 3600 IN A 203.0.113.66"))
	r := iterAsk(t, it, "alias.example.com.", dns.TypeA)
	if strings.Contains(answers(r), "203.0.113.66") || !strings.Contains(answers(r), "198.51.100.7") {
		t.Fatalf("poisoned: %s", answers(r))
	}
	r = iterAsk(t, it, "www.other.com.", dns.TypeA)
	if answers(r) != "www.other.com. A 198.51.100.7" {
		t.Fatalf("other: %s", answers(r))
	}
	q := new(dns.Msg)
	q.SetQuestion("www.bad.com.", dns.TypeA)
	if _, err := it.resolve(context.Background(), q); err == nil {
		t.Fatal("out-of-zone glue used")
	}
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func TestIterativeLoopsAndWrongAnswers(t *testing.T) {
	it, n, srv := testInternet(t)
	// A CNAME loop stops.
	srv["example"].zones["example.com."] = append(srv["example"].zones["example.com."],
		mustRR(t, "a.example.com. 300 IN CNAME b.example.com."), mustRR(t, "b.example.com. 300 IN CNAME a.example.com."))
	q := new(dns.Msg)
	q.SetQuestion("a.example.com.", dns.TypeA)
	if r, err := it.resolve(context.Background(), q); err == nil && len(r.Answer) > 2*maxCNAMEHops+2 {
		t.Fatalf("loop: %d records", len(r.Answer))
	}
	// Name servers that only point at each other: no endless lookups.
	srv["com"].zones["com."] = append(srv["com"].zones["com."],
		mustRR(t, "loop1.com. 3600 IN NS ns.loop2.com."), mustRR(t, "loop2.com. 3600 IN NS ns.loop1.com."))
	q.SetQuestion("www.loop1.com.", dns.TypeA)
	if _, err := it.resolve(context.Background(), q); err == nil {
		t.Fatal("NS loop resolved")
	}
	// An answer to another question is not used.
	srv["example"].tamper = func(r *dns.Msg) { r.Question[0].Name = "www.bank.com." }
	it.flush()
	q.SetQuestion("www.example.com.", dns.TypeA)
	if _, err := it.resolve(context.Background(), q); err == nil {
		t.Fatal("answer to another question accepted")
	}
	if n.count("2001:db8::dead") != 0 {
		t.Fatal("IPv6 root tried before the IPv4 one answered")
	}
}

func TestEngineRecursive(t *testing.T) {
	it, _, _ := testInternet(t)
	e := New(quiet, 0)
	e.iter = it
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	fwd := []*dnsconf.Forwarder{{ID: "c1", Domain: "corp.example.com", Protocol: "udp", Address: "192.0.2.250", Port: 53, Enabled: true}}
	e.Load(nil, nil, fwd, st)
	r := ask(t, e, "www.example.com", dns.TypeA, "192.168.1.10")
	if r.Rcode != dns.RcodeSuccess || answers(r) != "www.example.com. A 198.51.100.1" || !r.RecursionAvailable {
		t.Fatalf("recursive: %v", r)
	}
	if res := e.Lookup(context.Background(), "alias.example.com", dns.TypeA, netip.Addr{}); !strings.Contains(res.Forwarder, "récursive") {
		t.Fatalf("lookup source: %+v", res)
	}
	// Off: back to the forwarders (none global here).
	st.Recursive = false
	e.Load(nil, nil, fwd, st)
	e.FlushCache("")
	if r := ask(t, e, "www.example.com", dns.TypeA, "192.168.1.10"); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("forward mode without forwarder: %v", r)
	}
}

// routedEngine is a recursive engine on testInternet, with aliases of
// example.com, a local zone, and a conditional forwarder for corp.example.com.
func routedEngine(t *testing.T, aliases ...string) (*Engine, *upstreamHandler, func() []string) {
	t.Helper()
	it, _, srv := testInternet(t)
	for _, a := range aliases {
		srv["example"].zones["example.com."] = append(srv["example"].zones["example.com."], mustRR(t, a))
	}
	// Its server gives the end of the chain it knows with the alias.
	srv["example"].tamper = func(r *dns.Msg) {
		if len(r.Answer) == 1 && r.Question[0].Qtype == dns.TypeA {
			if c, ok := r.Answer[0].(*dns.CNAME); ok && dns.IsSubDomain("example.com.", c.Target) {
				r.Answer = append(r.Answer, mustRR(t, c.Target+" 300 IN A 198.51.100.66"))
			}
		}
	}
	var mu sync.Mutex
	var asked []string
	exchange := it.exchange
	it.exchange = func(ctx context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
		mu.Lock()
		asked = append(asked, strings.ToLower(m.Question[0].Name))
		mu.Unlock()
		return exchange(ctx, m, to)
	}
	e := New(quiet, 0)
	e.iter = it
	e.SetViews(testViews)
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	z, r := viewZones()
	r["z1"] = append(r["z1"],
		&dnsconf.Record{Name: "loop", Type: "CNAME", Data: dnsconf.RecordData{Target: "loop.example.com."}},
		&dnsconf.Record{Name: "out", Type: "CNAME", Data: dnsconf.RecordData{Target: "www.other.com."}})
	up := &upstreamHandler{ip: "10.9.9.9"}
	e.Load(z, r, []*dnsconf.Forwarder{fwd("c", "corp.example.com", "udp", "127.0.0.1", startUDPTCP(t, up))}, st)
	return e, up, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := asked
		asked = nil
		return out
	}
}

// With recursive resolution, a public alias to a name of a local zone, of a
// conditional forwarder or to a private one is followed there: the servers of
// the Internet are not asked for it, and what each client gets is not shared.
func TestRecursiveAliasRouted(t *testing.T) {
	e, up, asked := routedEngine(t,
		"tocorp.example.com. 300 IN CNAME srv.corp.example.com.",
		"tolocal.example.com. 300 IN CNAME www.maison.lan.",
		"tonone.example.com. 300 IN CNAME none.maison.lan.",
		"toout.example.com. 300 IN CNAME out.maison.lan.",
		"topriv.example.com. 300 IN CNAME nas.local.",
		"tohost.example.com. 300 IN CNAME nas.",
		"loop.example.com. 300 IN CNAME loop.maison.lan.")
	const lan, vpn = "192.168.1.2", "10.8.0.77"
	for range 2 { // from the servers, then from the cache
		for _, c := range []struct {
			from, name string
			rcode      int
			want       string
		}{
			{lan, "tocorp", dns.RcodeSuccess, "tocorp.example.com. CNAME srv.corp.example.com. | srv.corp.example.com. A 10.9.9.9"},
			{lan, "tolocal", dns.RcodeSuccess, "tolocal.example.com. CNAME www.maison.lan. | www.maison.lan. A 192.168.1.10"},
			{vpn, "tolocal", dns.RcodeSuccess, "tolocal.example.com. CNAME www.maison.lan. | www.maison.lan. A 10.8.0.10 | www.maison.lan. A 10.8.0.11"},
			{lan, "tonone", dns.RcodeNameError, "tonone.example.com. CNAME none.maison.lan."},
			{lan, "toout", dns.RcodeSuccess, "toout.example.com. CNAME out.maison.lan. | out.maison.lan. CNAME www.other.com. | www.other.com. A 198.51.100.7"},
			{lan, "topriv", dns.RcodeNameError, "topriv.example.com. CNAME nas.local."},
			{lan, "tohost", dns.RcodeNameError, "tohost.example.com. CNAME nas."},
			{lan, "loop", dns.RcodeServerFailure, ""},
		} {
			if m := ask(t, e, c.name+".example.com", dns.TypeA, c.from); m.Rcode != c.rcode || answers(m) != c.want {
				t.Errorf("%s from %s: %s %q, want %q", c.name, c.from, dns.RcodeToString[m.Rcode], answers(m), c.want)
			}
		}
	}
	for _, n := range asked() {
		if n != "." && !strings.HasSuffix(n, "com.") && !strings.HasSuffix(n, "net.") || strings.HasSuffix(n, ".corp.example.com.") {
			t.Errorf("asked outside: %s", n)
		}
	}
	if up.count.Load() == 0 {
		t.Error("conditional forwarder not asked")
	}
}

// Such an alias goes through the blocking too, and an allowed name stays so.
// The local zone delegates the target of a public alias to its public servers:
// they are asked, as the local zone does not have the answer.
func TestRecursiveAliasToPublicDelegation(t *testing.T) {
	it, _, _ := testInternet(t)
	e := New(quiet, 0)
	e.iter = it
	z, r := testZones()
	z[0].Name = "other.com"
	r["z1"] = []*dnsconf.Record{{Name: "www", Type: "NS", Data: dnsconf.RecordData{Host: "ns.provider.net."}},
		{Name: "nas", Type: "A", Data: dnsconf.RecordData{IP: "192.168.1.9"}}}
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	e.Load(z, r, nil, st)
	if m := ask(t, e, "alias.example.com", dns.TypeA, "192.168.1.2"); answers(m) != "alias.example.com. CNAME www.other.com. | www.other.com. A 198.51.100.7" {
		t.Fatalf("%v", m)
	}
}

func TestRecursiveAliasRoutedBlocked(t *testing.T) {
	e, _, _ := routedEngine(t, "tolocal.example.com. 300 IN CNAME out.maison.lan.", "good.example.com. 300 IN CNAME out.maison.lan.")
	b := blocking.NewEngine()
	b.Load(blocking.Config{Enabled: true, Settings: blocking.DefaultSettings(), Rules: []*blocking.Rule{
		{Domain: "good.example.com", Kind: "allow"}, {Domain: "other.com", Kind: "deny"}}})
	e.SetBlocker(b)
	if m := ask(t, e, "tolocal.example.com", dns.TypeA, "192.168.1.2"); m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
		t.Fatalf("blocked end of the chain: %v", m)
	}
	if m := ask(t, e, "good.example.com", dns.TypeA, "192.168.1.2"); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 3 {
		t.Fatalf("allowed name: %v", m)
	}
}

// With validation, the aliases are checked but the name they lead to has no
// public chain of trust: it is answered, never as validated.
func TestRecursiveAliasRoutedValidated(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec3")
	forged := false
	val := New(quiet, 0)
	val.iter.roots = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	val.iter.exchange = func(_ context.Context, m *dns.Msg, _ netip.AddrPort) (*dns.Msg, error) {
		if !dns.IsSubDomain("maison.lan.", m.Question[0].Name) {
			return cdnUpstream(t, m), nil
		}
		r, _ := auth.handle(context.Background(), m.Copy(), netip.MustParseAddr("8.8.8.8"))
		if forged {
			r.Answer = slices.DeleteFunc(r.Answer, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeRRSIG })
		}
		return r, nil
	}
	val.SetTrustAnchors([]*dns.DS{ksk.DNSKEY.ToDS(dns.SHA256)})
	val.SetDNSSEC(DNSSECConfig{Validate: true})
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	// web.maison.lan CNAME www.maison.lan, which is internal here.
	val.Load(nil, nil, []*dnsconf.Forwarder{fwd("c", "www.maison.lan", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.9.9.9"}))}, st)
	if m := askDO(val, "maison.lan", dns.TypeMX); !m.AuthenticatedData {
		t.Fatalf("signed name: %v", m)
	}
	for range 2 {
		if m := askDO(val, "web.maison.lan", dns.TypeA); m.Rcode != dns.RcodeSuccess || !strings.Contains(answers(m), "A 10.9.9.9") || m.AuthenticatedData {
			t.Fatalf("signed alias to an internal name: %v", m)
		}
	}
	forged = true
	val.FlushCache("web.maison.lan")
	if m := askDO(val, "web.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("alias without its signature: %v", m)
	}
}

// A local zone or a conditional forwarder added later is used at once, also for
// the aliases already in the cache.
func TestRecursiveAliasNewZone(t *testing.T) {
	it, _, _ := testInternet(t)
	e := New(quiet, 0)
	e.iter = it
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	check := func(want string) {
		t.Helper()
		if m := ask(t, e, "alias.example.com", dns.TypeA, "192.168.1.2"); !strings.HasSuffix(answers(m), " A "+want) {
			t.Fatalf("%s, want %s", answers(m), want)
		}
	}
	e.Load(nil, nil, nil, st)
	check("198.51.100.7")
	z, r := testZones()
	z[0].Name = "other.com"
	e.Load(z, r, nil, st)
	check("192.168.1.10")
	e.Load(nil, nil, nil, st)
	check("198.51.100.7")
	e.FlushCache("example.com")
	check("198.51.100.7") // a whole chain again in the cache
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("c", "other.com", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.9.9.9"}))}, st)
	check("10.9.9.9")
}
