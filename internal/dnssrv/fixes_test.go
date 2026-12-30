package dnssrv

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// A burst leaves several pooled DoT connections; once the server closed
// them, the next query opens a new one instead of trying another stale one.
func TestDoTStalePool(t *testing.T) {
	srvConf, roots := tlsPair(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvConf)
	if err != nil {
		t.Fatal(err)
	}
	var burst sync.WaitGroup // the 4 queries are in flight together
	burst.Add(4)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if strings.HasPrefix(r.Question[0].Name, "burst") {
			burst.Done()
			burst.Wait()
		}
		(&upstreamHandler{ip: "10.0.0.1"}).ServeDNS(w, r)
	})
	s := &dns.Server{Listener: ln, Handler: h, IdleTimeout: func() time.Duration { return 200 * time.Millisecond }}
	go s.ActivateAndServe()
	defer s.Shutdown()
	e := New(quiet, 0)
	e.SetRootCAs(roots)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "dot", "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)}, dnsconf.DefaultSettings())
	var wg sync.WaitGroup
	for _, n := range []string{"burst1.x", "burst2.x", "burst3.x", "burst4.x"} {
		wg.Add(1)
		go func() { defer wg.Done(); ask(t, e, n, dns.TypeA, "192.168.1.2") }()
	}
	wg.Wait()
	if n := len(e.st.Load().fwd.all["f"].pool); n < 2 {
		t.Fatalf("%d pooled connections, want at least 2", n)
	}
	time.Sleep(600 * time.Millisecond)
	if m := ask(t, e, "after.x", dns.TypeA, "192.168.1.2"); m.Rcode != dns.RcodeSuccess {
		t.Fatalf("%s: %s", dns.RcodeToString[m.Rcode], e.Health()["f"].LastError)
	}
}

// The whitelist wins over a block of the CNAME target.
func TestAllowedNameWithBlockedCNAME(t *testing.T) {
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{mustRR(t, r.Question[0].Name+" 60 IN CNAME x.tracker.example."), mustRR(t, "x.tracker.example. 60 IN A 10.0.0.1")}
		_ = w.WriteMsg(m)
	})
	b := blocking.NewEngine()
	b.Load(blocking.Config{Enabled: true, Settings: blocking.DefaultSettings(), Rules: []*blocking.Rule{
		{Domain: "shop.example", Kind: "allow"}, {Domain: "ext.maison.lan", Kind: "allow"},
		{Domain: "tracker.example", Kind: "deny"}, {Domain: "target.example", Kind: "deny"}}})
	z, recs := testZones() // ext.maison.lan CNAME target.example.
	e := New(quiet, 0)
	e.SetBlocker(b)
	e.Load(z, recs, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, dnsconf.DefaultSettings())
	for name, want := range map[string]int{"www.shop.example": dns.RcodeSuccess, "ext.maison.lan": dns.RcodeSuccess, "other.example": dns.RcodeNameError} {
		if m := ask(t, e, name, dns.TypeA, "192.168.1.2"); m.Rcode != want {
			t.Errorf("%s: %s, want %s", name, dns.RcodeToString[m.Rcode], dns.RcodeToString[want])
		}
	}
}

// The internal domain of a conditional forwarder has no public chain of
// trust: with validation on, it is answered, without AD.
func TestConditionalForwarderNotValidated(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec3")
	val := New(quiet, 0)
	val.SetTrustAnchors([]*dns.DS{ksk.DNSKEY.ToDS(dns.SHA256)})
	val.SetDNSSEC(DNSSECConfig{Validate: true})
	forged := startUDPTCP(t, &upstreamHandler{ip: "10.9.9.9"})
	public := fwd("f1", "", "udp", "127.0.0.1", startUDPTCP(t, auth))
	val.Load(nil, nil, []*dnsconf.Forwarder{public, fwd("c", "corp.maison.lan", "udp", "127.0.0.1", forged)}, dnsconf.DefaultSettings())
	if m := askDO(val, "srv.corp.maison.lan", dns.TypeA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || m.AuthenticatedData {
		t.Fatalf("conditional forwarder: %v", m)
	}
	// The other names still are.
	if m := askDO(val, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData {
		t.Fatalf("signed zone: %v", m)
	}
	val.Load(nil, nil, []*dnsconf.Forwarder{fwd("f1", "", "udp", "127.0.0.1", forged)}, dnsconf.DefaultSettings())
	if m := askDO(val, "srv.corp.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("unsigned answer of a global forwarder accepted: %v", m)
	}
}

// cdnUpstream serves lb.cdn.example (unsigned): an A record, NODATA for the
// other types.
func cdnUpstream(t *testing.T, r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if r.Question[0].Qtype == dns.TypeA {
		m.Answer = []dns.RR{mustRR(t, "lb.cdn.example. 60 IN A 10.0.0.1")}
	} else {
		m.Ns = []dns.RR{mustRR(t, "cdn.example. 60 IN SOA ns. h. 1 2 3 4 60")}
	}
	return m
}

func wildcardAuth(t *testing.T, mode string) (*Engine, *dnssec.Key) {
	t.Helper()
	ksk, err := dnssec.Generate("maison.lan", dnssec.KSK, dns.ED25519)
	if err != nil {
		t.Fatal(err)
	}
	ksk.State = dnssec.StateActive
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(cdnUpstream(t, r)) })
	auth := New(quiet, 0)
	auth.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": {ksk}}, NSECMode: map[string]string{"z1": mode}})
	z, r := testZones()
	r["z1"] = append(r["z1"], &dnsconf.Record{Name: "*.apps", Type: "CNAME", Data: dnsconf.RecordData{Target: "lb.cdn.example."}},
		&dnsconf.Record{Name: "*.w", Type: "CNAME", Data: dnsconf.RecordData{Target: "x.sub.maison.lan."}})
	auth.Load(z, r, []*dnsconf.Forwarder{fwd("u", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, dnsconf.DefaultSettings())
	return auth, ksk
}

// The wildcard proof of a CNAME, next to the unsigned NODATA of its target,
// is not the denial of the target.
func TestWildcardCNAMEToUnsignedZone(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		auth, ksk := wildcardAuth(t, mode)
		val := validatingEngine(t, auth, ksk, dnsconf.DefaultSettings())
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
			if m := askDO(val, "foo.apps.maison.lan", qt); m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 || m.AuthenticatedData {
				t.Errorf("%s %s: %v", mode, dns.TypeToString[qt], m)
			}
		}
		// Same with a target in an unsigned child of the signed zone. A
		// target in the signed zone itself needs a signed denial.
		for soa, want := range map[string]int{"sub.maison.lan.": dns.RcodeSuccess, "maison.lan.": dns.RcodeServerFailure} {
			target := "x." + soa
			h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				x := r.Copy()
				if r.Question[0].Name != "foo.w.maison.lan." || r.Question[0].Qtype != dns.TypeAAAA {
					m, _ := auth.handle(context.Background(), x, netip.MustParseAddr("8.8.8.8"))
					_ = w.WriteMsg(m)
					return
				}
				x.Question[0].Qtype = dns.TypeCNAME
				m, _ := auth.handle(context.Background(), x, netip.MustParseAddr("8.8.8.8"))
				m.Question[0].Qtype = dns.TypeAAAA
				if soa == "maison.lan." { // forged link, unsigned
					m.Answer = append(m.Answer, mustRR(t, "x.sub.maison.lan. 60 IN CNAME "+target))
				}
				m.Ns = append(m.Ns, mustRR(t, soa+" 60 IN SOA ns. h. 1 2 3 4 60"))
				_ = w.WriteMsg(m)
			})
			if m := askDO(validatingEngine(t, h, ksk, dnsconf.DefaultSettings()), "foo.w.maison.lan", dns.TypeAAAA); m.Rcode != want {
				t.Errorf("%s target in %s: %v", mode, soa, m)
			}
		}
	}
}

// The iterative resolver keeps the wildcard proof of a link of the chain.
func TestIterativeWildcardCNAMEValidated(t *testing.T) {
	auth, ksk := wildcardAuth(t, "nsec3")
	val := New(quiet, 0)
	val.iter.roots = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	val.iter.exchange = func(_ context.Context, m *dns.Msg, _ netip.AddrPort) (*dns.Msg, error) {
		if dns.IsSubDomain("maison.lan.", m.Question[0].Name) {
			r, _ := auth.handle(context.Background(), m.Copy(), netip.MustParseAddr("8.8.8.8"))
			return r, nil
		}
		return cdnUpstream(t, m), nil
	}
	val.SetTrustAnchors([]*dns.DS{ksk.DNSKEY.ToDS(dns.SHA256)})
	val.SetDNSSEC(DNSSECConfig{Validate: true})
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	val.Load(nil, nil, nil, st)
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		if m := askDO(val, "foo.apps.maison.lan", qt); m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
			t.Errorf("%s: %v", dns.TypeToString[qt], m)
		}
	}
}

// A new conditional forwarder applies at once, and a reload without change
// (DHCP leases) keeps the cache.
func TestForwarderChangeFlushesCache(t *testing.T) {
	g := fwd("g", "", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.0.0.1"}))
	corp := fwd("c", "corp.local", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.9.9.9"}))
	other := fwd("g", "", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.0.0.2"}))
	e := New(quiet, 0)
	st := dnsconf.DefaultSettings()
	get := func(name string) string {
		t.Helper()
		m := ask(t, e, name, dns.TypeA, "192.168.1.2")
		if len(m.Answer) != 1 {
			t.Fatalf("%s: %v", name, m)
		}
		return m.Answer[0].(*dns.A).A.String()
	}
	e.Load(nil, nil, []*dnsconf.Forwarder{g}, st)
	get("srv.corp.local")
	get("www.example")
	e.Load(nil, nil, []*dnsconf.Forwarder{g}, st)
	if n := e.cache.ll.Len(); n != 2 {
		t.Fatalf("%d entries after a reload without change, want 2", n)
	}
	e.Load(nil, nil, []*dnsconf.Forwarder{g, corp}, st)
	if ip := get("srv.corp.local"); ip != "10.9.9.9" {
		t.Errorf("conditional forwarder added: %s", ip)
	}
	if n := e.cache.ll.Len(); n != 2 {
		t.Errorf("%d entries, want 2: the other names stay cached", n)
	}
	e.Load(nil, nil, []*dnsconf.Forwarder{g}, st)
	if ip := get("srv.corp.local"); ip != "10.0.0.1" {
		t.Errorf("conditional forwarder removed: %s", ip)
	}
	e.Load(nil, nil, []*dnsconf.Forwarder{other}, st)
	if ip := get("www.example"); ip != "10.0.0.2" {
		t.Errorf("global forwarder changed: %s", ip)
	}
}

// A NODATA behind a CNAME is a negative answer: its TTL is the one of the
// SOA, not the one of the CNAME.
func TestNegativeTTLBehindCNAME(t *testing.T) {
	c := newCache()
	c.configure(10, 60, 86400, 900, 0, false)
	m := new(dns.Msg)
	cname := mustRR(t, "w.example. 43200 IN CNAME t.example.")
	m.Answer, m.Ns = []dns.RR{cname}, []dns.RR{mustRR(t, "example. 43200 IN SOA ns. h. 1 2 3 4 30")}
	if ttl, ok := c.ttlOf(dns.TypeAAAA, m); ttl != 30 || !ok {
		t.Errorf("NODATA: %d %v, want 30", ttl, ok)
	}
	if ttl, _ := c.ttlOf(dns.TypeCNAME, m); ttl != 43200 {
		t.Errorf("CNAME asked: %d, want 43200", ttl)
	}
	cname.Header().Ttl = 5
	m.Rcode = dns.RcodeNameError
	if ttl, _ := c.ttlOf(dns.TypeA, m); ttl != 5 {
		t.Errorf("NXDOMAIN: %d, want 5", ttl)
	}
}

// The cache is bounded in bytes too, and its accounting stays exact.
func TestCacheBytesBounded(t *testing.T) {
	c := newCache()
	c.configure(10, 0, 86400, 900, 0, false)
	big := func(name string) (dns.Question, *dns.Msg) {
		q := dns.Question{Name: name, Qtype: dns.TypeTXT, Qclass: dns.ClassINET}
		m := new(dns.Msg)
		m.Question = []dns.Question{q}
		for range 40 {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
				Txt: []string{strings.Repeat("x", 250)}})
		}
		return q, m
	}
	for _, n := range []string{"a.x.", "b.x.", "b.x.", "c.x.", "d.x.", "e.x.", "f.x."} {
		q, m := big(n)
		c.set(q, false, false, m)
	}
	sum := 0
	for el := c.ll.Front(); el != nil; el = el.Next() {
		sum += el.Value.(*cacheEntry).msg.size
	}
	if n := c.ll.Len(); n == 0 || n >= 6 || c.bytes != sum || c.bytes > 10*maxEntryBytes || len(c.items) != n {
		t.Fatalf("%d entries, %d bytes (sum %d)", n, c.bytes, sum)
	}
	c.flush("f.x.")
	c.flush("")
	if c.bytes != 0 || c.ll.Len() != 0 {
		t.Fatalf("after flush: %d bytes, %d entries", c.bytes, c.ll.Len())
	}
}

// A server that does not serve the zone (upward referral) is skipped, not
// taken for a NODATA.
func TestLameServerSkipped(t *testing.T) {
	it := newIterator()
	it.roots = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	it.exchange = func(_ context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
		r := new(dns.Msg)
		r.SetReply(m)
		switch to.Addr().String() {
		case "192.0.2.1":
			r.Ns = []dns.RR{mustRR(t, "ex. 600 IN NS a.ex."), mustRR(t, "ex. 600 IN NS b.ex.")}
			r.Extra = []dns.RR{mustRR(t, "a.ex. 600 IN A 192.0.2.10"), mustRR(t, "b.ex. 600 IN A 192.0.2.11")}
		case "192.0.2.10":
			r.Ns = []dns.RR{mustRR(t, ". 600 IN NS a.root-servers.net.")}
		default:
			r.Authoritative = true
			r.Answer = []dns.RR{mustRR(t, "www.ex. 600 IN A 10.0.0.1")}
		}
		return r, nil
	}
	for range 30 { // the servers are tried in random order
		if r := iterAsk(t, it, "www.ex.", dns.TypeA); len(r.Answer) != 1 {
			t.Fatalf("lame server taken for a NODATA: %v", r)
		}
	}
}

// A bad e-mail address stored by an earlier version does not leave the
// negative answers without reply.
func TestNegativeAnswerWithBadAdminEmail(t *testing.T) {
	z, r := testZones()
	z[0].SOA.AdminEmail = "admin@maison..lan"
	e := New(quiet, 0)
	e.Load(z, r, nil, dnsconf.DefaultSettings())
	m := ask(t, e, "nope.maison.lan", dns.TypeA, "192.168.1.2")
	if _, err := m.Pack(); err != nil || len(m.Ns) == 0 {
		t.Fatalf("%v: %v", err, m)
	}
}
