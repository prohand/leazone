package dnssrv

import (
	"context"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/dnsconf"
)

// searchUpstream answers like the real Internet: www.google.com with its
// unfiltered address in A, AAAA and in the hints of its HTTPS record, and
// forcesafesearch.google.com with the filtered ones (no HTTPS record).
func searchUpstream(t *testing.T) dns.HandlerFunc {
	recs := map[string][]string{
		"www.google.com.": {"www.google.com. 300 IN A 10.6.6.6", "www.google.com. 300 IN AAAA fd00::666",
			`www.google.com. 300 IN HTTPS 1 . alpn="h3" ipv4hint="10.6.6.6" ipv6hint="fd00::666"`, "www.google.com. 300 IN TXT \"real\""},
		"forcesafesearch.google.com.": {"forcesafesearch.google.com. 300 IN A 10.1.1.1", "forcesafesearch.google.com. 300 IN AAAA fd00::1"},
	}
	return func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.AuthenticatedData = true // must not be believed
		for _, s := range recs[r.Question[0].Name] {
			if rr := mustRR(t, s); rr.Header().Rrtype == r.Question[0].Qtype {
				m.Answer = append(m.Answer, rr)
			}
		}
		if len(m.Answer) == 0 {
			m.Ns = []dns.RR{mustRR(t, "google.com. 60 IN SOA ns1.google.com. dns.google.com. 1 900 900 1800 60")}
		}
		_ = w.WriteMsg(m)
	}
}

func TestSafeSearchRewrite(t *testing.T) {
	b := blocking.NewEngine()
	b.Load(blocking.Config{Enabled: true, Settings: blocking.DefaultSettings(), Services: blocking.ServiceConfig{Rules: []*blocking.ServiceRule{
		{TargetKind: "network", Target: "192.168.30.0/24", Enabled: true, ServiceSet: blocking.ServiceSet{SafeSearch: blocking.SafeSearch{Google: true}}},
	}}})
	e := New(quiet, 0)
	e.SetBlocker(b)
	z := &dnsconf.Zone{ID: "h", Name: "home.lan", Kind: dnsconf.KindPrimary, TTL: 3600, Serial: 1,
		SOA: dnsconf.SOA{PrimaryNS: "ns.home.lan.", AdminEmail: "admin@home.lan", Refresh: 3600, Retry: 600, Expire: 604800, Minimum: 300}}
	recs := map[string][]*dnsconf.Record{"h": {{Name: "search", Type: "CNAME", Data: dnsconf.RecordData{Target: "www.google.com."}}}}
	e.Load([]*dnsconf.Zone{z}, recs, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, searchUpstream(t)))}, dnsconf.DefaultSettings())

	q := func(name string, qtype uint16, from string) (*dns.Msg, string) {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(name, qtype)
		m.SetEdns0(1232, true)
		m.AuthenticatedData = true
		return e.handle(context.Background(), m, netip.MustParseAddr(from))
	}
	kid, adult := "192.168.30.5", "192.168.1.5"
	// Twice, the clients in turn: the cache is shared, not the answers.
	for range 2 {
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeCNAME, dns.TypeANY} {
			m, src := q("www.google.com.", qt, kid)
			if src != SourceSafeSearch || m.Rcode != dns.RcodeSuccess || m.AuthenticatedData || len(m.Answer) == 0 {
				t.Fatalf("%s: %s %v", dns.TypeToString[qt], src, m)
			}
			if c, ok := m.Answer[0].(*dns.CNAME); !ok || c.Target != "forcesafesearch.google.com." || c.Hdr.Name != "www.google.com." {
				t.Fatalf("%s: no alias: %v", dns.TypeToString[qt], m.Answer)
			}
			for _, rr := range m.Answer[1:] {
				if rr.Header().Name != "forcesafesearch.google.com." {
					t.Fatalf("%s: unfiltered record: %v", dns.TypeToString[qt], rr)
				}
			}
			if o := m.IsEdns0(); o == nil || len(o.Option) != 1 || o.Option[0].(*dns.EDNS0_EDE).InfoCode != dns.ExtendedErrorCodeForgedAnswer {
				t.Fatalf("%s: no EDE", dns.TypeToString[qt])
			}
		}
		if m, _ := q("www.google.com.", dns.TypeA, kid); len(m.Answer) != 2 || m.Answer[1].(*dns.A).A.String() != "10.1.1.1" {
			t.Fatalf("filtered address: %v", m.Answer)
		}
		if m, src := q("www.google.com.", dns.TypeA, adult); src == SourceSafeSearch || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.6.6.6" {
			t.Fatalf("other client: %s %v", src, m.Answer)
		}
		if m, src := q("www.google.com.", dns.TypeHTTPS, adult); src == SourceSafeSearch || len(m.Answer) != 1 {
			t.Fatalf("other client, HTTPS: %s %v", src, m.Answer)
		}
	}
	if m, src := q("www.google.com.", dns.TypeTXT, kid); src == SourceSafeSearch || len(m.Answer) != 1 {
		t.Fatalf("TXT: %s %v", src, m)
	}
	// A local alias of the search engine does not give the way around.
	if m, _ := q("search.home.lan.", dns.TypeA, kid); len(m.Answer) != 3 || m.Answer[2].(*dns.A).A.String() != "10.1.1.1" {
		t.Fatalf("local alias: %v", m.Answer)
	}
}

// aliasBlocker rewrites every name but its target.
type aliasBlocker struct {
	nameBlocker
	target string
}

func (b aliasBlocker) Rewrite(name string, _, _ netip.Addr) (string, bool) {
	return b.target, dns.Fqdn(name) != b.target
}

// The target is validated like any answer, but the alias is not signed: the
// whole answer is never marked as validated.
func TestRewriteDNSSEC(t *testing.T) {
	_, val, _ := signedPair(t, dns.ED25519, "nsec3")
	val.SetBlocker(aliasBlocker{target: "www.maison.lan."})
	if m := askDO(val, "www.maison.lan", dns.TypeA); !m.AuthenticatedData {
		t.Fatalf("the target itself is signed: %v", m)
	}
	m := askDO(val, "search.example", dns.TypeA)
	if m.Rcode != dns.RcodeSuccess || m.AuthenticatedData || !hasRR(m.Answer, dns.TypeA) {
		t.Fatalf("rewritten: %v", m)
	}

	auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
	h := &tamperer{auth: auth}
	h.on.Store(true)
	val = validatingEngine(t, h, ksk, dnsconf.DefaultSettings())
	val.SetBlocker(aliasBlocker{target: "www.maison.lan."})
	if m := askDO(val, "search.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
		t.Fatalf("forged target served: %v", m)
	}
}
