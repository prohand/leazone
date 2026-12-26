package dnssrv

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// wire gives the records as they come from the network (Rdlength set).
func wire(t *testing.T, lines ...string) []dns.RR {
	t.Helper()
	m := new(dns.Msg)
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	return m.Answer
}

const copySOA = "ex.lan. 300 IN SOA ns.ex.lan. a.ex.lan. 5 3600 600 86400 60"

func copyServer(t *testing.T, rrs []dns.RR) (*Engine, *ZoneCopy) {
	t.Helper()
	c, err := NewZoneCopy("ex.lan", rrs)
	if err != nil {
		t.Fatal(err)
	}
	c.SetExpiry(time.Now().Add(time.Hour))
	e := New(quiet, 0)
	e.SetSecondaries([]*Secondary{{ID: "s", Name: "ex.lan.", Copy: c}, {ID: "never", Name: "never.lan."}})
	e.Load(nil, nil, nil, dnsconf.DefaultSettings())
	return e, c
}

func askLocal(e *Engine, name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	r, _ := e.handle(context.Background(), q, netip.MustParseAddr("192.168.1.2"))
	return r
}

// The other server may send anything: nothing out of the zone, nothing that
// is not zone data, and no record left without its data (rdlength 0), which
// would crash the answers.
func TestZoneCopyHostile(t *testing.T) {
	rrs := wire(t, copySOA, "WWW.ex.lan. 300 IN A 192.0.2.1", "www.other.lan. 300 IN A 192.0.2.66", "x.ex.lan. 300 CH TXT \"no\"",
		"sub.ex.lan. 300 IN SOA ns.ex.lan. a.ex.lan. 5 3600 600 86400 60")
	for _, typ := range []uint16{dns.TypeCNAME, dns.TypeNS, dns.TypeA, dns.TypeDNAME, dns.TypeNSEC, dns.TypeRRSIG} {
		rr := dns.TypeToRR[typ]()
		*rr.Header() = dns.RR_Header{Name: "empty.ex.lan.", Rrtype: typ, Class: dns.ClassINET, Ttl: 1}
		rrs = append(rrs, rr)
	}
	rrs = append(rrs, &dns.OPT{Hdr: dns.RR_Header{Name: "ex.lan.", Rrtype: dns.TypeOPT, Class: dns.ClassINET, Rdlength: 4}})
	e, c := copyServer(t, rrs)
	if c.Len() != 2 {
		t.Fatalf("%d records kept", c.Len())
	}
	if r := askLocal(e, "www.ex.lan.", dns.TypeA); len(r.Answer) != 1 {
		t.Fatal(r)
	}
	for _, q := range []uint16{dns.TypeA, dns.TypeCNAME, dns.TypeANY, dns.TypeDS} {
		if r := askLocal(e, "x.empty.ex.lan.", q); r.Rcode != dns.RcodeNameError {
			t.Fatal(r)
		}
	}
	for name, bad := range map[string][]dns.RR{
		"no SOA":                    wire(t, "www.ex.lan. 300 IN A 192.0.2.1"),
		"signed without a chain":    wire(t, copySOA, "ex.lan. 300 IN DNSKEY 257 3 13 AAAA", "ex.lan. 300 IN RRSIG SOA 13 2 300 20370101000000 20250101000000 1 ex.lan. AAAA"),
		"NSEC3 parameters too high": wire(t, copySOA, "ex.lan. 300 IN DNSKEY 257 3 13 AAAA", "ex.lan. 300 IN RRSIG SOA 13 2 300 20370101000000 20250101000000 1 ex.lan. AAAA", "ex.lan. 0 IN NSEC3PARAM 1 0 60000 -"),
	} {
		if _, err := NewZoneCopy("ex.lan.", bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestZoneCopyDNAME(t *testing.T) {
	e, _ := copyServer(t, wire(t, copySOA, "old.ex.lan. 300 IN DNAME new.ex.lan.", "www.new.ex.lan. 300 IN A 192.0.2.4", "loop.ex.lan. 300 IN DNAME loop.ex.lan."))
	r := askLocal(e, "www.old.ex.lan.", dns.TypeA)
	if len(r.Answer) != 3 || r.Answer[1].(*dns.CNAME).Target != "www.new.ex.lan." || r.Answer[2].(*dns.A).A.String() != "192.0.2.4" {
		t.Fatal(r)
	}
	if r := askLocal(e, "old.ex.lan.", dns.TypeA); len(r.Answer) != 0 || r.Rcode != 0 {
		t.Fatal(r)
	}
	if r := askLocal(e, "a.loop.ex.lan.", dns.TypeA); len(r.Answer) > 20 {
		t.Fatal(r)
	}
}

// The highest cut wins: nothing below a delegation or a DNAME is of this zone,
// not even another delegation or DNAME.
func TestHighestCutWins(t *testing.T) {
	e, _ := copyServer(t, wire(t, copySOA,
		"up.ex.lan. 300 IN NS ns1.ex.org.", "low.up.ex.lan. 300 IN NS ns2.ex.org.", "red.up.ex.lan. 300 IN DNAME ex.org.",
		"alias.ex.lan. 300 IN DNAME new.ex.lan.", "x.alias.ex.lan. 300 IN NS ns3.ex.org.", "y.alias.ex.lan. 300 IN DNAME ex.org.",
		"*.new.ex.lan. 300 IN A 192.0.2.4"))
	for _, name := range []string{"low.up.ex.lan.", "a.low.up.ex.lan.", "a.red.up.ex.lan."} {
		for _, q := range []uint16{dns.TypeA, dns.TypeDS} {
			ref := e.st.Load().zones.zones["ex.lan."].referral(name, q)
			if ref == nil || len(ref.Ns) != 1 || ref.Ns[0].Header().Name != "up.ex.lan." {
				t.Errorf("%s %s: referral %v", name, dns.TypeToString[q], ref)
			}
		}
	}
	for _, name := range []string{"x.alias.ex.lan.", "a.x.alias.ex.lan.", "a.y.alias.ex.lan."} {
		r := askLocal(e, name, dns.TypeA)
		if len(r.Answer) != 3 || r.Answer[0].Header().Name != "alias.ex.lan." || r.Answer[2].(*dns.A).A.String() != "192.0.2.4" {
			t.Errorf("%s: %v", name, r)
		}
	}
	// The DS set of a delegation is still answered by this zone.
	if r := askLocal(e, "up.ex.lan.", dns.TypeDS); r.Rcode != dns.RcodeSuccess || len(r.Ns) != 1 || r.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Error(r)
	}
}

// "a.*.w" makes "*.w" exist without any record: the names it stands for have
// no data, they are not denied (RFC 4592 §2.2.2).
func TestEmptyWildcard(t *testing.T) {
	e, _ := copyServer(t, wire(t, copySOA, "a.*.w.ex.lan. 300 IN A 192.0.2.4"))
	for _, name := range []string{"x.w.ex.lan.", "x.y.w.ex.lan.", "*.w.ex.lan."} {
		for _, q := range []uint16{dns.TypeA, dns.TypeANY} {
			if r := askLocal(e, name, q); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
				t.Errorf("%s: %v", name, r)
			}
		}
	}
	if r := askLocal(e, "x.ex.lan.", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Error(r)
	}
}

// A zone without usable content fails: its names are not asked elsewhere.
func TestZoneCopyExpired(t *testing.T) {
	e, c := copyServer(t, wire(t, copySOA, "www.ex.lan. 300 IN A 192.0.2.1"))
	if r := askLocal(e, "www.never.lan.", dns.TypeA); r.Rcode != dns.RcodeServerFailure {
		t.Fatal(r)
	}
	c.SetExpiry(time.Now().Add(-time.Second))
	for _, q := range []uint16{dns.TypeA, dns.TypeSOA, dns.TypeANY} {
		if r := askLocal(e, "ex.lan.", q); r.Rcode != dns.RcodeServerFailure || len(r.Answer)+len(r.Ns) != 0 {
			t.Fatal(r)
		}
	}
}

func TestSerialNewer(t *testing.T) {
	for _, c := range []struct {
		a, b uint32
		want bool
	}{{2, 1, true}, {1, 2, false}, {1, 1, false}, {0, 0xffffffff, true}, {0xffffffff, 0, false}} {
		if got := SerialNewer(c.a, c.b); got != c.want {
			t.Errorf("%d > %d: %v", c.a, c.b, got)
		}
	}
}

// A dot inside a label (DNS-SD instance names) does not end it: no name exists
// between its two parts, and a wildcard still applies there.
func TestSecondaryEscapedDots(t *testing.T) {
	e, _ := copyServer(t, wire(t, copySOA, "ex.lan. 300 IN NS ns.ex.lan.", `mon\.nas._http._tcp.ex.lan. 300 IN SRV 0 0 80 www.ex.lan.`,
		`wa\.b.w.ex.lan. 300 IN A 192.0.2.5`, "*.w.ex.lan. 300 IN A 192.0.2.2"))
	for _, q := range []struct {
		name  string
		qtype uint16
		rcode int
		want  string
	}{
		{`mon\.nas._http._tcp`, dns.TypeSRV, dns.RcodeSuccess, "0 0 80 www.ex.lan."},
		{"nas._http._tcp", dns.TypeSRV, dns.RcodeNameError, ""},
		{"_http._tcp", dns.TypeSRV, dns.RcodeSuccess, ""},
		{`wa\.b.w`, dns.TypeA, dns.RcodeSuccess, "192.0.2.5"},
		{"b.w", dns.TypeA, dns.RcodeSuccess, "192.0.2.2"},
		{"wa.b.w", dns.TypeA, dns.RcodeSuccess, "192.0.2.2"},
	} {
		m := askLocal(e, q.name+".ex.lan.", q.qtype)
		if got := strings.TrimSpace(values(m.Answer)); m.Rcode != q.rcode || got != q.want {
			t.Errorf("%s: %s %q, want %q", q.name, dns.RcodeToString[m.Rcode], got, q.want)
		}
	}
}
