package dnssrv

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// The examples of RFC 6052 §2.4.
func TestDNS64Embed(t *testing.T) {
	for prefix, want := range map[string]string{
		"2001:db8::/32":         "2001:db8:c000:221::",
		"2001:db8:100::/40":     "2001:db8:1c0:2:21::",
		"2001:db8:122::/48":     "2001:db8:122:c000:2:2100::",
		"2001:db8:122:300::/56": "2001:db8:122:3c0:0:221::",
		"2001:db8:122:344::/64": "2001:db8:122:344:c0:2:2100::",
		"2001:db8:122:344::/96": "2001:db8:122:344::192.0.2.33",
		dnsconf.DNS64WellKnown:  "64:ff9b::192.0.2.33",
	} {
		st := dnsconf.DefaultSettings()
		st.DNS64, st.DNS64Prefix = true, prefix
		d := newDNS64(st)
		a := d.embed([4]byte{192, 0, 2, 33})
		if a != mustAddr(want) {
			t.Errorf("%s: %s, want %s", prefix, a, want)
		}
		if v4, ok := d.extract(a); !ok || v4 != mustAddr("192.0.2.33") {
			t.Errorf("%s: back to %s %v", prefix, v4, ok)
		}
		if rev, _ := dns.ReverseAddr(a.String()); !strings.HasSuffix(rev, "."+d.arpa) {
			t.Errorf("%s: %s is not in %s", prefix, rev, d.arpa)
		}
	}
	for _, bad := range []string{"", "64:ff9b::", "10.0.0.0/8", "2001:db8::/33", "2001:db8::/128", "fe80::/64", "::ffff:0:0/96", "::/96", "2001:db8:0:0:ff00::/96"} {
		if _, err := dnsconf.ParseDNS64Prefix(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func dns64Engine(t *testing.T, change func(*dnsconf.Settings)) *Engine {
	t.Helper()
	answers := map[string][]string{
		"v4.example. A":               {"v4.example. 900 IN A 192.0.2.1", "v4.example. 900 IN A 10.1.1.1"},
		"both.example. A":             {"both.example. 300 IN A 192.0.2.2"},
		"both.example. AAAA":          {"both.example. 300 IN AAAA 2001:db8::2"},
		"mapped.example. A":           {"mapped.example. 300 IN A 192.0.2.3"},
		"mapped.example. AAAA":        {"mapped.example. 300 IN AAAA ::ffff:192.0.2.3"},
		"alias.example. A":            {"alias.example. 60 IN CNAME v4.example.", "v4.example. 900 IN A 192.0.2.1"},
		"alias.example. AAAA":         {"alias.example. 60 IN CNAME v4.example."},
		"lan.example. A":              {"lan.example. 300 IN A 10.1.1.1"},
		"ipv4only.arpa. A":            {"ipv4only.arpa. 300 IN A 192.0.0.170", "ipv4only.arpa. 300 IN A 192.0.0.171"},
		"1.2.0.192.in-addr.arpa. PTR": {"1.2.0.192.in-addr.arpa. 300 IN PTR v4.example."},
		"blocked.example. A":          {"blocked.example. 300 IN A 192.0.2.9"},
	}
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if strings.HasPrefix(q.Name, "none.") {
			m.Rcode = dns.RcodeNameError
		}
		for _, l := range answers[strings.ToLower(q.Name)+" "+dns.TypeToString[q.Qtype]] {
			m.Answer = append(m.Answer, mustRR(t, l))
		}
		if len(m.Answer) == 0 || q.Name == "alias.example." && q.Qtype == dns.TypeAAAA {
			m.Ns = []dns.RR{mustRR(t, "example. 3600 IN SOA ns. h. 1 2 3 4 120")}
		}
		_ = w.WriteMsg(m)
	})
	e := New(quiet, 0)
	st := dnsconf.DefaultSettings()
	st.DNS64 = true
	if change != nil {
		change(&st)
	}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	z, recs := testZones()
	recs["z1"] = append(recs["z1"], &dnsconf.Record{Name: "v4only", Type: "A", Data: dnsconf.RecordData{IP: "192.168.1.60"}})
	e.Load(z, recs, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, st)
	return e
}

func aaaa(m *dns.Msg) string {
	var out []string
	for _, rr := range m.Answer {
		if v, ok := rr.(*dns.AAAA); ok {
			a, _ := netip.AddrFromSlice(v.AAAA)
			out = append(out, a.String())
		}
	}
	return strings.Join(out, " ")
}

func TestDNS64(t *testing.T) {
	e := dns64Engine(t, func(st *dnsconf.Settings) { st.DNS64Networks = []string{"fd00:64::/64"} })
	const v6, other = "fd00:64::5", "192.168.1.5"
	for _, c := range []struct{ name, client, want string }{
		{"v4.example", v6, "64:ff9b::c000:201"}, // without the private address: no gateway takes it
		{"v4.example", other, ""},
		{"both.example", v6, "2001:db8::2"},
		{"mapped.example", v6, "64:ff9b::c000:203"},
		{"alias.example", v6, "64:ff9b::c000:201"},
		{"lan.example", v6, ""},
		{"none.example", v6, ""},
		{"ipv4only.arpa", v6, "64:ff9b::c000:aa 64:ff9b::c000:ab"},
		{"www.maison.lan", v6, "fd00::10"},
		{"v4only.maison.lan", v6, ""}, // private, well-known prefix
	} {
		m := ask(t, e, c.name, dns.TypeAAAA, c.client)
		if got := aaaa(m); got != c.want {
			t.Errorf("%s from %s: %q, want %q", c.name, c.client, got, c.want)
		}
		if c.name == "none.example" && m.Rcode != dns.RcodeNameError {
			t.Errorf("none.example: %v", m)
		}
	}
	// The answer holds no longer than the one that says there is no AAAA.
	m := ask(t, e, "v4.example", dns.TypeAAAA, v6)
	if ttl := m.Answer[0].Header().Ttl; ttl > 120 || len(m.Ns) != 0 {
		t.Errorf("TTL %d, authority %v", ttl, m.Ns)
	}
	m = ask(t, e, "alias.example", dns.TypeAAAA, v6)
	if len(m.Answer) != 2 || m.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Errorf("alias: %v", m)
	}
	// A client that validates by itself gets the real answer.
	q := new(dns.Msg).SetQuestion("v4.example.", dns.TypeAAAA)
	q.SetEdns0(1232, true)
	q.CheckingDisabled = true
	if m, _ := e.handle(context.Background(), q, mustAddr(v6)); aaaa(m) != "" {
		t.Errorf("CD: %v", m)
	}
	// The question made here is not one of a client.
	before := e.Stats()
	ask(t, e, "v4.example", dns.TypeAAAA, v6)
	if s := e.Stats(); s.Forwarded+s.Local+s.Failed+s.Refused != before.Forwarded+before.Local+before.Failed+before.Refused {
		t.Errorf("counted twice: %+v, %+v", before, s)
	}

	// Reverse names lead to those of the IPv4 address.
	rev := func(ip, client string) *dns.Msg {
		n, _ := dns.ReverseAddr(ip)
		return ask(t, e, n, dns.TypePTR, client)
	}
	m = rev("64:ff9b::192.0.2.1", v6)
	if len(m.Answer) != 2 || m.Answer[0].(*dns.CNAME).Target != "1.2.0.192.in-addr.arpa." || m.Answer[1].(*dns.PTR).Ptr != "v4.example." ||
		!strings.HasSuffix(m.Question[0].Name, "ip6.arpa.") {
		t.Errorf("reverse: %v", m)
	}
	for _, c := range [][2]string{{"64:ff9b::192.0.2.1", other}, {"64:ff9b::10.1.1.1", v6}, {"64:ff9b:1::1", v6}} {
		if m := rev(c[0], c[1]); len(m.Answer) != 0 {
			t.Errorf("reverse %v: %v", c, m)
		}
	}
}

// With its own prefix, a network also reaches its IPv4-only devices.
func TestDNS64OwnPrefix(t *testing.T) {
	e := dns64Engine(t, func(st *dnsconf.Settings) { st.DNS64Prefix = "fd00:6464::/96" })
	if got := aaaa(ask(t, e, "v4only.maison.lan", dns.TypeAAAA, "192.168.1.5")); got != "fd00:6464::c0a8:13c" {
		t.Errorf("local name: %q", got)
	}
	if got := aaaa(ask(t, e, "v4.example", dns.TypeAAAA, "192.168.1.5")); got != "fd00:6464::c000:201 fd00:6464::a01:101" {
		t.Errorf("Internet: %q", got)
	}
}

// A blocked name stays blocked.
func TestDNS64Blocked(t *testing.T) {
	e := dns64Engine(t, nil)
	e.SetBlocker(nameBlocker("blocked.example."))
	m := ask(t, e, "blocked.example", dns.TypeAAAA, "192.168.1.5")
	if aaaa(m) != "" {
		t.Errorf("blocked: %v", m)
	}
}

// Another resolver gets what the zone says: it would give the made address to
// clients that cannot reach the gateway, and could not validate it.
func TestDNS64NotForResolvers(t *testing.T) {
	e := dns64Engine(t, func(st *dnsconf.Settings) { st.DNS64Prefix = "2001:db8:64::/96" })
	for _, c := range []struct {
		client string
		rd     bool
		want   string
	}{
		{"192.168.1.5", true, "2001:db8:64::c0a8:13c"},
		{"192.168.1.5", false, ""},
		{"203.0.113.9", true, ""},
	} {
		q := new(dns.Msg).SetQuestion("v4only.maison.lan.", dns.TypeAAAA)
		q.RecursionDesired = c.rd
		m, _ := e.handle(context.Background(), q, mustAddr(c.client))
		if got := aaaa(m); got != c.want || m.Rcode != dns.RcodeSuccess {
			t.Errorf("%s, RD %v: %q\n%v", c.client, c.rd, got, m)
		}
	}
}

// A failure of one of the two questions is not taken for "no address".
func TestDNS64Failures(t *testing.T) {
	soa := "example. 3600 IN SOA ns. h. 1 2 3 4 3600"
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		kind, _, _ := strings.Cut(strings.ToLower(q.Name), ".")
		bad := map[string]int{"servfail": dns.RcodeServerFailure, "notimp": dns.RcodeNotImplemented, "bogus": dns.RcodeServerFailure}
		if q.Qtype == dns.TypeA {
			bad = map[string]int{"afails": dns.RcodeServerFailure, "servfail2": dns.RcodeServerFailure}
		} else {
			bad["servfail2"] = dns.RcodeServerFailure
		}
		switch rc, failed := bad[kind]; {
		case failed:
			m.Rcode = rc
			if kind == "bogus" {
				m.SetEdns0(1232, true)
				m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeDNSBogus}}
			}
		case q.Qtype == dns.TypeA && kind != "none":
			m.Answer = []dns.RR{mustRR(t, q.Name+" 300 IN A 192.0.2.1")}
		default:
			m.Ns = []dns.RR{mustRR(t, soa)}
		}
		_ = w.WriteMsg(m)
	})
	e := New(quiet, 0)
	st := dnsconf.DefaultSettings()
	st.DNS64 = true
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, st)
	for _, c := range []struct {
		name  string
		rcode int
		want  string
	}{
		{"ok", dns.RcodeSuccess, "64:ff9b::c000:201"},
		{"none", dns.RcodeSuccess, ""},
		{"afails", dns.RcodeServerFailure, ""},              // not "no address"
		{"servfail", dns.RcodeSuccess, "64:ff9b::c000:201"}, // the server does not know AAAA
		{"notimp", dns.RcodeSuccess, "64:ff9b::c000:201"},   // same
		{"servfail2", dns.RcodeServerFailure, ""},           // both fail
		{"bogus", dns.RcodeServerFailure, ""},               // the name must fail
	} {
		m := ask(t, e, c.name+".example", dns.TypeAAAA, "192.168.1.2")
		if got := aaaa(m); got != c.want || m.Rcode != c.rcode {
			t.Errorf("%s: %s %q", c.name, dns.RcodeToString[m.Rcode], got)
		}
		if m.Rcode == dns.RcodeServerFailure && len(m.Ns) != 0 {
			t.Errorf("%s: an SOA would make the failure last: %v", c.name, m)
		}
	}
	// A client that validates by itself gets the real answer, reverse names too.
	rev, _ := dns.ReverseAddr("64:ff9b::192.0.2.1")
	q := new(dns.Msg).SetQuestion(rev, dns.TypePTR)
	q.SetEdns0(1232, true)
	q.CheckingDisabled = true
	if m, _ := e.handle(context.Background(), q, mustAddr("192.168.1.2")); len(m.Answer) != 0 {
		t.Errorf("made alias for a validating client: %v", m)
	}
}

// A private address hidden in the prefix of the gateway is a private address.
func TestDNS64Rebind(t *testing.T) {
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeAAAA {
			ip := map[string]string{"in.example.": "192.168.1.1", "loop.example.": "127.0.0.1", "out.example.": "192.0.2.1"}[strings.ToLower(r.Question[0].Name)]
			m.Answer = []dns.RR{mustRR(t, r.Question[0].Name+" 300 IN AAAA 2001:db8:64::"+ip)}
		}
		_ = w.WriteMsg(m)
	})
	e := New(quiet, 0)
	st := dnsconf.DefaultSettings()
	st.DNS64, st.DNS64Prefix, st.RebindProtection = true, "2001:db8:64::/96", true
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, st)
	for name, want := range map[string]string{"in.example": "", "loop.example": "", "out.example": "2001:db8:64::c000:201"} {
		if got := aaaa(ask(t, e, name, dns.TypeAAAA, "192.168.1.2")); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}
