package dnssrv

import (
	"net"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// The private addresses given by the Internet are left out, not those of the
// exceptions, of the conditional forwarders and of the local zones.
func TestRebindProtection(t *testing.T) {
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		hdr := func(name string, typ uint16) dns.RR_Header {
			return dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: 300}
		}
		switch q.Qtype {
		case dns.TypeA:
			for _, ip := range []string{"192.168.1.1", "127.0.0.1", "100.64.0.1", "0.0.0.0", "198.51.100.7"} {
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr(q.Name, dns.TypeA), A: net.ParseIP(ip)})
			}
		case dns.TypeAAAA:
			for _, ip := range []string{"fd00::1", "::1", "fe80::1", "64:ff9b::c0a8:101", "2001:db8::7"} {
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr(q.Name, dns.TypeAAAA), AAAA: net.ParseIP(ip)})
			}
			// An IPv4 address written as IPv6.
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr(q.Name, dns.TypeAAAA), AAAA: net.ParseIP("::ffff:10.0.0.1").To16()})
		case dns.TypeHTTPS:
			m.Answer = append(m.Answer, &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(q.Name, dns.TypeHTTPS), Priority: 1, Target: ".",
				Value: []dns.SVCBKeyValue{&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("192.168.1.1").To4()}}}}})
		}
		_ = w.WriteMsg(m)
	})
	port := startUDPTCP(t, up)
	fwds := []*dnsconf.Forwarder{fwd("f1", "", "udp", "127.0.0.1", port), fwd("f2", "corp.example", "udp", "127.0.0.1", port)}
	z, r := testZones()
	st := dnsconf.DefaultSettings()
	e := New(quiet, 0)
	count := func(name string, typ uint16) int { return len(ask(t, e, name, typ, "192.168.1.2").Answer) }

	e.Load(z, r, fwds, st)
	if n := count("evil.example", dns.TypeA); n != 5 {
		t.Fatalf("off by default: %d records", n)
	}
	st.RebindProtection, st.RebindExceptions = true, []string{"plex.direct"}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	e.Load(z, r, fwds, st)
	for _, x := range []struct {
		name string
		typ  uint16
		want int
	}{
		{"evil.example", dns.TypeA, 1}, {"evil.example", dns.TypeAAAA, 1}, {"evil.example", dns.TypeHTTPS, 0},
		{"evil.example", dns.TypeA, 1}, // from the cache
		{"a.plex.direct", dns.TypeA, 5}, {"notplex.direct", dns.TypeA, 1},
		{"srv.corp.example", dns.TypeA, 5}, {"www.maison.lan", dns.TypeA, 1},
	} {
		if n := count(x.name, x.typ); n != x.want {
			t.Errorf("%s %s: %d records, want %d", x.name, dns.TypeToString[x.typ], n, x.want)
		}
	}
}
