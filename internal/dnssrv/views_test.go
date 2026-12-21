package dnssrv

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

func viewRecord(view, name, typ string, d dnsconf.RecordData) *dnsconf.Record {
	return &dnsconf.Record{Name: name, Type: typ, Data: d, ViewID: view}
}

// viewZones is testZones with records limited to the views "vpn" and "wide".
func viewZones() ([]*dnsconf.Zone, map[string][]*dnsconf.Record) {
	z, r := testZones()
	r["z1"] = append(r["z1"],
		viewRecord("vpn", "www", "A", dnsconf.RecordData{IP: "10.8.0.10"}),
		viewRecord("vpn", "www", "A", dnsconf.RecordData{IP: "10.8.0.11"}),
		viewRecord("vpn", "only.vpn", "A", dnsconf.RecordData{IP: "10.8.0.12"}),
		viewRecord("vpn", "x.dev", "A", dnsconf.RecordData{IP: "10.8.0.13"}),
		viewRecord("vpn", "ext", "A", dnsconf.RecordData{IP: "10.8.0.14"}), // a CNAME by default
		viewRecord("wide", "www", "CNAME", dnsconf.RecordData{Target: "app.dev.maison.lan."}),
		&dnsconf.Record{Name: "www", Type: "TXT", Data: dnsconf.RecordData{Text: "common"}},
		viewRecord("gone", "web", "A", dnsconf.RecordData{IP: "10.99.99.99"})) // unknown view: never served
	return z, r
}

var testViews = []*dnsconf.View{
	{ID: "wide", Name: "Large", Networks: []string{"10.0.0.0/8"}},
	{ID: "vpn", Name: "VPN", Networks: []string{"10.8.0.0/24", "fd00:8::/64"}},
}

func values(rrs []dns.RR) string {
	out := ""
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeRRSIG {
			out += dnsconf.RRValue(rr) + " "
		}
	}
	return out
}

func TestViews(t *testing.T) {
	e := New(quiet, 0)
	e.SetViews(testViews)
	z, r := viewZones()
	e.Load(z, r, nil, dnsconf.DefaultSettings())
	const lan, vpn, vpn6, wide = "192.168.1.2", "10.8.0.77", "fd00:8::5", "10.1.1.1"
	for _, c := range []struct {
		from, name string
		qtype      uint16
		rcode      int
		want       string
	}{
		{lan, "www", dns.TypeA, 0, "192.168.1.10 "},
		{vpn, "www", dns.TypeA, 0, "10.8.0.10 10.8.0.11 "},
		{"::ffff:10.8.0.77", "www", dns.TypeA, 0, "10.8.0.10 10.8.0.11 "},
		{vpn6, "WWW", dns.TypeA, 0, "10.8.0.10 10.8.0.11 "},
		// The default AAAA is an address of the LAN: not for the VPN.
		{lan, "www", dns.TypeAAAA, 0, "fd00::10 "},
		{vpn, "www", dns.TypeAAAA, 0, ""},
		{vpn, "www", dns.TypeTXT, 0, `"common" `},
		// The most specific network decides, for every name.
		{wide, "www", dns.TypeA, 0, "app.dev.maison.lan. 192.168.1.50 "},
		{wide, "only.vpn", dns.TypeA, dns.RcodeNameError, ""},
		// CNAME of the zone: its target is seen through the view too.
		{lan, "web", dns.TypeA, 0, "www.maison.lan. 192.168.1.10 "},
		{vpn, "web", dns.TypeA, 0, "www.maison.lan. 10.8.0.10 10.8.0.11 "},
		{vpn, "ext", dns.TypeA, 0, "10.8.0.14 "},
		// Names of a view only: absent for the others, parents included.
		{vpn, "only.vpn", dns.TypeA, 0, "10.8.0.12 "},
		{vpn, "vpn", dns.TypeA, 0, ""},
		{lan, "only.vpn", dns.TypeA, dns.RcodeNameError, ""},
		{lan, "vpn", dns.TypeA, dns.RcodeNameError, ""},
		{"203.0.113.9", "only.vpn", dns.TypeA, dns.RcodeNameError, ""},
		// ... and the wildcard applies as if they were not there.
		{vpn, "x.dev", dns.TypeA, 0, "10.8.0.13 "},
		{lan, "x.dev", dns.TypeA, 0, "192.168.1.50 "},
		{vpn, "y.dev", dns.TypeA, 0, "192.168.1.50 "},
	} {
		m := ask(t, e, c.name+".maison.lan", c.qtype, c.from)
		if m.Rcode != c.rcode || values(m.Answer) != c.want {
			t.Errorf("%s %s from %s: %s %q, want %q", c.name, dns.TypeToString[c.qtype], c.from, dns.RcodeToString[m.Rcode], values(m.Answer), c.want)
		}
	}
}

// Signed zones: the answers and the denials of each view validate.
func TestViewsSigned(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		for _, inView := range []bool{true, false} {
			_, _, ksk := signedPair(t, dns.ED25519, mode)
			zsk, _ := dnssec.Generate("maison.lan", dnssec.ZSK, dns.ED25519)
			zsk.State = dnssec.StateActive
			auth := New(quiet, 0)
			auth.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": {ksk, zsk}}, NSECMode: map[string]string{"z1": mode}})
			views := testViews
			if inView {
				views = append([]*dnsconf.View{}, &dnsconf.View{ID: "vpn", Networks: []string{"127.0.0.0/8"}})
			}
			auth.SetViews(views)
			z, r := viewZones()
			auth.Load(z, r, nil, dnsconf.DefaultSettings())
			val := validatingEngine(t, auth, ksk, dnsconf.DefaultSettings())

			www, only, onlyCode := "192.168.1.10 ", "", dns.RcodeNameError
			if inView {
				www, only, onlyCode = "10.8.0.10 10.8.0.11 ", "10.8.0.12 ", dns.RcodeSuccess
			}
			for _, c := range []struct {
				name  string
				qtype uint16
				rcode int
				want  string
			}{{"www", dns.TypeA, 0, www}, {"only.vpn", dns.TypeA, onlyCode, only}, {"nope", dns.TypeA, dns.RcodeNameError, ""},
				{"www", dns.TypeMX, 0, ""}, {"y.dev", dns.TypeA, 0, "192.168.1.50 "}, {"vpn", dns.TypeA, onlyCode, ""}} {
				m := askDO(val, c.name+".maison.lan", c.qtype)
				if m.Rcode != c.rcode || values(m.Answer) != c.want || !m.AuthenticatedData {
					t.Errorf("%s inView=%v %s: %v", mode, inView, c.name, m)
				}
			}
		}
	}
}
