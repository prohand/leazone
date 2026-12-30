package dnssrv

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// CAA, HTTPS and SVCB records are served, signed, and validate.
func TestNewTypesSigned(t *testing.T) {
	ksk, _ := dnssec.Generate("maison.lan", dnssec.KSK, dns.ECDSAP256SHA256)
	zsk, _ := dnssec.Generate("maison.lan", dnssec.ZSK, dns.ECDSAP256SHA256)
	ksk.State, zsk.State = dnssec.StateActive, dnssec.StateActive
	zones, recs := testZones()
	recs["z1"] = append(recs["z1"],
		&dnsconf.Record{Name: "@", Type: "CAA", Data: dnsconf.RecordData{Tag: "issue", Value: "letsencrypt.org"}},
		&dnsconf.Record{Name: "@", Type: "CAA", Data: dnsconf.RecordData{Flags: 128, Tag: "iodef", Value: "mailto:admin@maison.lan"}},
		&dnsconf.Record{Name: "www", Type: "HTTPS", Data: dnsconf.RecordData{Priority: 1, Target: ".", Params: "alpn=h2,h3 port=8443 ipv4hint=192.168.1.10"}},
		&dnsconf.Record{Name: "_dns", Type: "SVCB", Data: dnsconf.RecordData{Priority: 1, Target: "www.maison.lan.", Params: "alpn=h2 dohpath=/dns-query{?dns}"}},
		&dnsconf.Record{Name: "alias", Type: "HTTPS", Data: dnsconf.RecordData{Priority: 0, Target: "www.maison.lan."}},
	)
	auth := New(quiet, 0)
	auth.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": {ksk, zsk}}, NSECMode: map[string]string{"z1": "nsec3"}})
	auth.Load(zones, recs, nil, dnsconf.DefaultSettings())
	val := New(quiet, 0)
	val.SetTrustAnchors([]*dns.DS{ksk.DNSKEY.ToDS(dns.SHA256)})
	val.SetDNSSEC(DNSSECConfig{Validate: true})
	val.Load(nil, nil, []*dnsconf.Forwarder{fwd("f1", "", "udp", "127.0.0.1", startUDPTCP(t, auth))}, dnsconf.DefaultSettings())

	for _, c := range []struct {
		name  string
		qtype uint16
		n     int
	}{
		{"maison.lan", dns.TypeCAA, 2},
		{"www.maison.lan", dns.TypeHTTPS, 1},
		{"_dns.maison.lan", dns.TypeSVCB, 1},
		{"alias.maison.lan", dns.TypeHTTPS, 1},
	} {
		m := askDO(auth, c.name, c.qtype)
		if countRR(m.Answer, c.qtype) != c.n || !hasRR(m.Answer, dns.TypeRRSIG) {
			t.Fatalf("%s %s: %v", c.name, dns.TypeToString[c.qtype], m)
		}
		m = askDO(val, c.name, c.qtype)
		if m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData || countRR(m.Answer, c.qtype) != c.n {
			t.Errorf("%s %s: not validated: %v", c.name, dns.TypeToString[c.qtype], m)
		}
	}
	m := askDO(auth, "www.maison.lan", dns.TypeHTTPS)
	h := m.Answer[0].(*dns.HTTPS)
	if h.Priority != 1 || h.Target != "." || len(h.Value) != 3 || h.Value[0].Key() != dns.SVCB_ALPN || h.Value[1].Key() != dns.SVCB_PORT {
		t.Fatalf("HTTPS: %v", h)
	}
}

// A DNAME of a local zone redirects the names below it, in a signed zone too:
// the name of a lease below it is hidden, and no proof lists it.
func TestDNAMELocalZone(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		ksk, _ := dnssec.Generate("maison.lan", dnssec.KSK, dns.ECDSAP256SHA256)
		zsk, _ := dnssec.Generate("maison.lan", dnssec.ZSK, dns.ECDSAP256SHA256)
		ksk.State, zsk.State = dnssec.StateActive, dnssec.StateActive
		zones, recs := testZones()
		recs["z1"] = append(recs["z1"],
			&dnsconf.Record{Name: "ancien", Type: "DNAME", Data: dnsconf.RecordData{Target: "maison.lan."}},
			&dnsconf.Record{Name: "ancien", Type: "TXT", Data: dnsconf.RecordData{Text: "x"}},
			&dnsconf.Record{Name: "tel.ancien", Type: "A", Source: "dhcp", Data: dnsconf.RecordData{IP: "192.168.1.99"}},
			&dnsconf.Record{Name: "srv", Type: "SSHFP", Data: dnsconf.RecordData{Algorithm: 4, FingerprintType: 1, Fingerprint: "00112233445566778899aabbccddeeff00112233"}},
		)
		auth := New(quiet, 0)
		auth.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": {ksk, zsk}}, NSECMode: map[string]string{"z1": mode}})
		auth.Load(zones, recs, nil, dnsconf.DefaultSettings())
		val := New(quiet, 0)
		val.SetTrustAnchors([]*dns.DS{ksk.DNSKEY.ToDS(dns.SHA256)})
		val.SetDNSSEC(DNSSECConfig{Validate: true})
		val.Load(nil, nil, []*dnsconf.Forwarder{fwd("f1", "", "udp", "127.0.0.1", startUDPTCP(t, auth))}, dnsconf.DefaultSettings())

		for _, c := range []struct {
			name  string
			qtype uint16
			n     int
			rcode int
		}{
			{"www.ancien.maison.lan", dns.TypeA, 1, 0},
			{"tel.ancien.maison.lan", dns.TypeA, 0, dns.RcodeNameError},
			{"ancien.maison.lan", dns.TypeTXT, 1, 0},
			{"ancien.maison.lan", dns.TypeA, 0, 0},
			{"ancien.maison.lan", dns.TypeDNAME, 1, 0},
			{"srv.maison.lan", dns.TypeSSHFP, 1, 0},
		} {
			for who, m := range map[string]*dns.Msg{"auth": askDO(auth, c.name, c.qtype), "val": askDO(val, c.name, c.qtype)} {
				if m.Rcode != c.rcode || countRR(m.Answer, c.qtype) != c.n || who == "val" && !m.AuthenticatedData {
					t.Errorf("%s %s %s %s: %v", mode, who, c.name, dns.TypeToString[c.qtype], m)
				}
			}
		}
		z := auth.st.Load().zones.zones["maison.lan."]
		if z.sec.sigs["tel.ancien.maison.lan."] != nil {
			t.Errorf("%s: a hidden name is signed", mode)
		}
	}
}
