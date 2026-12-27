package dnssrv

import (
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// README workflow: exemple.fr signed here, its DS published in "fr"; a
// validating resolver uses Leazone as forwarder.
func TestApexDSFromParent(t *testing.T) {
	keys := func(zone string) (out []*dnssec.Key) {
		for _, role := range []string{dnssec.KSK, dnssec.ZSK} {
			k, err := dnssec.Generate(zone, role, dns.ED25519)
			if err != nil {
				t.Fatal(err)
			}
			k.State = dnssec.StateActive
			out = append(out, k)
		}
		return out
	}
	fr, ex := keys("fr"), keys("exemple.fr")
	soa := dnsconf.SOA{PrimaryNS: "ns.exemple.fr.", AdminEmail: "a@exemple.fr", Refresh: 3600, Retry: 600, Expire: 604800, Minimum: 300}
	zone := func(name string) []*dnsconf.Zone {
		return []*dnsconf.Zone{{ID: "z1", Name: name, Kind: dnsconf.KindPrimary, TTL: 300, Serial: 1, SOA: soa}}
	}
	parent := New(quiet, 0)
	parent.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": fr}, NSECMode: map[string]string{"z1": "nsec"}})
	parent.Load(zone("fr"), map[string][]*dnsconf.Record{"z1": {{Name: "exemple", Type: "NS", Data: dnsconf.RecordData{Host: "ns.exemple.fr."}}}}, nil, dnsconf.DefaultSettings())
	port := startUDPTCP(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if q := r.Question[0]; q.Qtype == dns.TypeDS && strings.EqualFold(q.Name, "exemple.fr.") {
			m := new(dns.Msg)
			m.SetReply(r)
			m.SetEdns0(4096, true)
			ds := ex[0].DNSKEY.ToDS(dns.SHA256)
			ds.Hdr = dns.RR_Header{Name: "exemple.fr.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 300}
			sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: "exemple.fr.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
				Algorithm: fr[1].Algorithm, KeyTag: fr[1].KeyTag, SignerName: "fr."}
			sig.Inception, sig.Expiration = sigWindow(time.Now())
			if err := sig.Sign(fr[1].Signer, []dns.RR{ds}); err != nil {
				t.Error(err)
			}
			m.Answer = []dns.RR{ds, sig}
			_ = w.WriteMsg(m)
			return
		}
		parent.ServeDNS(w, r)
	}))
	lea := New(quiet, 0)
	lea.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": ex}, NSECMode: map[string]string{"z1": "nsec"}})
	lea.Load(zone("exemple.fr"), map[string][]*dnsconf.Record{"z1": {{Name: "www", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.1"}}}},
		[]*dnsconf.Forwarder{fwd("g", "", "udp", "127.0.0.1", port)}, dnsconf.DefaultSettings())

	val := New(quiet, 0)
	val.SetTrustAnchors([]*dns.DS{fr[0].DNSKEY.ToDS(dns.SHA256)})
	val.SetDNSSEC(DNSSECConfig{Validate: true})
	val.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, lea))}, dnsconf.DefaultSettings())
	if m := askDO(val, "www.exemple.fr", dns.TypeA); m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData {
		t.Fatalf("not validated: %v", m)
	}
	// Not signed here, or for a client that may not recurse: the local answer.
	if m := ask(t, lea, "exemple.fr", dns.TypeDS, "203.0.113.7"); len(m.Answer) != 0 || !m.Authoritative {
		t.Errorf("client without recursion: %v", m)
	}
	lea.SetDNSSEC(DNSSECConfig{})
	lea.Load(zone("exemple.fr"), nil, []*dnsconf.Forwarder{fwd("g", "", "udp", "127.0.0.1", port)}, dnsconf.DefaultSettings())
	if m := ask(t, lea, "exemple.fr", dns.TypeDS, "192.168.1.2"); len(m.Answer) != 0 || !m.Authoritative {
		t.Errorf("zone not signed here: %v", m)
	}
}
