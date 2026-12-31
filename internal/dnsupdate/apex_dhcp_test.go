package dnsupdate

import (
	"testing"

	"github.com/miekg/dns"
)

// The name "pc" has a DHCP record; an update adds a manual one, which goes
// first and hides it. What the tool added, it must be able to remove.
func TestUpdateRemovesItsOwnRecordOverDHCP(t *testing.T) {
	for name, del := range map[string]func(*dns.Msg){
		"rrset": func(m *dns.Msg) { m.RemoveRRset([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0")}) },
		"name":  func(m *dns.Msg) { m.RemoveName([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0")}) },
		// "delete then add", how external-dns and nsupdate scripts replace a value.
		"replace": func(m *dns.Msg) {
			m.RemoveRRset([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0")})
			m.Insert([]dns.RR{rr(t, "pc.maison.lan. 300 IN A 192.168.1.78")})
		},
		"twice": func(m *dns.Msg) {
			m.RemoveRRset([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0")})
			m.RemoveRRset([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0")})
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			m := update("maison.lan")
			m.Insert([]dns.RR{rr(t, "pc.maison.lan. 300 IN A 192.168.1.77")})
			wantRcode(t, e.full256(m), dns.RcodeSuccess, "add over the DHCP")
			if r := e.query("pc.maison.lan", dns.TypeA); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.168.1.77" {
				t.Fatalf("the manual record is not the one served: %v", r)
			}
			m = update("maison.lan")
			del(m)
			wantRcode(t, e.full256(m), dns.RcodeSuccess, "removal of the record the update added")
		})
	}
}

// RFC 2136 §3.2.3: the RRset asked for is compared with the one of the zone,
// that is what the server answers.
func TestPrerequisiteIgnoresHiddenDHCP(t *testing.T) {
	e := newEnv(t)
	m := update("maison.lan")
	m.Insert([]dns.RR{rr(t, "pc.maison.lan. 300 IN A 192.168.1.77")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "add over the DHCP")
	m = update("maison.lan")
	m.Used([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 192.168.1.77")})
	m.Insert([]dns.RR{rr(t, "ok.maison.lan. 300 IN A 192.168.1.79")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "pc A is exactly the RRset served")
}

// RFC 2136 §2.4.2 and §3.2.3: the SOA, and the NS the zone answers with when
// it has none of its own, are RRsets of the zone like the others.
func TestPrerequisiteOnApexSOAAndNS(t *testing.T) {
	for _, typ := range []uint16{dns.TypeSOA, dns.TypeNS} {
		t.Run(dns.TypeToString[typ], func(t *testing.T) {
			e := newEnv(t)
			served := e.query("maison.lan", typ).Answer
			if len(served) != 1 {
				t.Fatalf("answer: %v", served)
			}
			p := dns.Copy(served[0])
			p.Header().Ttl = 0
			m := update("maison.lan")
			m.Used([]dns.RR{p})
			m.Insert([]dns.RR{rr(t, "x.maison.lan. 300 IN A 192.168.1.79")})
			wantRcode(t, e.full256(m), dns.RcodeSuccess, "prerequisite equal to the answer "+served[0].String())
			m = update("maison.lan")
			m.RRsetUsed([]dns.RR{p})
			wantRcode(t, e.full256(m), dns.RcodeSuccess, "the RRset exists")
			switch x := p.(type) {
			case *dns.SOA:
				x.Serial-- // read before the last change
			case *dns.NS:
				x.Ns = "other.maison.lan."
			}
			m = update("maison.lan")
			m.Used([]dns.RR{p})
			wantRcode(t, e.full256(m), dns.RcodeNXRrset, "another value")
		})
	}
}
