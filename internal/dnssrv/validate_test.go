package dnssrv

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// signWith signs an RRset with a key of maison.lan (the KSK is a zone key:
// its signatures are as valid as the ZSK's).
func signWith(t *testing.T, k *dnssec.Key, set ...dns.RR) dns.RR {
	t.Helper()
	inc, exp := sigWindow(time.Now())
	h := set[0].Header()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: h.Ttl},
		Algorithm: k.Algorithm, KeyTag: k.KeyTag, SignerName: "maison.lan.", Inception: inc, Expiration: exp}
	if err := sig.Sign(k.Signer, set); err != nil {
		t.Error(err) // not Fatal: called by handlers too, which must return
	}
	return sig
}

// A NSEC(3) of a signed delegation (NS DS, no SOA) cannot deny a name
// below it: the child zone owns those names (RFC 6840 §4.1, RFC 5155 §8.3).
func TestDNSSECDelegationProofBelowCut(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		t.Run(mode, func(t *testing.T) {
			auth, _, ksk := signedPair(t, dns.ED25519, mode)
			h := &forger{auth: auth, target: "x.sub.maison.lan.", edit: func(resp *dns.Msg) {
				soa, _ := dns.NewRR("maison.lan. 300 IN SOA ns.maison.lan. admin.maison.lan. 2026010100 3600 600 604800 300")
				var den dns.RR
				if mode == "nsec" {
					den = &dns.NSEC{Hdr: dns.RR_Header{Name: "sub.maison.lan.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
						NextDomain: "www.maison.lan.", TypeBitMap: []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC}}
				} else {
					hs := dns.HashName("sub.maison.lan.", dns.SHA1, 0, "")
					den = &dns.NSEC3{Hdr: dns.RR_Header{Name: hs + ".maison.lan.", Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
						Hash: dns.SHA1, HashLength: 20, NextDomain: hs, TypeBitMap: []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG}}
				}
				resp.Answer, resp.Extra = nil, nil
				resp.Rcode = dns.RcodeNameError
				resp.Authoritative = true
				resp.Ns = []dns.RR{soa, signWith(t, ksk, soa), den, signWith(t, ksk, den)}
			}}
			val := validatingEngine(t, h, ksk, dnsconf.DefaultSettings())
			if m := askDO(val, "x.sub.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
				t.Fatalf("parent-side denial below a delegation accepted: %v", m)
			}
		})
	}
}

// A CNAME asked for (or within ANY) is a positive answer, not a link to
// follow towards a negative answer.
func TestDNSSECCNAMEAskedFor(t *testing.T) {
	_, val, _ := signedPair(t, dns.ED25519, "nsec")
	for _, qt := range []uint16{dns.TypeCNAME, dns.TypeANY} {
		m := askDO(val, "web.maison.lan", qt)
		if m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData || !hasRR(m.Answer, dns.TypeCNAME) {
			t.Fatalf("%s: %v", dns.TypeToString[qt], m)
		}
	}
}

// The CNAME synthesized from a signed DNAME is not signed itself (RFC 6672
// §5.3.1): the DNAME vouches for it, and for nothing else.
func TestDNSSECDNAMESynthesizedCNAME(t *testing.T) {
	for _, c := range []struct {
		target string
		ok     bool
	}{{"www.maison.lan.", true}, {"web.maison.lan.", false}} {
		auth, _, ksk := signedPair(t, dns.ED25519, "nsec")
		h := &forger{auth: auth, target: "www.old.maison.lan.", edit: func(resp *dns.Msg) {
			dname, _ := dns.NewRR("old.maison.lan. 300 IN DNAME maison.lan.")
			cname, _ := dns.NewRR("www.old.maison.lan. 300 IN CNAME " + c.target)
			resp.Answer = []dns.RR{dname, signWith(t, ksk, dname), cname}
			resp.Answer = append(resp.Answer, askDO(auth, "www.maison.lan", dns.TypeA).Answer...)
			resp.Ns, resp.Extra = nil, nil
			resp.Rcode = dns.RcodeSuccess
		}}
		val := validatingEngine(t, h, ksk, dnsconf.DefaultSettings())
		m := askDO(val, "www.old.maison.lan", dns.TypeA)
		if c.ok && (m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData || !hasRR(m.Answer, dns.TypeA)) {
			t.Fatalf("synthesized CNAME refused: %v", m)
		}
		if !c.ok && m.Rcode != dns.RcodeServerFailure {
			t.Fatalf("CNAME not matching the DNAME accepted: %v", m)
		}
	}
}

// The DS of a local child zone is answered by its local parent zone, with
// the parent's signatures and denial (RFC 4035 §3.1.4.1).
func TestDSAtChildApexFromParent(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		t.Run(mode, func(t *testing.T) {
			keys := map[string][]*dnssec.Key{}
			for id, name := range map[string]string{"z1": "maison.lan", "z2": "sub.maison.lan"} {
				for _, role := range []string{dnssec.KSK, dnssec.ZSK} {
					k, err := dnssec.Generate(name, role, dns.ED25519)
					if err != nil {
						t.Fatal(err)
					}
					k.State = dnssec.StateActive
					keys[id] = append(keys[id], k)
				}
			}
			auth := New(quiet, 0)
			auth.SetDNSSEC(DNSSECConfig{Keys: keys, NSECMode: map[string]string{"z1": mode, "z2": mode}})
			z, r := testZones()
			sub := &dnsconf.Zone{ID: "z2", Name: "sub.maison.lan", Kind: dnsconf.KindPrimary, TTL: 3600, Serial: 1, SOA: z[0].SOA}
			r["z2"] = []*dnsconf.Record{{Name: "host", Type: "A", Data: dnsconf.RecordData{IP: "192.168.1.60"}}}
			auth.Load(append(z, sub), r, nil, dnsconf.DefaultSettings())

			m := askDO(auth, "sub.maison.lan", dns.TypeDS)
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
				t.Fatalf("DS at the child apex: %v", m)
			}
			for _, rr := range m.Ns {
				if s, ok := rr.(*dns.RRSIG); ok && s.SignerName != "maison.lan." {
					t.Fatalf("DS denial signed by %s: %v", s.SignerName, m)
				}
				if rr.Header().Rrtype == dns.TypeSOA && rr.Header().Name != "maison.lan." {
					t.Fatalf("SOA of the child: %v", m)
				}
			}
			// Other types at the apex still come from the child.
			if m := askDO(auth, "sub.maison.lan", dns.TypeSOA); len(m.Answer) == 0 || m.Answer[0].Header().Name != "sub.maison.lan." {
				t.Fatalf("SOA of the child zone: %v", m)
			}
			val := validatingEngine(t, auth, keys["z1"][0], dnsconf.DefaultSettings())
			if m := askDO(val, "sub.maison.lan", dns.TypeDS); m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData {
				t.Fatalf("validated DS denial: %v", m)
			}
		})
	}
}

// A query of type NSEC (or RRSIG) in a signed zone gets the record, not a
// NODATA whose proof lists the type.
func TestDNSSECQueryNSECAndRRSIG(t *testing.T) {
	auth, val, _ := signedPair(t, dns.ED25519, "nsec")
	if m := askDO(val, "www.maison.lan", dns.TypeNSEC); m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData || !hasRR(m.Answer, dns.TypeNSEC) {
		t.Fatalf("NSEC query: %v", m)
	}
	m := askDO(auth, "www.maison.lan", dns.TypeRRSIG)
	if m.Rcode != dns.RcodeSuccess || countRR(m.Answer, dns.TypeRRSIG) < 3 { // A, AAAA, NSEC
		t.Fatalf("RRSIG query: %v", m)
	}
	for _, rr := range m.Answer {
		if rr.Header().Rrtype != dns.TypeRRSIG || rr.Header().Name != "www.maison.lan." {
			t.Fatalf("RRSIG answer: %v", m)
		}
	}
}

// KeyTrap: the signature checks of one RRset are bounded. A valid
// signature behind many failing ones (same key tag) is not reached.
func TestVerifySetBudget(t *testing.T) {
	k, err := dnssec.Generate("maison.lan", dnssec.ZSK, dns.ED25519)
	if err != nil {
		t.Fatal(err)
	}
	other, err := dnssec.Generate("maison.lan", dnssec.ZSK, dns.ED25519)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := dns.NewRR("www.maison.lan. 300 IN A 192.0.2.1")
	set := func(bad int) *rrset {
		s := &rrset{owner: "www.maison.lan.", t: dns.TypeA, rrs: []dns.RR{a}}
		for i := 0; i < bad; i++ {
			sig := signWith(t, other, a).(*dns.RRSIG)
			sig.KeyTag = k.KeyTag // claims the real key: fails to verify
			s.sigs = append(s.sigs, sig)
		}
		s.sigs = append(s.sigs, signWith(t, k, a).(*dns.RRSIG))
		return s
	}
	v := newValidator(nil, nil)
	keys := zoneKeys([]*dns.DNSKEY{k.DNSKEY})
	if v.verifySet(context.Background(), set(3), "maison.lan.", keys) == nil {
		t.Fatal("valid signature after 3 bad ones refused")
	}
	if v.verifySet(context.Background(), set(maxVerifyPerSet+2), "maison.lan.", keys) != nil {
		t.Fatal("signature checks not bounded")
	}
}

// Signatures asked for are not signed themselves: they are given, but not as
// validated, and only when they are those of the name.
func TestDNSSECSignaturesAskedFor(t *testing.T) {
	_, val, _ := signedPair(t, dns.ED25519, "nsec")
	m := askDO(val, "www.maison.lan", dns.TypeRRSIG)
	if m.Rcode != dns.RcodeSuccess || !hasRR(m.Answer, dns.TypeRRSIG) || m.AuthenticatedData || val.Stats().Bogus != 0 {
		t.Fatalf("signatures: %v", m)
	}
	z := newProofZone(t, dns.ED25519, nil)
	other := new(dns.Msg)
	other.Answer = z.signed("other.maison.lan. 300 IN A 192.0.2.1")[1:]
	if st, _, _ := z.checkState("www.maison.lan.", other); st != vBogus {
		t.Fatalf("signature of another name: %s", st)
	}
}
