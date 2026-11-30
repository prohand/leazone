package dnssrv

import (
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
		t.Fatal(err)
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
