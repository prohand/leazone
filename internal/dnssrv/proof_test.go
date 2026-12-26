package dnssrv

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnssec"
)

// proofZone is a validator that already trusts the key of maison.lan, and
// what signs records with it. ds answers its DS queries (nil: they fail).
type proofZone struct {
	*validator
	t       *testing.T
	key     *dnssec.Key
	lookups int
}

func newProofZone(t *testing.T, alg uint8, ds func(z *proofZone, name string) *dns.Msg) *proofZone {
	t.Helper()
	k, err := dnssec.Generate("maison.lan", dnssec.KSK, alg)
	if err != nil {
		t.Fatal(err)
	}
	z := &proofZone{t: t, key: k}
	z.validator = newValidator([]*dns.DS{k.DNSKEY.ToDS(dns.SHA256)}, func(_ context.Context, name string, _ uint16) (*dns.Msg, error) {
		z.lookups++
		if ds == nil {
			return nil, errors.New("no DS here")
		}
		return ds(z, name), nil
	})
	z.keys["maison.lan."] = keyEntry{keys: zoneKeys([]*dns.DNSKEY{k.DNSKEY}), st: vSecure, exp: time.Now().Add(time.Hour)}
	return z
}

// signed returns records given as text with their signature, each one alone in
// its set. "owner=text" signs text, then renames it (wildcard expansion).
func (z *proofZone) signed(texts ...string) []dns.RR {
	z.t.Helper()
	var out []dns.RR
	for _, text := range texts {
		owner, rest, renamed := strings.Cut(text, "=")
		if !renamed {
			rest = text
		}
		rr := mustRR(z.t, rest)
		sig := signWith(z.t, z.key, rr)
		if renamed {
			rr.Header().Name, sig.Header().Name = owner, owner
		}
		out = append(out, rr, sig)
	}
	return out
}

const proofSOA = "maison.lan. 300 IN SOA ns.maison.lan. admin.maison.lan. 1 3600 600 604800 300"

// n3 is the NSEC3 of a name, up to the hash of next ("": just after its own).
func n3(name, next string, flags int, types string) string {
	h := dns.HashName(name, dns.SHA1, 0, "")
	n := h[:31] + string("0123456789ABCDEFGHIJKLMNOPQRSTUV"[(strings.IndexByte("0123456789ABCDEFGHIJKLMNOPQRSTUV", h[31])+1)%32])
	if next != "" {
		n = dns.HashName(next, dns.SHA1, 0, "")
	}
	return fmt.Sprintf("%s.maison.lan. 300 IN NSEC3 1 %d 0 - %s %s", h, flags, n, types)
}

// n3all covers every name but its own.
func n3all(name string, flags int, types string) string {
	h := dns.HashName(name, dns.SHA1, 0, "")
	return fmt.Sprintf("%s.maison.lan. 300 IN NSEC3 1 %d 0 - %s %s", h, flags, h, types)
}

func TestDNSSECProofs(t *testing.T) {
	const nx, ok = dns.RcodeNameError, dns.RcodeSuccess
	for _, c := range []struct {
		name   string
		q      string
		qtype  uint16
		rcode  int
		answer []string
		ns     []string
		want   vstatus
	}{
		{"nsec nxdomain", "login.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, "maison.lan. 300 IN NSEC www.maison.lan. SOA NS RRSIG NSEC"}, vSecure},
		// Records signed for "*", renamed so that they cover what they want.
		{"nsec of a wildcard renamed", "login.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, "lof.maison.lan.=*.maison.lan. 300 IN NSEC api.maison.lan. A RRSIG NSEC",
				"!.maison.lan.=*.maison.lan. 300 IN NSEC api.maison.lan. A RRSIG NSEC"}, vBogus},
		{"wildcard answer with a renamed nsec", "login.maison.lan.", dns.TypeA, ok,
			[]string{"login.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"},
			[]string{"lof.maison.lan.=*.maison.lan. 300 IN NSEC api.maison.lan. A RRSIG NSEC"}, vBogus},
		{"wildcard answer", "login.maison.lan.", dns.TypeA, ok,
			[]string{"login.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"},
			[]string{"api.maison.lan. 300 IN NSEC www.maison.lan. A RRSIG NSEC"}, vSecure},
		{"wildcard answer below two labels", "a.b.maison.lan.", dns.TypeA, ok,
			[]string{"a.b.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"},
			[]string{"api.maison.lan. 300 IN NSEC www.maison.lan. A RRSIG NSEC"}, vSecure},
		// The name is below a delegation, or below a name closer than the
		// parent of the wildcard.
		{"wildcard answer below a cut", "www.corp.maison.lan.", dns.TypeA, ok,
			[]string{"www.corp.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"},
			[]string{"corp.maison.lan. 300 IN NSEC zz.maison.lan. NS DS RRSIG NSEC"}, vBogus},
		{"wildcard answer below a closer name", "www.corp.maison.lan.", dns.TypeA, ok,
			[]string{"www.corp.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"},
			[]string{"corp.maison.lan. 300 IN NSEC zz.maison.lan. A RRSIG NSEC"}, vBogus},

		// NSEC of a zone signed online: \000 sorts before everything.
		{"minimal nsec", "2fa.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, `maison.lan. 300 IN NSEC \000.maison.lan. SOA NS RRSIG NSEC`}, vBogus},
		{"minimal nsec, nodata", "maison.lan.", dns.TypeTXT, ok, nil,
			[]string{proofSOA, `maison.lan. 300 IN NSEC \000.maison.lan. SOA NS RRSIG NSEC`}, vSecure},

		// An empty non-terminal exists.
		{"empty non-terminal", "ent.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, "a.maison.lan. 300 IN NSEC b.ent.maison.lan. A RRSIG NSEC"}, vSecure},
		{"empty non-terminal denied", "ent.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, "a.maison.lan. 300 IN NSEC b.ent.maison.lan. A RRSIG NSEC"}, vBogus},
		{"wildcard with only names below", "x.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, "maison.lan. 300 IN NSEC b.*.maison.lan. SOA RRSIG NSEC", "b.*.maison.lan. 300 IN NSEC maison.lan. A RRSIG NSEC"}, vBogus},

		{"nsec3 nxdomain", "login.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, n3all("maison.lan.", 0, "SOA NS RRSIG")}, vSecure},
		{"nsec3 of the name itself", "login.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, n3all("maison.lan.", 0, "SOA NS RRSIG"), n3("login.maison.lan.", "", 0, "A RRSIG")}, vBogus},
		{"nsec3 of the name below which it is", "a.login.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, n3("maison.lan.", "", 0, "SOA NS RRSIG"), n3("login.maison.lan.", "", 0, "A RRSIG")}, vBogus},
		// An alias is not followed for the NSEC type, only for the others.
		{"nsec3 nodata of an alias, type nsec", "login.maison.lan.", dns.TypeNSEC, ok, nil,
			[]string{proofSOA, n3("login.maison.lan.", "", 0, "CNAME RRSIG")}, vSecure},
		{"nsec3 nodata of an alias", "login.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, n3("login.maison.lan.", "", 0, "CNAME RRSIG")}, vBogus},
		{"nsec3 nodata of a wildcard alias, type nsec", "login.maison.lan.", dns.TypeNSEC, ok, nil,
			[]string{proofSOA, n3all("maison.lan.", 0, "SOA NS RRSIG"), n3("*.maison.lan.", "", 0, "CNAME RRSIG")}, vSecure},
		{"nsec3 nodata", "login.maison.lan.", dns.TypeTXT, ok, nil,
			[]string{proofSOA, n3("login.maison.lan.", "", 0, "A RRSIG")}, vSecure},
		{"nsec3 opt-out", "login.maison.lan.", dns.TypeA, nx, nil,
			[]string{proofSOA, n3all("maison.lan.", 1, "SOA NS RRSIG")}, vInsecure},
		{"nsec3 wildcard nodata", "login.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, n3all("maison.lan.", 0, "SOA NS RRSIG"), n3("*.maison.lan.", "", 0, "TXT RRSIG")}, vSecure},
		{"nsec3 wildcard nodata, opt-out", "login.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, n3all("maison.lan.", 1, "SOA NS RRSIG"), n3("*.maison.lan.", "", 1, "TXT RRSIG")}, vInsecure},
		{"nsec3 nodata of a wildcard with the type, opt-out", "login.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, n3all("maison.lan.", 1, "SOA NS RRSIG"), n3("*.maison.lan.", "", 1, "A RRSIG")}, vBogus},
		{"nsec3 nodata of a wildcard alias, opt-out", "login.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, n3all("maison.lan.", 1, "SOA NS RRSIG"), n3("*.maison.lan.", "", 1, "CNAME RRSIG")}, vBogus},
		// A name without records above an unsigned delegation has no NSEC3.
		{"nsec3 empty non-terminal, opt-out", "ent.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, n3all("maison.lan.", 1, "SOA NS RRSIG")}, vInsecure},
		{"nsec3 nodata without the name", "ent.maison.lan.", dns.TypeA, ok, nil,
			[]string{proofSOA, n3all("maison.lan.", 0, "SOA NS RRSIG")}, vBogus},

		{"nsec3 wildcard answer", "login.maison.lan.", dns.TypeA, ok,
			[]string{"login.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"}, []string{n3all("maison.lan.", 0, "SOA NS RRSIG")}, vSecure},
		{"nsec3 wildcard answer, opt-out", "login.maison.lan.", dns.TypeA, ok,
			[]string{"login.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"}, []string{n3all("maison.lan.", 1, "SOA NS RRSIG")}, vInsecure},
		{"nsec3 wildcard answer for a name that exists", "login.maison.lan.", dns.TypeA, ok,
			[]string{"login.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"}, []string{n3("login.maison.lan.", "", 0, "TXT RRSIG")}, vBogus},

		{"signed answer", "www.maison.lan.", dns.TypeA, ok, []string{"www.maison.lan. 300 IN A 192.0.2.1"}, nil, vSecure},
		{"wildcard asked for by its name", "*.maison.lan.", dns.TypeA, ok, []string{"*.maison.lan. 300 IN A 192.0.2.9"}, nil, vSecure},
		{"wildcard below another one", "*.dev.maison.lan.", dns.TypeA, ok,
			[]string{"*.dev.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9"}, nil, vBogus},
		// The order of the records of a chain means nothing.
		{"alias after its target", "alias.maison.lan.", dns.TypeA, ok,
			[]string{"www.maison.lan. 300 IN A 192.0.2.1", "web.maison.lan. 300 IN CNAME www.maison.lan.", "alias.maison.lan. 300 IN CNAME web.maison.lan."}, nil, vSecure},
		{"alias loop", "a.maison.lan.", dns.TypeA, ok,
			[]string{"b.maison.lan. 300 IN CNAME a.maison.lan.", "a.maison.lan. 300 IN CNAME b.maison.lan."}, nil, vBogus},
		{"signed answer called nxdomain", "www.maison.lan.", dns.TypeA, nx, []string{"www.maison.lan. 300 IN A 192.0.2.1"}, nil, vBogus},
	} {
		t.Run(c.name, func(t *testing.T) {
			z := newProofZone(t, dns.ED25519, nil)
			m := new(dns.Msg)
			m.Rcode, m.Answer, m.Ns = c.rcode, z.signed(c.answer...), z.signed(c.ns...)
			st, why := z.checkCached(context.Background(), dns.Question{Name: c.q, Qtype: c.qtype, Qclass: dns.ClassINET}, m, hold(m))
			if st != c.want {
				t.Fatalf("%s (%s), want %s", st, why, c.want)
			}
		})
	}
}

// nsecOnly answers a DS query: no DS, and a delegation for the names in cuts.
func nsecOnly(cuts ...string) func(z *proofZone, name string) *dns.Msg {
	return func(z *proofZone, name string) *dns.Msg {
		types := "A"
		for _, c := range cuts {
			if c == name {
				types = "NS"
			}
		}
		m := new(dns.Msg)
		m.Ns = z.signed(proofSOA, name+" 300 IN NSEC zz.maison.lan. "+types+" RRSIG NSEC")
		return m
	}
}

func TestDNSSECUnsignedDNAME(t *testing.T) {
	z := newProofZone(t, dns.ED25519, nsecOnly("old.maison.lan."))
	m := new(dns.Msg)
	m.Answer = []dns.RR{mustRR(t, "x.old.maison.lan. 300 IN DNAME evil.example.")}
	for _, qt := range []uint16{dns.TypeDNAME, dns.TypeANY} {
		if st, why := z.checkCached(context.Background(), dns.Question{Name: "x.old.maison.lan.", Qtype: qt, Qclass: dns.ClassINET}, m, hold(m)); st != vInsecure {
			t.Fatalf("unsigned DNAME: %s (%s)", st, why)
		}
	}
}

func TestCanonicalOrder(t *testing.T) {
	// RFC 4034 §6.1.
	names := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.",
		`\001.z.example.`, "*.z.example.", `\200.z.example.`}
	for i := range names {
		for j := range names {
			if got := canonicalCompare(names[i], names[j]); got < 0 != (i < j) || got == 0 != (i == j) {
				t.Errorf("%s / %s: %d", names[i], names[j], got)
			}
		}
	}
	if canonicalCompare(`\000.example.`, "1.example.") >= 0 || canonicalCompare(`a\ b.example.`, "a!.example.") >= 0 {
		t.Error("escaped labels out of order")
	}
	if p := parentName(`a\.b.example.`); p != "example." {
		t.Errorf("parent of an escaped dot: %s", p)
	}
}

// ---- limits ----

// badly adds n invalid signatures, that claim the real key, before the others.
func (z *proofZone) badly(n int, rrs []dns.RR) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if s, ok := rr.(*dns.RRSIG); ok {
			for range n {
				bad := dns.Copy(s).(*dns.RRSIG)
				bad.OrigTtl++
				out = append(out, bad)
			}
		}
		out = append(out, rr)
	}
	return out
}

// checkState is check with a look at what it used.
func (z *proofZone) checkState(q string, m *dns.Msg) (vstatus, string, *fetchState) {
	s := newFetchState()
	st, why := z.check(context.WithValue(context.Background(), fetchStateKey{}, s), q, dns.TypeA, m)
	return st, why, s
}

// The signatures checked are bounded for a whole answer, not for each set.
func TestValidationSignatureBudget(t *testing.T) {
	z := newProofZone(t, dns.ED25519, nil)
	m := new(dns.Msg)
	var ns []string
	for i := range 60 {
		m.Answer = append(m.Answer, z.signed(fmt.Sprintf("n%d.maison.lan.=*.maison.lan. 300 IN A 192.0.2.9", i))...)
		ns = append(ns, fmt.Sprintf("m%d.maison.lan. 300 IN NSEC zz.maison.lan. A RRSIG NSEC", i))
	}
	m.Ns = z.badly(maxVerifyPerSet, z.signed(ns...))
	_, _, s := z.checkState("n1.maison.lan.", m)
	if s.verified > maxVerify+1 || s.badSigs > maxVerifyFailed+1 || !s.over {
		t.Fatalf("%d checks, %d failed, stopped %v", s.verified, s.badSigs, s.over)
	}
	// The query fails, and nothing is remembered of it.
	q := dns.Question{Name: "n1.maison.lan.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	refused := false
	z.distrust = func(dns.Question) { refused = true }
	if st, why := z.checkCached(context.Background(), q, m, hold(m)); st != vBogus || why != errValidation.Error() || len(z.memo) != 0 || refused {
		t.Fatalf("%s (%s), %d verdicts kept, refused %v", st, why, len(z.memo), refused)
	}
}

// A long name: the DS walk is bounded, and shared by the sets of an answer.
func TestValidationLookupBudget(t *testing.T) {
	z := newProofZone(t, dns.ED25519, nsecOnly())
	deep := strings.Repeat("a.", 115) + "maison.lan."
	m := new(dns.Msg)
	m.Answer = []dns.RR{mustRR(t, deep+" 300 IN A 192.0.2.1")}
	if st, _, s := z.checkState(deep, m); st != vBogus || !s.over || z.lookups > maxLookups {
		t.Fatalf("%s after %d lookups, stopped %v", st, z.lookups, s.over)
	}

	// Many unsigned sets below one delegation: one walk.
	z = newProofZone(t, dns.ED25519, nsecOnly("sub.maison.lan."))
	m = new(dns.Msg)
	for i := range maxAnswerSets {
		m.Answer = append(m.Answer, mustRR(t, fmt.Sprintf("h%d.x.sub.maison.lan. 300 IN A 192.0.2.1", i)))
	}
	if st, why, _ := z.checkState("h1.x.sub.maison.lan.", m); st != vInsecure || z.lookups != 1 {
		t.Fatalf("%s (%s) after %d lookups", st, why, z.lookups)
	}
	m.Answer = append(m.Answer, mustRR(t, "one.more.sub.maison.lan. 300 IN A 192.0.2.1"))
	if st, _, _ := z.checkState("h1.x.sub.maison.lan.", m); st != vBogus {
		t.Fatal("answer with too many sets accepted")
	}
}

// What real zones need stays within the limits.
func TestValidationBudgetIsEnough(t *testing.T) {
	// An unsigned IPv6 reverse name, 32 labels below the signed zone, during a
	// key rollover (two signatures, one with a key not published yet).
	rev := strings.Repeat("a.", 32) + "maison.lan."
	last := "a." + strings.Repeat("a.", 28) + "maison.lan."
	z := newProofZone(t, dns.ED25519, nil)
	z.query = func(_ context.Context, name string, _ uint16) (*dns.Msg, error) {
		m := nsecOnly(last)(z, name)
		return m, nil
	}
	m := new(dns.Msg)
	m.Answer = []dns.RR{mustRR(t, rev+" 300 IN A 192.0.2.1")}
	if st, why, s := z.checkState(rev, m); st != vInsecure || s.over {
		t.Fatalf("reverse name: %s (%s) %+v", st, why, s)
	}

	// A chain of 10 aliases, each from a wildcard with its proof, and a large
	// set at the end.
	z = newProofZone(t, dns.ECDSAP256SHA256, nil)
	m = new(dns.Msg)
	for i := range 10 {
		m.Answer = append(m.Answer, z.signed(fmt.Sprintf("c%d.w%d.maison.lan.=*.w%d.maison.lan. 300 IN CNAME c%d.w%d.maison.lan.", i, i, i, i+1, i+1))...)
		m.Ns = append(m.Ns, z.badly(1, z.signed(fmt.Sprintf("a.w%d.maison.lan. 300 IN NSEC d.w%d.maison.lan. A RRSIG NSEC", i, i)))...)
	}
	var big []dns.RR
	for i := range 500 {
		big = append(big, mustRR(t, fmt.Sprintf("c10.w10.maison.lan. 300 IN A 10.0.%d.%d", i/256, i%256)))
	}
	m.Answer = append(append(m.Answer, big...), signWith(t, z.key, big...))
	if st, why, s := z.checkState("c0.w0.maison.lan.", m); st != vSecure || s.over {
		t.Fatalf("chain: %s (%s) %+v", st, why, s)
	}

	// NSEC3 with the most iterations accepted, at each of 10 labels.
	s := newFetchState()
	for i := range 10 {
		for j := range 6 {
			if s.hash(fmt.Sprintf("n%d.l%d.maison.lan.", j, i), &dns.NSEC3{Hash: dns.SHA1, Iterations: maxNSEC3Iterations, Salt: "aabbccdd"}) == "" {
				t.Fatal("NSEC3 hashes refused")
			}
		}
	}
}

// NSEC3 hashes are bounded, and a name is hashed once.
func TestNSEC3HashBudget(t *testing.T) {
	s := newFetchState()
	r := &dns.NSEC3{Hash: dns.SHA1, Iterations: maxNSEC3Iterations}
	for range 5000 {
		if s.hash("www.maison.lan.", r) == "" {
			t.Fatal("same name hashed again")
		}
	}
	for i := 0; !s.over; i++ {
		if s.hash(fmt.Sprintf("n%d.maison.lan.", i), r); i > maxHashRounds/maxNSEC3Iterations+1 {
			t.Fatal("hashes not bounded")
		}
	}
}

// A delegation with a flood of DS records is refused before any signature of
// the child is checked; repeated ones count once.
func TestDelegationDSLimits(t *testing.T) {
	child, err := dnssec.Generate("sub.maison.lan", dnssec.KSK, dns.ED25519)
	if err != nil {
		t.Fatal(err)
	}
	for _, flood := range []bool{false, true} {
		z := newProofZone(t, dns.ED25519, nil)
		var set []dns.RR
		for i := range 40 {
			ds := child.DNSKEY.ToDS(dns.SHA256)
			ds.Hdr = dns.RR_Header{Name: "sub.maison.lan.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 300}
			if flood {
				ds.KeyTag = uint16(i)
			}
			set = append(set, ds)
		}
		set = append(set, signWith(t, z.key, set...))
		key := dns.Copy(child.DNSKEY).(*dns.DNSKEY)
		key.Hdr = dns.RR_Header{Name: "sub.maison.lan.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300}
		sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: "sub.maison.lan.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
			Algorithm: child.Algorithm, KeyTag: child.KeyTag, SignerName: "sub.maison.lan."}
		sig.Inception, sig.Expiration = sigWindow(time.Now())
		if err := sig.Sign(child.Signer, []dns.RR{key}); err != nil {
			t.Fatal(err)
		}
		z.query = func(_ context.Context, _ string, qt uint16) (*dns.Msg, error) {
			m := new(dns.Msg)
			if m.Answer = set; qt == dns.TypeDNSKEY {
				m.Answer = []dns.RR{key, sig}
			}
			return m, nil
		}
		want := vSecure
		if flood {
			want = vBogus
		}
		if _, st, why := z.trustedKeys(context.Background(), "sub.maison.lan."); st != want {
			t.Fatalf("flood %v: %s (%s)", flood, st, why)
		}
	}
}

// The keys kept are bounded in bytes.
func TestKeyCacheBounded(t *testing.T) {
	v := newValidator(nil, nil)
	big := &dns.DNSKEY{PublicKey: strings.Repeat("A", maxPublicKeyText)}
	var keys []zoneKey
	for range maxZoneKeys {
		keys = append(keys, zoneKey{DNSKEY: big})
	}
	for i := range 1000 {
		v.keepKeys(fmt.Sprintf("z%d.", i), keyEntry{keys: keys, exp: time.Now().Add(time.Hour)})
	}
	sum := 0
	for _, e := range v.keys {
		sum += e.size
	}
	if v.keyBytes > maxKeyCacheBytes || v.keyBytes != sum || len(v.keys) == 0 {
		t.Fatalf("%d bytes counted, %d held, %d zones", v.keyBytes, sum, len(v.keys))
	}
}
