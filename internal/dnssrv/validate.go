package dnssrv

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DNSSEC validation of forwarded answers. The chain of trust is built from
// the root trust anchors with DS and DNSKEY queries sent to the forwarders
// (DO and CD bits set, so the forwarders return the raw signed data).
//
// Result: secure (AD bit), insecure (no AD: the zone is not signed, proven
// by a signed denial of its DS), bogus (SERVFAIL).

type vstatus int

const (
	vInsecure vstatus = iota
	vSecure
	vBogus
)

func (s vstatus) String() string {
	return [...]string{"insecure", "secure", "bogus"}[s]
}

// RootAnchors are the root zone KSK digests published by IANA
// (https://data.iana.org/root-anchors/root-anchors.xml).
var RootAnchors = []string{
	". 0 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
	". 0 IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
}

// maxNSEC3Iterations: above, the answer is treated as insecure (RFC 9276).
const maxNSEC3Iterations = 150

// CPU limits of the validation (KeyTrap, CVE-2023-50387 / CVE-2023-50868):
// a zone signed by an attacker can carry many keys with the same tag and
// many signatures per set, or many NSEC3 records to hash at every label.
// Real zones need a handful of each.
const (
	maxKeysPerTag     = 4 // keys tried for one signature
	maxVerifyPerSet   = 8 // signature checks for one RRset
	maxNSEC3PerAnswer = 8 // NSEC or NSEC3 records used in one denial proof
)

type keyEntry struct {
	keys []zoneKey
	st   vstatus
	why  string
	exp  time.Time
	size int // of the keys, in bytes
	// failed: the keys could not be fetched, which proves nothing.
	failed bool
}

// fetchFailTTL is how long a verdict due to records that could not be
// fetched is kept: enough not to ask again for every query, and no more, as
// the zone itself is fine.
const fetchFailTTL = 2 * time.Second

type validator struct {
	anchors []*dns.DS // all for the same owner (the root, or a test zone)
	query   func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error)
	now     func() time.Time
	// distrust is told of a question whose answer is bogus (nil: nobody).
	distrust func(q dns.Question)

	slots chan struct{} // signature checks running

	mu       sync.Mutex
	keys     map[string]keyEntry
	keyBytes int
	memo     map[string]memoEntry
}

type memoEntry struct {
	st  vstatus
	why string
	exp time.Time
}

func newValidator(anchors []*dns.DS, query func(context.Context, string, uint16) (*dns.Msg, error)) *validator {
	return &validator{anchors: anchors, query: query, now: time.Now, slots: newVerifySlots(), keys: map[string]keyEntry{}, memo: map[string]memoEntry{}}
}

// fetch asks for the DS or DNSKEY set of a zone. A failure of the upstreams
// (SERVFAIL...) is an error, noted in the state of ctx: it does not make the
// zone bogus.
func (v *validator) fetch(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	s := fetchStateOf(ctx)
	if !s.spend(&s.lookups, 1, maxLookups) {
		return nil, errValidation
	}
	r, err := v.query(ctx, name, qtype)
	if err == nil && r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		err = fmt.Errorf("réponse %s", dns.RcodeToString[r.Rcode])
	}
	if err != nil {
		if errors.Is(err, errBusy) || errors.Is(err, errLimited) {
			s.local = true
		} else if errors.Is(err, errQueryBudget) || ctx.Err() != nil {
			s.stop()
		} else {
			s.failed = true
		}
		return nil, err
	}
	return r, nil
}

// errValidation is returned for a validation over its limits.
var errValidation = errors.New("validation trop longue")

// refused tells that the answer to name/qtype is bogus.
func (v *validator) refused(name string, qtype, qclass uint16) {
	if v.distrust != nil {
		v.distrust(dns.Question{Name: dns.Fqdn(name), Qtype: qtype, Qclass: qclass})
	}
}

// ParseAnchors parses DS records in presentation format.
func ParseAnchors(lines []string) ([]*dns.DS, error) {
	var out []*dns.DS
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			return nil, err
		}
		ds, ok := rr.(*dns.DS)
		if !ok {
			return nil, fmt.Errorf("not a DS record: %s", l)
		}
		out = append(out, ds)
	}
	return out, nil
}

func (v *validator) anchorZone() string {
	if len(v.anchors) == 0 {
		return "."
	}
	return strings.ToLower(v.anchors[0].Hdr.Name)
}

// ---- helpers ----

type rrset struct {
	owner string
	t     uint16
	rrs   []dns.RR
	sigs  []*dns.RRSIG
}

// group splits a section into RRsets with their signatures.
func group(section []dns.RR) []*rrset {
	type key struct {
		o string
		t uint16
	}
	idx := map[key]*rrset{}
	var out []*rrset
	get := func(o string, t uint16) *rrset {
		k := key{strings.ToLower(o), t}
		if s := idx[k]; s != nil {
			return s
		}
		s := &rrset{owner: k.o, t: t}
		idx[k] = s
		out = append(out, s)
		return s
	}
	for _, rr := range section {
		switch r := rr.(type) {
		case *dns.RRSIG:
			s := get(r.Hdr.Name, r.TypeCovered)
			s.sigs = append(s.sigs, r)
		case *dns.OPT:
		default:
			s := get(rr.Header().Name, rr.Header().Rrtype)
			s.rrs = append(s.rrs, rr)
		}
	}
	// Drop signature-only sets.
	res := out[:0]
	for _, s := range out {
		if len(s.rrs) > 0 {
			res = append(res, s)
		}
	}
	return res
}

func supportedAlg(a uint8) bool {
	switch a {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}
	return false
}

// verifySet checks that one signature of the set is valid with one key and
// returns that signature (nil if none is valid). Callers that read fields of
// the signature (the label count of a wildcard expansion) must use the one
// returned: the other RRSIGs of the set are not authenticated.
func (v *validator) verifySet(ctx context.Context, s *rrset, signer string, keys []zoneKey) *dns.RRSIG {
	if !dns.IsSubDomain(signer, s.owner) {
		return nil
	}
	state := fetchStateOf(ctx)
	now := v.now()
	budget := maxVerifyPerSet
	for _, sig := range s.sigs {
		if !strings.EqualFold(sig.SignerName, signer) || !sig.ValidityPeriod(now) {
			continue
		}
		tried := 0
		for _, k := range keys {
			if k.tag != sig.KeyTag || k.Algorithm != sig.Algorithm {
				continue
			}
			if tried >= maxKeysPerTag || budget <= 0 {
				break
			}
			tried++
			budget--
			if !state.spend(&state.verified, 1+len(s.rrs)/64, maxVerify) {
				return nil
			}
			select {
			case v.slots <- struct{}{}:
			case <-ctx.Done():
				state.stop()
				return nil
			}
			err := sig.Verify(k.DNSKEY, s.rrs)
			<-v.slots
			if err == nil {
				return sig
			}
			if !state.spend(&state.badSigs, 1, maxVerifyFailed) {
				return nil
			}
		}
		if budget <= 0 {
			return nil
		}
	}
	return nil
}

// verifyExact tells whether the set is signed under its own name.
func (v *validator) verifyExact(ctx context.Context, s *rrset, signer string, keys []zoneKey) bool {
	sig := v.verifySet(ctx, s, signer, keys)
	return sig != nil && exact(s, sig)
}

// verifyDenial is verifyExact for a set of the authority section, checked
// once whatever the number of names it is a proof for.
func (v *validator) verifyDenial(ctx context.Context, s *rrset, signer string, keys []zoneKey) bool {
	state := fetchStateOf(ctx)
	k := denialKey{s, signer}
	sig, ok := state.denial[k]
	if !ok {
		sig = v.verifySet(ctx, s, signer, keys)
		state.denial[k] = sig
	}
	return sig != nil && exact(s, sig)
}

// signerOK tells whether signer may sign data at name: it must be name or
// one of its ancestors (strictly an ancestor when strict is set: a DS or
// its denial comes from the parent zone) and, when name is under the trust
// anchor, signer must be under it too. The signer name comes from the
// RRSIG, which the sender chooses: without these checks an answer could
// name an unrelated insecure zone as its signer and pass as "insecure".
func (v *validator) signerOK(signer, name string, strict bool) bool {
	signer, name = strings.ToLower(dns.Fqdn(signer)), strings.ToLower(dns.Fqdn(name))
	if !dns.IsSubDomain(signer, name) || (strict && signer == name) {
		return false
	}
	anchor := v.anchorZone()
	return !dns.IsSubDomain(anchor, name) || dns.IsSubDomain(anchor, signer)
}

// ---- chain of trust ----

// trustedKeys returns the validated DNSKEY set of a zone.
func (v *validator) trustedKeys(ctx context.Context, zone string) ([]zoneKey, vstatus, string) {
	zone = strings.ToLower(dns.Fqdn(zone))
	state := fetchStateOf(ctx)
	v.mu.Lock()
	if e, ok := v.keys[zone]; ok && v.now().Before(e.exp) {
		v.mu.Unlock()
		state.failed = state.failed || e.failed
		return e.keys, e.st, e.why
	}
	v.mu.Unlock()
	keys, st, why := v.fetchKeys(ctx, zone)
	ttl := 10 * time.Minute
	failed := st == vBogus && state.failed
	if st == vBogus {
		if ttl = time.Minute; failed {
			ttl = fetchFailTTL
		} else if !state.local {
			v.refused(zone, dns.TypeDS, dns.ClassINET)
			v.refused(zone, dns.TypeDNSKEY, dns.ClassINET)
		}
	}
	if ctx.Err() == nil && !state.over && !(st == vBogus && state.local) {
		v.keepKeys(zone, keyEntry{keys: keys, st: st, why: why, exp: v.now().Add(ttl), failed: failed})
	}
	return keys, st, why
}

// keepKeys remembers the keys of a zone, within a number of zones and of bytes.
func (v *validator) keepKeys(zone string, e keyEntry) {
	e.size = 200
	for _, k := range e.keys {
		e.size += 200 + len(k.PublicKey)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keyBytes += e.size - v.keys[zone].size
	v.keys[zone] = e
	if len(v.keys) <= maxKeyZones && v.keyBytes <= maxKeyCacheBytes {
		return
	}
	now := v.now()
	for z, old := range v.keys {
		if !now.Before(old.exp) {
			v.keyBytes -= old.size
			delete(v.keys, z)
		}
	}
	if len(v.keys) > maxKeyZones/2 || v.keyBytes > maxKeyCacheBytes/2 {
		v.keys, v.keyBytes = map[string]keyEntry{zone: e}, e.size
	}
}

func (v *validator) fetchKeys(ctx context.Context, zone string) ([]zoneKey, vstatus, string) {
	var dsSet []*dns.DS
	switch {
	case zone == v.anchorZone():
		dsSet = v.anchors
	case !dns.IsSubDomain(v.anchorZone(), zone):
		return nil, vInsecure, "hors de l'ancre de confiance"
	default:
		r, err := v.fetch(ctx, zone, dns.TypeDS)
		if err != nil {
			return nil, vBogus, "DS de " + zone + " : " + err.Error()
		}
		var set *rrset
		for _, s := range group(r.Answer) {
			if s.t == dns.TypeDS && s.owner == zone {
				set = s
			}
		}
		if set == nil {
			// No DS: the zone is insecure if the parent proves it.
			// Only a proven delegation without DS (or an NSEC3 opt-out span)
			// makes the zone insecure: a name that does not exist or is not
			// a zone cut is not a zone and cannot sign anything.
			neg := v.negative(ctx, zone, dns.TypeDS, r, group(r.Ns))
			if neg.st != vSecure {
				return nil, neg.st, neg.why
			}
			if neg.cut || neg.optOut {
				return nil, vInsecure, "pas de DS pour " + zone
			}
			return nil, vBogus, zone + " n'est pas une zone déléguée"
		}
		if len(set.sigs) == 0 {
			return nil, vBogus, "DS de " + zone + " non signé"
		}
		parent := strings.ToLower(set.sigs[0].SignerName)
		if !v.signerOK(parent, zone, true) {
			return nil, vBogus, "DS de " + zone + " signé par " + parent
		}
		pkeys, pst, why := v.trustedKeys(ctx, parent)
		if pst != vSecure {
			return nil, pst, why
		}
		if !v.verifyExact(ctx, set, parent, pkeys) {
			return nil, vBogus, "signature invalide du DS de " + zone
		}
		for _, rr := range set.rrs {
			ds := rr.(*dns.DS)
			if slices.ContainsFunc(dsSet, func(o *dns.DS) bool { return dns.IsDuplicate(o, ds) }) {
				continue
			}
			if len(dsSet) >= maxDelegationDS {
				return nil, vBogus, "trop de DS pour " + zone
			}
			dsSet = append(dsSet, ds)
		}
	}
	usable := false
	for _, ds := range dsSet {
		if supportedAlg(ds.Algorithm) && (ds.DigestType == dns.SHA1 || ds.DigestType == dns.SHA256 || ds.DigestType == dns.SHA384) {
			usable = true
		}
	}
	if !usable {
		return nil, vInsecure, "algorithme non pris en charge pour " + zone
	}
	r, err := v.fetch(ctx, zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, vBogus, "DNSKEY de " + zone + " : " + err.Error()
	}
	var set *rrset
	for _, s := range group(r.Answer) {
		if s.t == dns.TypeDNSKEY && s.owner == zone {
			set = s
		}
	}
	if set == nil {
		return nil, vBogus, "pas de DNSKEY pour " + zone
	}
	if len(set.rrs) > maxZoneKeys {
		return nil, vBogus, "trop de clés pour " + zone
	}
	var all []*dns.DNSKEY
	for _, rr := range set.rrs {
		all = append(all, rr.(*dns.DNSKEY))
	}
	keys := zoneKeys(all)
	tried := map[*dns.DNSKEY]bool{} // a key may have several DS (SHA-256, SHA-384)
	for _, ds := range dsSet {
		for _, k := range keys {
			if tried[k.DNSKEY] || k.tag != ds.KeyTag || k.Algorithm != ds.Algorithm {
				continue
			}
			d := k.ToDS(ds.DigestType)
			if d == nil || !strings.EqualFold(d.Digest, ds.Digest) {
				continue
			}
			tried[k.DNSKEY] = true
			if v.verifyExact(ctx, set, zone, []zoneKey{k}) {
				return keys, vSecure, ""
			}
		}
	}
	return nil, vBogus, "aucune clé de " + zone + " ne correspond au DS"
}

// zoneStatus tells whether name is in a signed zone, walking the DS chain
// from the trust anchor. It is used for answers without signatures.
func (v *validator) zoneStatus(ctx context.Context, name string) (vstatus, string) {
	name = strings.ToLower(dns.Fqdn(name))
	anchor := v.anchorZone()
	if !dns.IsSubDomain(anchor, name) {
		return vInsecure, ""
	}
	if _, st, why := v.trustedKeys(ctx, anchor); st != vSecure {
		return st, why
	}
	state := fetchStateOf(ctx)
	idx := dns.Split(name)
	for i := len(idx) - dns.CountLabel(anchor) - 1; i >= 0; i-- {
		a := name[idx[i]:]
		step, ok := state.zones[a]
		if !ok {
			step = v.zoneStep(ctx, a)
			state.zones[a] = step
		}
		if step.end {
			return step.st, step.why
		}
	}
	return vSecure, ""
}

// zoneStep is what the DS of one name tells of the names at and below it.
type zoneStep struct {
	st  vstatus
	why string
	end bool // no need to look further down
}

func (v *validator) zoneStep(ctx context.Context, a string) zoneStep {
	r, err := v.fetch(ctx, a, dns.TypeDS)
	if err != nil {
		return zoneStep{vBogus, "DS de " + a + " : " + err.Error(), true}
	}
	for _, s := range group(r.Answer) {
		if s.t == dns.TypeDS && s.owner == a {
			_, st, why := v.trustedKeys(ctx, a)
			return zoneStep{st, why, st != vSecure}
		}
	}
	neg := v.negative(ctx, a, dns.TypeDS, r, group(r.Ns))
	if neg.st != vSecure {
		if s := fetchStateOf(ctx); neg.st == vBogus && !s.failed && !s.local {
			v.refused(a, dns.TypeDS, dns.ClassINET)
		}
		return zoneStep{neg.st, neg.why, true}
	}
	if neg.cut || neg.optOut {
		return zoneStep{vInsecure, "délégation non signée : " + a, true}
	}
	return zoneStep{vSecure, "", neg.nxdomain}
}

// ---- denial of existence ----

type negResult struct {
	st       vstatus
	why      string
	cut      bool // name is a delegation (NS) without DS
	optOut   bool // NSEC3 opt-out span: unsigned delegations may exist
	nxdomain bool
}

func hasType(bitmap []uint16, t uint16) bool {
	for _, b := range bitmap {
		if b == t {
			return true
		}
	}
	return false
}

// commonAncestor returns the longest common suffix of two names.
func commonAncestor(a, b string) string {
	la, lb := dns.SplitDomainName(strings.ToLower(a)), dns.SplitDomainName(strings.ToLower(b))
	var common []string
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0 && la[i] == lb[j]; i, j = i-1, j-1 {
		common = append([]string{la[i]}, common...)
	}
	return dns.Fqdn(strings.Join(common, "."))
}

func nsecCovers(n *dns.NSEC, name string) bool {
	owner, next := strings.ToLower(n.Hdr.Name), strings.ToLower(n.NextDomain)
	if canonicalCompare(owner, name) >= 0 {
		return false
	}
	if canonicalCompare(next, owner) <= 0 { // last record of the chain
		return true
	}
	return canonicalCompare(name, next) < 0
}

// negative validates a NXDOMAIN or NODATA answer for name/qtype. sets is the
// authority section of m.
func (v *validator) negative(ctx context.Context, name string, qtype uint16, m *dns.Msg, sets []*rrset) negResult {
	name = strings.ToLower(dns.Fqdn(name))
	signer := ""
	// The parent of the trust anchor cannot be validated: the anchor itself
	// may deny its own DS (the root for "DS .").
	strict := qtype == dns.TypeDS && name != v.anchorZone()
	for _, s := range sets {
		for _, sig := range s.sigs {
			// The denial must come from the zone of name (from the parent
			// zone for a DS), not from a zone the sender picked. The deepest
			// one: the section may also hold the proofs of an earlier link
			// of a CNAME chain, signed by a parent zone.
			if c := strings.ToLower(sig.SignerName); v.signerOK(c, name, strict) && len(c) > len(signer) {
				signer = c
			}
		}
	}
	if signer == "" {
		return negResult{st: vBogus, why: "réponse négative non signée pour " + name}
	}
	keys, st, why := v.trustedKeys(ctx, signer)
	if st != vSecure {
		return negResult{st: st, why: why}
	}
	n := 0
	for _, s := range sets {
		if (s.t == dns.TypeNSEC || s.t == dns.TypeNSEC3) && signedBy(s, signer) {
			n += len(s.rrs)
		}
	}
	if n > maxNSEC3PerAnswer { // before any signature is checked
		return negResult{st: vBogus, why: "trop d'enregistrements NSEC ou NSEC3 dans la réponse"}
	}
	var nsecs []*dns.NSEC
	var nsec3s []*dns.NSEC3
	for _, s := range sets {
		switch s.t {
		case dns.TypeNSEC, dns.TypeNSEC3, dns.TypeSOA:
			if s.t == dns.TypeSOA && (s.owner != signer || !dns.IsSubDomain(s.owner, name)) {
				return negResult{st: vBogus, why: "SOA de " + s.owner + " dans la réponse pour " + name}
			}
			if s.t != dns.TypeSOA && !signedBy(s, signer) {
				continue // the proof of another zone of the chain: not used here
			}
			if !v.verifyDenial(ctx, s, signer, keys) {
				return negResult{st: vBogus, why: "signature invalide (" + dns.TypeToString[s.t] + " " + s.owner + ")"}
			}
			for _, rr := range s.rrs {
				switch r := rr.(type) {
				case *dns.NSEC:
					nsecs = append(nsecs, r)
				case *dns.NSEC3:
					nsec3s = append(nsec3s, r)
				}
			}
		}
	}
	nx := m.Rcode == dns.RcodeNameError
	res := negResult{st: vSecure, nxdomain: nx}
	switch {
	case len(nsecs) > 0:
		if v.nsecProof(name, qtype, nx, nsecs, &res) {
			return res
		}
	case len(nsec3s) > 0:
		for _, n := range nsec3s {
			if n.Iterations > maxNSEC3Iterations {
				return negResult{st: vInsecure, why: "NSEC3 avec trop d'itérations"}
			}
		}
		if v.nsec3Proof(ctx, name, signer, qtype, nx, nsec3s, &res) {
			return res
		}
	}
	return negResult{st: vBogus, why: "preuve de non-existence absente ou incomplète pour " + name}
}

// signedBy tells whether a signature of the set names signer.
func signedBy(s *rrset, signer string) bool {
	return slices.ContainsFunc(s.sigs, func(sig *dns.RRSIG) bool { return strings.EqualFold(sig.SignerName, signer) })
}

// delegationBitmap tells whether a NSEC(3) bitmap is the one of a zone cut
// (NS without SOA) or of a DNAME: such a record says nothing of the names
// below its owner (RFC 6840 §4.1, RFC 5155 §8.3, RFC 6672 §5.3.4).
func delegationBitmap(bitmap []uint16) bool {
	return hasType(bitmap, dns.TypeNS) && !hasType(bitmap, dns.TypeSOA) || hasType(bitmap, dns.TypeDNAME)
}

func (v *validator) nsecProof(name string, qtype uint16, nx bool, nsecs []*dns.NSEC, res *negResult) bool {
	for _, n := range nsecs {
		if o := strings.ToLower(n.Hdr.Name); o != name && dns.IsSubDomain(o, name) && delegationBitmap(n.TypeBitMap) {
			return false // name is below a delegation or a DNAME of the signer
		}
	}
	var cover *dns.NSEC
	for _, n := range nsecs {
		if strings.EqualFold(n.Hdr.Name, name) {
			if nx {
				return false // the name exists
			}
			if hasType(n.TypeBitMap, qtype) || hasType(n.TypeBitMap, dns.TypeCNAME) {
				return false
			}
			cut := hasType(n.TypeBitMap, dns.TypeNS) && !hasType(n.TypeBitMap, dns.TypeSOA)
			if cut && qtype != dns.TypeDS {
				return false // a parent-side NSEC says nothing of the child (RFC 6840 §4.1)
			}
			res.cut = cut
			return true
		}
		if nsecCovers(n, name) {
			cover = n
		}
	}
	if cover == nil {
		return false
	}
	if dns.IsSubDomain(name, strings.ToLower(cover.NextDomain)) {
		return !nx // empty non-terminal: the name exists, without records
	}
	ce := nsecEncloser(name, cover)
	wild := "*." + ce
	if ce == "." {
		wild = "*."
	}
	for _, n := range nsecs {
		if strings.EqualFold(n.Hdr.Name, wild) {
			// The wildcard exists: only a NODATA for this type is possible.
			return !nx && !hasType(n.TypeBitMap, qtype) && !hasType(n.TypeBitMap, dns.TypeCNAME)
		}
	}
	for _, n := range nsecs {
		// With a next name below the wildcard, the wildcard exists, without
		// any record: no data, whatever the type.
		if nsecCovers(n, wild) && nx != dns.IsSubDomain(wild, strings.ToLower(n.NextDomain)) {
			return true
		}
	}
	return false
}

// nsecEncloser returns the closest encloser of name, from the record that
// covers it.
func nsecEncloser(name string, cover *dns.NSEC) string {
	ce := commonAncestor(name, cover.Hdr.Name)
	if c2 := commonAncestor(name, cover.NextDomain); dns.CountLabel(c2) > dns.CountLabel(ce) {
		ce = c2
	}
	return ce
}

// nsec3Set is the NSEC3 records of one zone, with what is needed to compare
// them with names.
type nsec3Set struct {
	state *fetchState
	zone  string
	rrs   []*dns.NSEC3
}

func newNSEC3Set(state *fetchState, zone string, rrs []*dns.NSEC3) *nsec3Set {
	s := &nsec3Set{state: state, zone: zone}
	for _, r := range rrs {
		if r.Hash == dns.SHA1 && strings.EqualFold(parentName(r.Hdr.Name), zone) {
			s.rrs = append(s.rrs, r)
		}
	}
	return s
}

// match returns the record of name, which then exists.
func (s *nsec3Set) match(name string) *dns.NSEC3 {
	for _, r := range s.rrs {
		if h := s.state.hash(name, r); h != "" && h == ownerHash(r) {
			return r
		}
	}
	return nil
}

// cover returns a record proving that name does not exist. NSEC3.Cover of
// miekg/dns also accepts the record of the name itself, which proves the
// opposite.
func (s *nsec3Set) cover(name string) *dns.NSEC3 {
	for _, r := range s.rrs {
		h, owner, next := s.state.hash(name, r), ownerHash(r), strings.ToUpper(r.NextDomain)
		if h == "" || h == owner || h == next {
			continue
		}
		if owner < next && owner < h && h < next || owner >= next && (h > owner || h < next) {
			return r
		}
	}
	return nil
}

func ownerHash(r *dns.NSEC3) string {
	label, _, _ := strings.Cut(r.Hdr.Name, ".")
	return strings.ToUpper(label)
}

// hasOrAlias tells from the types of a name whether a query for qtype has an
// answer there: a record of this type, or an alias to follow. An alias is not
// followed for NSEC, which may be next to it (RFC 4035 §2.5): the servers of a
// zone with NSEC3 answer that there is none.
func hasOrAlias(types []uint16, qtype uint16) bool {
	return hasType(types, qtype) || qtype != dns.TypeNSEC && hasType(types, dns.TypeCNAME)
}

func (v *validator) nsec3Proof(ctx context.Context, name, zone string, qtype uint16, nx bool, rrs []*dns.NSEC3, res *negResult) bool {
	state := fetchStateOf(ctx)
	ns := newNSEC3Set(state, zone, rrs)
	if m := ns.match(name); m != nil {
		if nx {
			return false // the name exists
		}
		if hasOrAlias(m.TypeBitMap, qtype) {
			return false
		}
		cut := hasType(m.TypeBitMap, dns.TypeNS) && !hasType(m.TypeBitMap, dns.TypeSOA)
		if cut && qtype != dns.TypeDS {
			return false // a parent-side NSEC3 says nothing of the child (RFC 6840 §4.1)
		}
		res.cut = cut
		return true
	}
	// Closest encloser proof.
	next := name
	ce := ""
	var encloser *dns.NSEC3
	for a := parentName(name); dns.IsSubDomain(zone, a); a = parentName(a) {
		if encloser = ns.match(a); encloser != nil {
			ce = a
			break
		}
		if a == "." || state.over {
			break
		}
		next = a
	}
	if encloser == nil {
		return false
	}
	if delegationBitmap(encloser.TypeBitMap) {
		return false // the names below a delegation or a DNAME are not in this zone
	}
	c := ns.cover(next)
	if c == nil {
		return false
	}
	wild := "*." + ce
	if ce == "." {
		wild = "*."
	}
	if c.Flags&1 == 1 {
		// Opt-out: an unsigned delegation may be there, so the denial is
		// never secure (RFC 5155 §9.2).
		res.optOut = true
		if qtype == dns.TypeDS || nx {
			return true
		}
		// NODATA: of the wildcard, or of a name without records of its own
		// above an unsigned delegation, which has no NSEC3 (RFC 5155 §7.1).
		w := ns.match(wild)
		return w == nil || !hasOrAlias(w.TypeBitMap, qtype)
	}
	if nx {
		return ns.cover(wild) != nil
	}
	if w := ns.match(wild); w != nil {
		return !hasOrAlias(w.TypeBitMap, qtype)
	}
	return false
}

// ---- answers ----

// check validates a forwarded answer for qname/qtype.
func (v *validator) check(ctx context.Context, qname string, qtype uint16, m *dns.Msg) (vstatus, string) {
	return v.checkChain(ctx, qname, qtype, m, false)
}

// checkChain is check. With links, m only has the aliases of qname, which lead
// to a name answered elsewhere: there is nothing more to prove.
func (v *validator) checkChain(ctx context.Context, qname string, qtype uint16, m *dns.Msg, links bool) (vstatus, string) {
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return vInsecure, ""
	}
	result := vSecure
	sets, auth := group(m.Answer), group(m.Ns)
	if len(sets) > maxAnswerSets {
		return vBogus, "trop d'enregistrements différents dans la réponse"
	}
	var dnames []*dns.DNAME // validated DNAMEs of the answer
	for _, s := range sets {
		if s.t != dns.TypeDNAME {
			continue
		}
		if st, why := v.checkSet(ctx, s, auth); st == vBogus {
			return vBogus, why
		} else if st == vInsecure {
			result = vInsecure
		} else if st == vSecure {
			for _, rr := range s.rrs {
				dnames = append(dnames, rr.(*dns.DNAME))
			}
		}
	}
	cur, answered := lastName(strings.ToLower(dns.Fqdn(qname)), qtype, sets)
	if !answered && qtype == dns.TypeRRSIG && m.Rcode == dns.RcodeSuccess && (hasSignatures(m.Answer, qname) || hasSignatures(m.Answer, cur)) {
		// Signatures are not signed: they are given as they are, never as
		// validated (RFC 4035 §2.2).
		answered, result = true, vInsecure
	}
	for _, s := range sets {
		if s.t == dns.TypeDNAME {
			continue // checked above
		}
		if s.t == dns.TypeCNAME && len(s.rrs) == 1 && synthesized(s.rrs[0].(*dns.CNAME), dnames) {
			// The CNAME synthesized from a DNAME is not signed: the
			// validated DNAME vouches for it (RFC 6672 §5.3.1).
			continue
		}
		st, why := v.checkSet(ctx, s, auth)
		switch st {
		case vBogus:
			return vBogus, why
		case vInsecure:
			result = vInsecure
		}
	}
	if links {
		return result, ""
	}
	if answered {
		if result == vSecure && m.Rcode != dns.RcodeSuccess {
			// No signature covers the response code: signed records prove
			// that the name exists.
			return vBogus, "réponse NXDOMAIN pour un nom qui existe"
		}
		return result, ""
	}
	// Negative answer for the last name of the chain.
	// The signatures of other zones (wildcard proofs of the chain) say
	// nothing of it.
	hasSig := false
	for _, rr := range m.Ns {
		if s, ok := rr.(*dns.RRSIG); ok && v.signerOK(s.SignerName, cur, qtype == dns.TypeDS && cur != v.anchorZone()) {
			hasSig = true
		}
	}
	if !hasSig {
		return v.unsignedStatus(ctx, cur, "réponse négative non signée dans une zone signée : ")
	}
	neg := v.negative(ctx, cur, qtype, m, auth)
	if neg.st == vBogus {
		// After a CNAME, the only usable signature may be the proof of an
		// earlier link, in a parent of the unsigned zone of cur.
		if cur != strings.ToLower(dns.Fqdn(qname)) && qtype != dns.TypeDS {
			if st, _ := v.unsignedStatus(ctx, cur, ""); st == vInsecure {
				return vInsecure, ""
			}
		}
		return vBogus, neg.why
	}
	if neg.st == vInsecure {
		// The signer of the denial is insecure: the name is insecure only
		// if its own zone is (the signer could be any insecure zone).
		if st, why := v.unsignedStatus(ctx, cur, "réponse négative d'une zone non signée pour un nom d'une zone signée : "); st != vInsecure {
			return st, why
		}
		return vInsecure, ""
	}
	if neg.optOut || result == vInsecure {
		return vInsecure, ""
	}
	return vSecure, ""
}

// lastName follows the aliases of an answer from name, whatever the order of the
// records (RFC 1034 does not set one), and tells whether the name reached has
// records of type qtype. The asked type first: a CNAME asked for (or with ANY)
// is the answer, not a link to follow.
func lastName(name string, qtype uint16, sets []*rrset) (cur string, answered bool) {
	cur = name
	for range len(sets) + 1 { // more is a loop
		next := ""
		for _, s := range sets {
			switch {
			case s.owner != cur || len(s.rrs) == 0:
			case s.t == qtype || qtype == dns.TypeANY:
				return cur, true
			case s.t == dns.TypeCNAME:
				next = strings.ToLower(s.rrs[0].(*dns.CNAME).Target)
			}
		}
		if next == "" {
			break
		}
		cur = next
	}
	return cur, false
}

// hasSignatures tells whether name has a RRSIG in the answer.
func hasSignatures(answer []dns.RR, name string) bool {
	return slices.ContainsFunc(answer, func(rr dns.RR) bool {
		h := rr.Header()
		return h.Rrtype == dns.TypeRRSIG && strings.EqualFold(h.Name, name)
	})
}

// synthesized tells whether c is exactly the CNAME that one of the DNAMEs
// synthesizes for its owner (RFC 6672 §2.2).
func synthesized(c *dns.CNAME, dnames []*dns.DNAME) bool {
	owner, target := strings.ToLower(c.Hdr.Name), strings.ToLower(c.Target)
	for _, d := range dnames {
		do := strings.ToLower(d.Hdr.Name)
		if owner == do || !dns.IsSubDomain(do, owner) {
			continue
		}
		prefix := owner // with its trailing dot
		if do != "." {
			prefix = owner[:len(owner)-len(do)]
		}
		want := prefix + strings.ToLower(d.Target)
		if d.Target == "." {
			want = prefix
		}
		if target == want {
			return true
		}
	}
	return false
}

// checkSet validates one RRset of the answer section.
func (v *validator) checkSet(ctx context.Context, s *rrset, auth []*rrset) (vstatus, string) {
	// Candidate signers: the zone of the owner or one of its ancestors.
	var signers []string
	for _, sig := range s.sigs {
		c := strings.ToLower(sig.SignerName)
		if len(signers) < maxSigners && v.signerOK(c, s.owner, false) && !slices.Contains(signers, c) {
			signers = append(signers, c)
		}
	}
	for _, signer := range signers {
		keys, st, _ := v.trustedKeys(ctx, signer)
		if st != vSecure {
			continue
		}
		sig := v.verifySet(ctx, s, signer, keys)
		if sig == nil {
			continue
		}
		// Wildcard expansion: the exact name must be proven absent. The
		// label count is read from the signature that was verified.
		if labels := int(sig.Labels); !exact(s, sig) {
			ok, optOut := v.wildcardProof(ctx, s.owner, labels, signer, keys, auth)
			if !ok {
				return vBogus, "réponse par joker sans preuve : " + s.owner
			}
			if optOut {
				return vInsecure, "" // the name may be an unsigned delegation
			}
		}
		return vSecure, ""
	}
	// No signature verified: acceptable only if the zone of the owner is
	// insecure, whatever signer the RRSIGs claim.
	msg := "enregistrement non signé dans une zone signée : "
	if len(s.sigs) > 0 {
		msg = "signature invalide pour " + dns.TypeToString[s.t] + " "
	}
	return v.unsignedStatus(ctx, s.owner, msg)
}

// unsignedStatus is the verdict for data at name that no trusted key
// signed: insecure if name is in an unsigned zone, bogus otherwise.
func (v *validator) unsignedStatus(ctx context.Context, name, msg string) (vstatus, string) {
	st, why := v.zoneStatus(ctx, name)
	switch st {
	case vSecure:
		return vBogus, msg + name
	case vBogus:
		return vBogus, why
	}
	return vInsecure, ""
}

// memoKey identifies a question and the answer given for it. The verdict
// is bound to the content: another answer to the same question (the cache
// entry expired or was evicted, a forged reply) is validated again.
func memoKey(q dns.Question, h *heldMsg) string {
	key := strings.ToLower(q.Name) + "/" + strconv.Itoa(int(q.Qtype)) + "/" + h.digest()
	if h.next != "" {
		key += "/links" // see checkChain
	}
	return key
}

// wildcardProof tells whether the authority section proves that owner, an
// answer synthesized from a wildcard with the given label count (from the
// RRSIG), does not exist itself: a signed NSEC covering owner whose closest
// encloser is the parent of the wildcard, or a signed NSEC3 covering the next
// closer name (RFC 4035 §5.3.4, RFC 5155 §8.8). optOut tells that the NSEC3
// leaves room for an unsigned delegation (RFC 5155 §9.2).
func (v *validator) wildcardProof(ctx context.Context, owner string, labels int, signer string, keys []zoneKey, auth []*rrset) (ok, optOut bool) {
	idx := dns.Split(owner)
	if labels < 0 || labels >= len(idx) {
		return false, false
	}
	// The closest encloser has `labels` labels; the next closer one more.
	nextCloser := owner[idx[len(idx)-labels-1]:]
	state := fetchStateOf(ctx)
	seen := 0
	for _, a := range auth {
		if a.t != dns.TypeNSEC && a.t != dns.TypeNSEC3 || !signedBy(a, signer) {
			continue
		}
		for _, rr := range a.rrs {
			if seen++; seen > maxDenialsSeen {
				return false, false
			}
			switch r := rr.(type) {
			case *dns.NSEC:
				if nsecCovers(r, owner) && dns.CountLabel(nsecEncloser(owner, r)) == labels &&
					!(dns.IsSubDomain(a.owner, owner) && delegationBitmap(r.TypeBitMap)) && v.verifyDenial(ctx, a, signer, keys) {
					return true, false
				}
			case *dns.NSEC3:
				if r.Iterations <= maxNSEC3Iterations && newNSEC3Set(state, signer, []*dns.NSEC3{r}).cover(nextCloser) != nil &&
					v.verifyDenial(ctx, a, signer, keys) {
					return true, r.Flags&1 == 1
				}
			}
		}
	}
	return false, false
}

// checkCached is check with a short memory per question and answer (the
// forwarded answer usually comes from the cache, so it is checked once).
// h is the answer as received, of which m is a copy.
func (v *validator) checkCached(ctx context.Context, q dns.Question, m *dns.Msg, h *heldMsg) (vstatus, string) {
	key := memoKey(q, h)
	now := v.now()
	v.mu.Lock()
	e, ok := v.memo[key]
	v.mu.Unlock()
	if ok && now.Before(e.exp) {
		return e.st, e.why
	}
	state := newFetchState()
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, fetchStateKey{}, state), validateTimeout)
	defer cancel()
	st, why := v.checkChain(ctx, q.Name, q.Qtype, m, h.next != "")
	if state.over {
		return vBogus, errValidation.Error() // nothing to remember either
	}
	if st == vBogus && state.local {
		return st, why // too many queries here: nothing to remember
	}
	ttl := uint32(300)
	if h.digest() == "" {
		ttl = 0 // cannot be told from another answer
	}
	for _, rr := range append(append([]dns.RR{}, m.Answer...), m.Ns...) {
		ttl = min(ttl, rr.Header().Ttl)
	}
	if st == vBogus {
		if state.failed {
			ttl = min(ttl, uint32(fetchFailTTL/time.Second))
		} else {
			ttl = min(ttl, uint32(bogusTTL/time.Second))
			v.refused(q.Name, q.Qtype, q.Qclass)
		}
	}
	if ctx.Err() == nil && ttl > 0 {
		v.mu.Lock()
		if len(v.memo) > 20000 {
			v.memo = map[string]memoEntry{}
		}
		v.memo[key] = memoEntry{st, why, now.Add(time.Duration(ttl) * time.Second)}
		v.mu.Unlock()
	}
	return st, why
}

func (v *validator) flush() {
	v.mu.Lock()
	v.keys, v.keyBytes, v.memo = map[string]keyEntry{}, 0, map[string]memoEntry{}
	v.mu.Unlock()
}

// stripDNSSEC removes DNSSEC records a client did not ask for (no DO bit).
func stripDNSSEC(rrs []dns.RR, qtype uint16) []dns.RR {
	out := rrs[:0]
	for _, rr := range rrs {
		switch rr.Header().Rrtype {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
			if rr.Header().Rrtype != qtype {
				continue
			}
		}
		out = append(out, rr)
	}
	return out
}
