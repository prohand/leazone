package dnssrv

import (
	"context"
	"runtime"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Limits of the DNSSEC validation of one client query, all its lookups
// included: the names, keys, signatures and denials come from the servers of
// the domain asked, which may be hostile (KeyTrap, CVE-2023-50387 and
// CVE-2023-50868). A long CNAME chain through signed zones, a key rollover or
// a reverse IPv6 name (32 labels) need less than half of each. Beyond, the
// query fails (SERVFAIL) and nothing is remembered of it.
const (
	validateTimeout  = 8 * time.Second
	maxLookups       = 80     // DS and DNSKEY sets asked for
	maxVerify        = 200    // signature checks (a set of n records counts for 1 + n/64)
	maxVerifyFailed  = 32     // of which failed
	maxHashRounds    = 100000 // SHA-1 computations for NSEC3
	maxAnswerSets    = 64     // record sets in an answer
	maxSigners       = 4      // zones an answer set may claim to be signed by
	maxDelegationDS  = 16     // distinct DS of a zone
	maxZoneKeys      = 64     // DNSKEY of a zone
	maxPublicKeyText = 1400   // base64 of the largest key used (RSA of 8192 bits)
	maxDenialsSeen   = 64     // NSEC(3) records looked at for one wildcard answer
	maxKeyZones      = 10000  // zones whose keys are kept
	maxKeyCacheBytes = 16 << 20
)

// fetchState is what one validation has used, and what went wrong with it.
type fetchState struct {
	failed bool // the upstreams failed
	local  bool // stopped here: too many queries running, or over the limits
	over   bool // over the limits above

	lookups, verified, badSigs, rounds int

	zones  map[string]zoneStep         // DS walk, by name
	denial map[denialKey]*dns.RRSIG    // checks of the authority section
	hashes map[nsec3Params]nsec3Hashes // NSEC3 hashes, by parameters
}

type denialKey struct {
	set    *rrset
	signer string
}

type nsec3Params struct {
	iterations uint16
	salt       string
}

type nsec3Hashes map[string]string // by name

type fetchStateKey struct{}

func newFetchState() *fetchState {
	return &fetchState{zones: map[string]zoneStep{}, denial: map[denialKey]*dns.RRSIG{}, hashes: map[nsec3Params]nsec3Hashes{}}
}

func fetchStateOf(ctx context.Context) *fetchState {
	if s, ok := ctx.Value(fetchStateKey{}).(*fetchState); ok {
		return s
	}
	return newFetchState()
}

// stop ends the validation: every later check fails.
func (s *fetchState) stop() { s.over, s.local = true, true }

// spend takes n from a counter limited to limit.
func (s *fetchState) spend(counter *int, n, limit int) bool {
	if s.over {
		return false
	}
	if *counter += n; *counter > limit {
		s.stop()
		return false
	}
	return true
}

// hash returns the NSEC3 hash of name, "" over the limits.
func (s *fetchState) hash(name string, r *dns.NSEC3) string {
	p := nsec3Params{r.Iterations, r.Salt}
	if h, ok := s.hashes[p][name]; ok {
		return h
	}
	if !s.spend(&s.rounds, (int(r.Iterations)+1)*(1+len(r.Salt)/128), maxHashRounds) {
		return ""
	}
	h := dns.HashName(name, dns.SHA1, r.Iterations, r.Salt)
	if s.hashes[p] == nil {
		s.hashes[p] = nsec3Hashes{}
	}
	s.hashes[p][name] = h
	return h
}

// zoneKey is a DNSKEY able to sign records, with its tag (KeyTag computes it
// again at each call).
type zoneKey struct {
	*dns.DNSKEY
	tag uint16
}

// zoneKeys keeps the usable keys of a set.
func zoneKeys(keys []*dns.DNSKEY) []zoneKey {
	var out []zoneKey
	for _, k := range keys {
		if k.Flags&dns.ZONE != 0 && k.Protocol == 3 && supportedAlg(k.Algorithm) && len(k.PublicKey) <= maxPublicKeyText {
			out = append(out, zoneKey{k, k.KeyTag()})
		}
	}
	return out
}

// newVerifySlots bounds the signatures checked at the same time, all queries
// together: whatever is asked, half of the processors stay free for the rest
// (cached answers, DHCP, web interface).
func newVerifySlots() chan struct{} {
	return make(chan struct{}, max(runtime.GOMAXPROCS(0)/2, 1))
}

// exact tells whether the set was signed under its own name. A signature
// made for "*.zone" is also valid once the records are renamed to any name of
// the zone: a denial record, DS or DNSKEY is never such an expansion.
func exact(s *rrset, sig *dns.RRSIG) bool {
	n := dns.CountLabel(s.owner)
	if strings.HasPrefix(s.owner, "*.") {
		n--
	}
	return int(sig.Labels) == n
}
