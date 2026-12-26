package dnssrv

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

/*
 * Recursive resolution: instead of asking forwarders, Leazone asks the root
 * servers, follows the referrals down to the servers of the zone and
 * returns their answer (RFC 1034 §5.3.3, simplified).
 *
 * Protections against cache poisoning and loops:
 *   - random query id, source port (one socket per query) and case of the
 *     letters of the name, question checked;
 *   - only the records inside the zone of the server asked are kept
 *     (bailiwick); a CNAME leaving it is resolved again from its own zone;
 *   - glue is only taken for name servers inside the zone being left;
 *   - name servers with a private address (or one of this server) are not
 *     asked: any domain could make Leazone probe the local network;
 *   - limits on referrals, CNAME hops, nested name server lookups, queries
 *     and time for one resolution.
 *
 * The servers of a zone are only asked the part of the name they need to give
 * the referral (QNAME minimisation, RFC 9156): the root sees "com.", not the
 * host asked for. See minimise.go.
 */

const (
	iterTimeout     = 8 * time.Second         // one whole resolution
	iterTryTimeout  = 1500 * time.Millisecond // one server
	iterServerTries = 4                       // servers tried per step
	maxReferrals    = 24
	maxCNAMEHops    = 10
	maxNSDepth      = 4  // name server address lookups inside a lookup
	maxNSRetries    = 2  // name servers given up for others of the same zone
	maxNSLookups    = 5  // name servers without glue looked up for one delegation
	maxNSNames      = 12 // and for one resolution
	maxIterQueries  = 80
	// maxClientQueries bounds the queries sent for one client query, its
	// DNSSEC lookups included (each one is a resolution).
	maxClientQueries = 300
	maxNSSet         = 20 // name servers kept from a referral (13 for the root and com)
	maxServerAddrs   = 40 // addresses kept for a zone
	maxCuts          = 20000
	minCutTTL        = 60 * time.Second
	maxCutTTL        = 24 * time.Hour
)

// rootHints are the root servers (IANA named.root).
var rootHints = []string{
	"198.41.0.4", "2001:503:ba3e::2:30", // a
	"170.247.170.2", "2801:1b8:10::b", // b
	"192.33.4.12", "2001:500:2::c", // c
	"199.7.91.13", "2001:500:2d::d", // d
	"192.203.230.10", "2001:500:a8::e", // e
	"192.5.5.241", "2001:500:2f::f", // f
	"192.112.36.4", "2001:500:12::d0d", // g
	"198.97.190.53", "2001:500:1::53", // h
	"192.36.148.17", "2001:7fe::53", // i
	"192.58.128.30", "2001:503:c27::2:30", // j
	"193.0.14.129", "2001:7fd::1", // k
	"199.7.83.42", "2001:500:9f::42", // l
	"202.12.27.33", "2001:dc3::35", // m
}

// iterator resolves names from the root. It keeps the zone cuts it learns
// (zone -> name server addresses) between resolutions.
type iterator struct {
	roots    []netip.Addr
	port     uint16
	exchange func(ctx context.Context, m *dns.Msg, server netip.AddrPort) (*dns.Msg, error)
	// own tells the addresses this server listens on (nil: none).
	own func(netip.Addr) bool

	mu    sync.Mutex
	cuts  map[string]zoneCut
	inner map[string]time.Time // names that are no zone cut, until then
}

type zoneCut struct {
	addrs   []netip.Addr
	expires time.Time
}

func newIterator() *iterator {
	it := &iterator{port: 53, exchange: exchangeUDP, cuts: map[string]zoneCut{}, inner: map[string]time.Time{}}
	for _, s := range rootHints {
		it.roots = append(it.roots, netip.MustParseAddr(s))
	}
	return it
}

// exchangeUDP sends one query over UDP (a new socket, so a random source
// port), then over TCP when the answer is truncated.
func exchangeUDP(ctx context.Context, m *dns.Msg, server netip.AddrPort) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: iterTryTimeout, UDPSize: ednsSize}
	return exchangeDatagram(ctx, c, m, server.String(), 0, nil)
}

// flush forgets the learned zone cuts.
func (it *iterator) flush() {
	it.mu.Lock()
	it.cuts, it.inner = map[string]zoneCut{}, map[string]time.Time{}
	it.mu.Unlock()
}

// forget drops the zone cuts at, above and below a name.
func (it *iterator) forget(name string) {
	name = strings.ToLower(dns.Fqdn(name))
	it.mu.Lock()
	defer it.mu.Unlock()
	for z := range it.cuts {
		if dns.IsSubDomain(z, name) || dns.IsSubDomain(name, z) {
			delete(it.cuts, z)
		}
	}
	for n := range it.inner {
		if dns.IsSubDomain(n, name) || dns.IsSubDomain(name, n) {
			delete(it.inner, n)
		}
	}
}

// run is the budget of one resolution, and the servers that failed in it.
type run struct {
	queries int
	shared  *atomic.Int64 // left for the client query it is for (nil: no limit)
	nsNames int           // name servers still to be looked up
	dead    map[zoneServer]bool
	private bool // a name server was left out for its private address
	// elsewhere and next: see resolveUntil.
	elsewhere func(name string) bool
	next      string
}

// errQueryBudget is returned when a client query needs too many queries.
var errQueryBudget = errors.New("trop de requêtes pour une seule question")

// take counts one query to a server.
func (b *run) take() error {
	if b.queries <= 0 {
		return errors.New("trop de requêtes pour un seul nom")
	}
	if b.shared != nil && b.shared.Add(-1) < 0 {
		return errQueryBudget
	}
	b.queries--
	return nil
}

// giveBack undoes take: nothing was sent.
func (b *run) giveBack() {
	b.queries++
	if b.shared != nil {
		b.shared.Add(1)
	}
}

type zoneServer struct {
	zone string
	addr netip.Addr
}

// alive leaves out the servers that already failed for zone.
func (b *run) alive(zone string, addrs []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		if !b.dead[zoneServer{zone, a}] {
			out = append(out, a)
		}
	}
	return out
}

// resolve answers q (one question) like a forwarder would: answer, or
// NXDOMAIN / NODATA with the zone's SOA (and proofs when DO is set).
func (it *iterator) resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	r, _, err := it.resolveUntil(ctx, q, nil)
	return r, err
}

// resolveUntil is resolve, but stops at an alias to a name for which elsewhere
// is true: these servers know nothing of it. The answer is then the aliases that
// lead there, and next this name.
func (it *iterator) resolveUntil(ctx context.Context, q *dns.Msg, elsewhere func(name string) bool) (r *dns.Msg, next string, err error) {
	ctx, cancel := context.WithTimeout(ctx, iterTimeout)
	defer cancel()
	do := false
	if o := q.IsEdns0(); o != nil {
		do = o.Do()
	}
	b := &run{queries: maxIterQueries, nsNames: maxNSNames, dead: map[zoneServer]bool{}, elsewhere: elsewhere}
	if s, ok := ctx.Value(recursionSlotKey{}).(*recursionSlot); ok {
		b.shared = &s.queries
	}
	r, err = it.lookup(ctx, b, q.Question[0], do, 0)
	if err != nil {
		if b.private {
			err = fmt.Errorf("%w (serveur de noms à une adresse privée, non interrogé : ajoutez un redirecteur pour ce domaine)", err)
		}
		return nil, "", err
	}
	r.Id = q.Id
	r.Question = q.Question
	r.Response, r.RecursionAvailable, r.Authoritative = true, true, false
	return r, b.next, nil
}

// lookup resolves a question and follows the CNAME chain.
func (it *iterator) lookup(ctx context.Context, b *run, q dns.Question, do bool, depth int) (*dns.Msg, error) {
	var answer, proofs []dns.RR // proofs: denials of the links already followed (wildcard CNAME)
	name := q.Name
	for hop := 0; ; hop++ {
		r, err := it.query(ctx, b, dns.Question{Name: name, Qtype: q.Qtype, Qclass: q.Qclass}, do, depth)
		if err != nil {
			return nil, err
		}
		if depth == 0 && b.elsewhere != nil {
			// Even when this server gives the end of the chain: a zone may be
			// public with other addresses than ours.
			var links []dns.RR
			if links, b.next = chainUntil(r.Answer, name, q.Qtype, b.elsewhere); b.next != "" {
				r.Answer, r.Ns, r.Rcode = append(answer, links...), dns.Dedup(append(denials(r.Ns), proofs...), nil), dns.RcodeSuccess
				return r, nil
			}
		}
		answer = append(answer, r.Answer...)
		next := chainEnd(r.Answer, name, q.Qtype)
		if next == "" || hop >= maxCNAMEHops || r.Rcode != dns.RcodeSuccess {
			r.Answer = answer
			if len(proofs) > 0 {
				r.Ns = dns.Dedup(append(r.Ns, proofs...), nil)
			}
			return r, nil
		}
		proofs = append(proofs, denials(r.Ns)...)
		name = next
	}
}

// denials returns the NSEC and NSEC3 records of an authority section, with
// their signatures.
func denials(ns []dns.RR) []dns.RR {
	var out []dns.RR
	for _, rr := range ns {
		if t := coveredType(rr); t == dns.TypeNSEC || t == dns.TypeNSEC3 {
			out = append(out, rr)
		}
	}
	return out
}

// coveredType is the type of a record, or the one a signature covers.
func coveredType(rr dns.RR) uint16 {
	if s, ok := rr.(*dns.RRSIG); ok {
		return s.TypeCovered
	}
	return rr.Header().Rrtype
}

// chainUntil follows the aliases of answer from name to the first one that
// leads to a name for which elsewhere is true: it returns this name and the
// records that lead there, or "" when there is none before the end.
func chainUntil(answer []dns.RR, name string, qtype uint16, elsewhere func(name string) bool) (links []dns.RR, next string) {
	if qtype == dns.TypeCNAME || qtype == dns.TypeANY {
		return nil, ""
	}
	cur := name
	for i := 0; i <= maxCNAMEHops; i++ {
		target := ""
		for _, rr := range answer {
			h := rr.Header()
			t := coveredType(rr)
			own := strings.EqualFold(h.Name, cur)
			if own && h.Rrtype == qtype {
				return nil, ""
			}
			if c, ok := rr.(*dns.CNAME); ok && own {
				target = c.Target
			}
			// The DNAME that makes the alias comes with it.
			if own && t == dns.TypeCNAME || !own && t == dns.TypeDNAME && dns.IsSubDomain(h.Name, cur) {
				links = append(links, rr)
			}
		}
		if target == "" {
			return nil, ""
		}
		if elsewhere(target) {
			return dns.Dedup(links, nil), strings.ToLower(target)
		}
		cur = target
	}
	return nil, ""
}

// chainEnd follows the CNAME records of answer from name: it returns the
// name the chain ends on when that name has no record of type qtype in
// answer (to resolve next), or "" when the answer is complete.
func chainEnd(answer []dns.RR, name string, qtype uint16) string {
	if qtype == dns.TypeCNAME || qtype == dns.TypeANY {
		return ""
	}
	cur := name
	for i := 0; i <= maxCNAMEHops; i++ {
		var target string
		for _, rr := range answer {
			h := rr.Header()
			if !strings.EqualFold(h.Name, cur) {
				continue
			}
			if h.Rrtype == qtype {
				return ""
			}
			if c, ok := rr.(*dns.CNAME); ok {
				target = c.Target
			}
		}
		if target == "" {
			if cur == name {
				return ""
			}
			return cur
		}
		cur = target
	}
	return ""
}

// query resolves one name (no CNAME chasing) by following the referrals
// from the closest known zone cut. When the servers of a zone all fail, its
// parent is asked again: the zone may have moved, or have other servers than
// those kept.
func (it *iterator) query(ctx context.Context, b *run, q dns.Question, do bool, depth int) (*dns.Msg, error) {
	q.Name = dns.Fqdn(strings.ToLower(q.Name))
	zone, servers := it.closest(q.Name, q.Qtype == dns.TypeDS)
	var failed error // the first servers given up
	retries := 0
	short := 0 // queries for a part of the name
	for step := 0; step < maxReferrals+short; step++ {
		part := dns.Question{Name: it.nextName(q.Name, zone, short), Qtype: dns.TypeA, Qclass: q.Qclass}
		if part.Name == q.Name {
			part = q
		} else {
			short++
		}
		r, full, err := it.ask(ctx, b, zone, servers, part, q, do)
		if err != nil {
			if errors.Is(err, errQueryBudget) {
				return nil, err
			}
			if failed == nil {
				failed = err
			}
			if zone == "." || retries >= maxNSRetries || ctx.Err() != nil {
				return nil, failed
			}
			retries++
			zone, servers = it.closest(parentName(zone), false)
			continue
		}
		extra := r.Extra
		r.Answer = inZone(r.Answer, zone)
		r.Ns = inZone(r.Ns, zone)
		r.Extra = nil
		child, nsNames, ttl := referral(r.Ns, zone, q.Name)
		if r.Rcode == dns.RcodeNameError || len(r.Answer) > 0 || child == "" { // or NODATA
			if full || r.Rcode == dns.RcodeNameError && len(r.Answer) == 0 && wellRun(zone) {
				return r, nil // nothing exists below a name that does not
			}
			it.notCut(part.Name)
			continue
		}
		addrs := it.glue(b, extra, zone, nsNames)
		if alive := b.alive(child, addrs); len(alive) > 0 {
			addrs = alive
		} else {
			if len(addrs) > 0 {
				// Those with glue all failed: only the others may help.
				nsNames = slices.DeleteFunc(nsNames, func(n string) bool { return dns.IsSubDomain(zone, n) })
			}
			if addrs, err = it.nsAddresses(ctx, b, child, nsNames, do, depth); err != nil {
				if failed != nil && !errors.Is(err, errQueryBudget) {
					err = failed
				}
				return nil, err
			}
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("aucune adresse pour les serveurs de %s", child)
		}
		it.learn(child, addrs, ttl)
		zone, servers = child, addrs
	}
	return nil, errors.New("trop de délégations")
}

// inZone keeps the records whose owner is in zone.
func inZone(rrs []dns.RR, zone string) []dns.RR {
	out := rrs[:0:0]
	for _, rr := range rrs {
		if dns.IsSubDomain(zone, rr.Header().Name) {
			out = append(out, rr)
		}
	}
	return out
}

// referral finds the delegation in an authority section: a child zone below
// zone that contains qname, its name servers and the smallest NS TTL.
func referral(ns []dns.RR, zone, qname string) (child string, names []string, ttl uint32) {
	for _, rr := range ns {
		n, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		owner := strings.ToLower(n.Hdr.Name)
		if dns.CompareDomainName(owner, zone) == dns.CountLabel(owner) || !dns.IsSubDomain(owner, qname) {
			continue // same zone (or above), or not on the way to qname
		}
		if child == "" {
			child, ttl = owner, n.Hdr.Ttl
		}
		if owner != child {
			continue
		}
		if name := strings.ToLower(dns.Fqdn(n.Ns)); len(names) < maxNSSet && !slices.Contains(names, name) {
			names = append(names, name)
		}
		ttl = min(ttl, n.Hdr.Ttl)
	}
	return child, names, ttl
}

// glue returns the addresses given with a referral for the name servers
// that are inside zone (the server asked is authoritative for them).
func (it *iterator) glue(b *run, extra []dns.RR, zone string, names []string) []netip.Addr {
	var out []netip.Addr
	for _, n := range names {
		if dns.IsSubDomain(zone, n) {
			out = it.addresses(b, out, extra, n)
		}
	}
	return out
}

// nsAddresses resolves the addresses of the name servers of a delegation
// of child that came without usable glue, stopping at the first one that has
// some not known to fail.
func (it *iterator) nsAddresses(ctx context.Context, b *run, child string, names []string, do bool, depth int) ([]netip.Addr, error) {
	if depth >= maxNSDepth {
		return nil, errors.New("trop de serveurs de noms imbriqués")
	}
	var lastErr error
	for i, n := range shuffled(names) {
		if i >= maxNSLookups || b.nsNames <= 0 {
			break // each name may be one more query to somebody else's servers
		}
		b.nsNames--
		var out []netip.Addr
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
			r, err := it.lookup(ctx, b, dns.Question{Name: n, Qtype: t, Qclass: dns.ClassINET}, false, depth+1)
			if err != nil {
				lastErr = err
				if ctx.Err() != nil || b.queries <= 0 {
					return nil, err
				}
				continue
			}
			out = it.addresses(b, out, r.Answer, "")
		}
		if out = b.alive(child, out); len(out) > 0 {
			return out, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("serveurs de noms sans adresse")
	}
	return nil, lastErr
}

// addresses adds to out the A and AAAA of rrs (owned by name when not "")
// that may be asked, each one once.
func (it *iterator) addresses(b *run, out []netip.Addr, rrs []dns.RR, name string) []netip.Addr {
	for _, rr := range rrs {
		if len(out) >= maxServerAddrs {
			break
		}
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		default:
			continue
		}
		if name != "" && !strings.EqualFold(rr.Header().Name, name) {
			continue
		}
		a, ok := netip.AddrFromSlice(ip)
		if a = a.Unmap(); !ok || !usableServer(a) || slices.Contains(out, a) {
			continue
		}
		if privateServer(a) || it.own != nil && it.own(a) {
			b.private = true
			continue
		}
		out = append(out, a)
	}
	return out
}

// usableServer refuses the addresses that are no server's.
func usableServer(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback() && !a.IsLinkLocalUnicast()
}

// privateServer tells the addresses of the local networks: a public
// delegation must not send us there. An internal domain has a conditional
// forwarder, which does not come here.
func privateServer(a netip.Addr) bool { return a.IsPrivate() || cgnat.Contains(a) }

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// closest returns the deepest known zone cut above name (strictly above it
// for DS, which the parent zone holds), else the root.
func (it *iterator) closest(name string, ds bool) (string, []netip.Addr) {
	now := time.Now()
	it.mu.Lock()
	defer it.mu.Unlock()
	n := name
	if ds {
		n = parentName(n)
	}
	for ; n != "."; n = parentName(n) {
		if c, ok := it.cuts[n]; ok {
			if now.Before(c.expires) {
				return n, c.addrs
			}
			delete(it.cuts, n)
		}
	}
	return ".", it.roots
}

// learn keeps a zone cut for its NS TTL (bounded).
func (it *iterator) learn(zone string, addrs []netip.Addr, ttl uint32) {
	d := min(max(time.Duration(ttl)*time.Second, minCutTTL), maxCutTTL)
	it.mu.Lock()
	defer it.mu.Unlock()
	if len(it.cuts) >= maxCuts {
		it.cuts = map[string]zoneCut{}
	}
	it.cuts[zone] = zoneCut{addrs: addrs, expires: time.Now().Add(d)}
}

// shuffled returns a copy of names in random order.
func shuffled[T any](list []T) []T {
	out := append([]T(nil), list...)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// ask sends part, a query for the end of the name of q or q itself, to the
// servers of zone (IPv4 first, random order) until one gives a usable answer.
// Once one failed to answer a part, q is sent instead, unless zone is well
// run. full tells that the answer is the one to q.
func (it *iterator) ask(ctx context.Context, b *run, zone string, servers []netip.Addr, part, q dns.Question, do bool) (r *dns.Msg, full bool, err error) {
	var v4, v6 []netip.Addr
	for _, a := range b.alive(zone, servers) {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	order := append(shuffled(v4), shuffled(v6)...)
	var lastErr error
	tries := 0
	for i := 0; i < len(order); {
		a := order[i]
		if tries >= iterServerTries {
			break
		}
		if ctx.Err() != nil {
			break
		}
		if err := b.take(); err != nil {
			return nil, false, err
		}
		b.dead[zoneServer{zone, a}] = true // until it gives a usable answer
		r, err := it.askServer(ctx, b, zone, a, part, q.Name, do)
		if err == nil {
			delete(b.dead, zoneServer{zone, a})
			return r, part == q, nil
		}
		lastErr = fmt.Errorf("%s : %s", a, humanError(err))
		if errors.Is(err, syscall.ENETUNREACH) {
			// Nothing was sent (host without IPv4): not a try, or the
			// IPv6 servers would never have theirs.
			b.giveBack()
			i++
			continue
		}
		if part != q && !wellRun(zone) {
			part = q
			if errors.Is(err, errBadAnswer) {
				continue // the same server may answer the whole question
			}
			order = append(order, a) // idem, after the others: it is slow or dead
		}
		i++
		tries++
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, false, fmt.Errorf("serveurs %s : %w", zoneLabel(zone), lastErr)
}

// errBadAnswer is an answer of a server that is of no use.
var errBadAnswer = errors.New("réponse inutilisable")

type badAnswer string

func (b badAnswer) Error() string        { return string(b) }
func (b badAnswer) Is(target error) bool { return target == errBadAnswer }

// askServer sends q to one server of zone; name is the whole name to resolve.
func (it *iterator) askServer(ctx context.Context, b *run, zone string, a netip.Addr, q dns.Question, name string, do bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(q.Name, q.Qtype)
	m.Question[0].Qclass = q.Qclass
	m.RecursionDesired = false
	m.SetEdns0(ednsSize, do)
	ctx, cancel := context.WithTimeout(ctx, iterTryTimeout)
	defer cancel()
	r, err := it.exchange(ctx, m, netip.AddrPortFrom(a, it.port))
	if err == nil && r.Id == m.Id && notUnderstood(r) && r.IsEdns0() == nil && b.take() == nil {
		// A server older than EDNS (RFC 6891 §7), maybe the only one of its zone.
		m = withoutEDNS(m)
		r, err = it.exchange(ctx, m, netip.AddrPortFrom(a, it.port))
	}
	switch {
	case err != nil:
		return nil, err
	case r.Id != m.Id || len(r.Question) != 1 || !strings.EqualFold(r.Question[0].Name, q.Name) || r.Question[0].Qtype != q.Qtype:
		return nil, badAnswer("réponse à une autre question")
	case r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError:
		return nil, badAnswer(dns.RcodeToString[r.Rcode])
	case lame(r, zone, name):
		return nil, badAnswer("ce serveur ne sert pas la zone")
	}
	return r, nil
}

// lame reports an answer of a server that does not serve zone: not
// authoritative, and a referral that does not lead down to qname (to the
// root, to the zone itself). It is not a NODATA.
func lame(r *dns.Msg, zone, qname string) bool {
	if r.Authoritative || r.Rcode != dns.RcodeSuccess || len(r.Answer) > 0 {
		return false
	}
	ns := false
	for _, rr := range r.Ns {
		switch rr.Header().Rrtype {
		case dns.TypeSOA:
			return false
		case dns.TypeNS:
			ns = true
		}
	}
	child, _, _ := referral(inZone(r.Ns, zone), zone, qname)
	return ns && child == ""
}

// zoneLabel names a zone in messages: "racine" or "de example.com".
func zoneLabel(zone string) string {
	if zone == "." {
		return "racine"
	}
	return "de " + strings.TrimSuffix(zone, ".")
}
