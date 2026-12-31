package dnssrv

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// cache is an LRU of upstream answers with TTL clamping and negative caching
// (RFC 2308). An expired answer is kept for staleFor more: it is served when
// the upstreams do not answer (RFC 8767).
type cache struct {
	mu     sync.Mutex
	max    int
	minTTL uint32
	maxTTL uint32
	negMax uint32
	// staleFor is how long an expired answer may still be served (0 = never).
	staleFor time.Duration
	prefetch bool // see due
	bytes    int  // size of the answers held
	// gen changes at each flush: an answer asked for before is not kept.
	gen    uint64
	ll     *list.List
	items  map[string]*list.Element
	now    func() time.Time
	hits   atomic.Uint64
	misses atomic.Uint64
}

type cacheEntry struct {
	key     string
	qname   string
	msg     *heldMsg
	stored  time.Time
	expires time.Time
	// Until retryAt, a failed or slow refresh of this expired answer is not
	// tried again.
	retryAt time.Time
	bogus   bool // validation refused it: never served once expired
	renewed bool // its renewal before it expires was asked for
}

const (
	// staleTTL is the TTL of the records of an expired answer (RFC 8767 §4).
	staleTTL = 30
	// staleRetry is the pause after a failed refresh of an expired answer.
	staleRetry = 30 * time.Second
	// bogusTTL is how long an answer that failed validation is kept: the
	// next one may be good.
	bogusTTL = 30 * time.Second
	// prefetchMinLife is the shortest life of an entry renewed before it
	// expires: a shorter one would be asked for almost without end.
	prefetchMinLife = 30 * time.Second
)

// maxEntryBytes is the average memory allowed per entry: it stays bounded
// when many answers are large (up to 64 KB over TCP).
const maxEntryBytes = 4096

// A larger answer is not kept: every hit copies the whole answer.
const (
	maxCachedRecords = 512
	maxCachedBytes   = 256 << 10
)

// heldMsg is an answer as an upstream gave it, shared by the cache and the
// queries that wait for it: it is copied before any change.
type heldMsg struct {
	m    *dns.Msg
	size int // memory it takes, about
	// next is the name the aliases of m lead to when it is not for the
	// servers of the Internet (iterator.resolveUntil). What it answers is not
	// here: it depends on the client.
	next string
	once sync.Once
	sum  string
}

func hold(m *dns.Msg) *heldMsg { return &heldMsg{m: m, size: memSize(m)} }

func (h *heldMsg) cacheable() bool {
	return len(h.m.Answer)+len(h.m.Ns)+len(h.m.Extra) <= maxCachedRecords && h.size <= maxCachedBytes
}

// memSize estimates the memory a parsed message takes. It is not its size on
// the wire: an empty TXT string is 1 byte there and 16 here.
func memSize(m *dns.Msg) int {
	n := 200
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			n += 120 + 2*dns.Len(rr)
			switch v := rr.(type) {
			case *dns.TXT:
				n += 16 * len(v.Txt)
			case *dns.SPF:
				n += 16 * len(v.Txt)
			case *dns.AVC:
				n += 16 * len(v.Txt)
			case *dns.NINFO:
				n += 16 * len(v.ZSData)
			case *dns.HIP:
				n += 16 * len(v.RendezvousServers)
			case *dns.APL:
				n += 64 * len(v.Prefixes)
			case *dns.SVCB:
				n += 64 * len(v.Value)
			case *dns.HTTPS:
				n += 64 * len(v.Value)
			case *dns.OPT:
				n += 64 * len(v.Option)
			case *dns.NSEC:
				n += 2 * len(v.TypeBitMap)
			case *dns.NSEC3:
				n += 2 * len(v.TypeBitMap)
			case *dns.CSYNC:
				n += 2 * len(v.TypeBitMap)
			}
		}
	}
	return n
}

// digest identifies the content of the answer, whatever the TTLs: they
// decrease along the way. It is computed once, on the wire format: the text of
// some records takes a time that grows with the square of their size.
func (h *heldMsg) digest() string {
	h.once.Do(func() {
		sum := sha256.New()
		sum.Write([]byte{byte(h.m.Rcode >> 8), byte(h.m.Rcode)})
		buf := make([]byte, 0xFFFF+512)
		for _, sec := range [][]dns.RR{h.m.Answer, h.m.Ns} {
			for _, rr := range sec {
				ttl, err := dns.PackDomainName(rr.Header().Name, buf, 0, nil, false)
				if err != nil {
					return
				}
				n, err := dns.PackRR(rr, buf, 0, nil, false)
				if err != nil {
					return
				}
				ttl += 4 // after the type and class
				copy(buf[ttl:ttl+4], []byte{0, 0, 0, 0})
				sum.Write(buf[:n])
			}
			sum.Write([]byte{0})
		}
		h.sum = hex.EncodeToString(sum.Sum(nil))
	})
	return h.sum
}

func newCache() *cache {
	return &cache{ll: list.New(), items: map[string]*list.Element{}, now: time.Now}
}

func (c *cache) configure(max int, minTTL, maxTTL, negMax uint32, staleFor time.Duration, prefetch bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.max, c.minTTL, c.maxTTL, c.negMax = max, minTTL, maxTTL, negMax
	c.staleFor, c.prefetch = staleFor, prefetch
	c.shrink()
}

// cacheKey identifies an upstream answer. The CD bit is part of it: an
// answer fetched with CD=1 was not validated upstream and must not be served
// to clients that rely on the upstream validation.
func cacheKey(q dns.Question, do, cd bool) string {
	// Numeric type and class: the mnemonic is "" for unknown types.
	k := strings.ToLower(q.Name) + "|" + strconv.Itoa(int(q.Qtype)) + "|" + strconv.Itoa(int(q.Qclass))
	if do {
		k += "|do"
	}
	if cd {
		k += "|cd"
	}
	return k
}

func (c *cache) clamp(ttl uint32) uint32 {
	if ttl < c.minTTL {
		ttl = c.minTTL
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	return ttl
}

// ttlOf computes how long a response may be cached; ok=false: do not cache.
func (c *cache) ttlOf(qtype uint16, m *dns.Msg) (uint32, bool) {
	if m.Truncated {
		return 0, false
	}
	switch m.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return 0, false
	}
	if m.Rcode == dns.RcodeSuccess && answered(qtype, m.Answer) {
		ttl := ^uint32(0)
		for _, rr := range append(append([]dns.RR{}, m.Answer...), m.Ns...) {
			if rr.Header().Ttl < ttl {
				ttl = rr.Header().Ttl
			}
		}
		return c.clamp(ttl), true
	}
	// Negative answer: TTL from the SOA in the authority section, and from
	// the CNAME chain that leads there.
	neg := uint32(30)
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			neg = soa.Hdr.Ttl
			if soa.Minttl < neg {
				neg = soa.Minttl
			}
		}
	}
	for _, rr := range m.Answer {
		neg = min(neg, rr.Header().Ttl)
	}
	neg = min(neg, c.negMax)
	return neg, neg > 0
}

// lifeOf is ttlOf for a held answer: the aliases of one that goes on elsewhere
// are a full answer, not a negative one.
func (c *cache) lifeOf(qtype uint16, h *heldMsg) (uint32, bool) {
	if h.next != "" {
		qtype = dns.TypeCNAME
	}
	ttl, ok := c.ttlOf(qtype, h.m)
	return min(ttl, signedFor(h.m, c.now())), ok
}

// signedFor returns the seconds until the first signature of m ends: kept
// longer, the answer would fail the validation, here or at the client (RFC
// 4035 §5.3.3). Those already over do not count: the validation judges them.
func signedFor(m *dns.Msg, now time.Time) uint32 {
	left := ^uint32(0)
	for _, sec := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range sec {
			if s, ok := rr.(*dns.RRSIG); ok {
				if d := int32(s.Expiration - uint32(now.Unix())); d > 0 { // serial arithmetic
					left = min(left, uint32(d))
				}
			}
		}
	}
	return left
}

// first is the copy of h given to the queries that waited for it, with the
// TTLs the next ones get from the cache.
func (c *cache) first(qtype uint16, h *heldMsg) *dns.Msg {
	m := h.m.Copy()
	c.mu.Lock()
	life, ok := c.lifeOf(qtype, h)
	minTTL, maxTTL := c.minTTL, c.maxTTL
	c.mu.Unlock()
	if ok {
		setTTLs(m, func(ttl uint32) uint32 { return min(max(ttl, minTTL), maxTTL, life) })
	}
	return m
}

// answered reports whether the answer section holds the type asked, not
// only a CNAME chain that ends without it.
func answered(qtype uint16, answer []dns.RR) bool {
	for _, rr := range answer {
		if qtype == dns.TypeANY || rr.Header().Rrtype == qtype {
			return true
		}
	}
	return false
}

// generation is to be read before an answer is asked for (see setIf).
func (c *cache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// setIf keeps an answer, unless the cache was flushed since generation gave
// gen: the answer may come from upstreams no longer in use.
func (c *cache) setIf(gen uint64, q dns.Question, do, cd bool, h *heldMsg) {
	m := h.m
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.max <= 0 || c.gen != gen {
		return
	}
	key := cacheKey(q, do, cd)
	ttl, ok := c.lifeOf(q.Qtype, h)
	if !ok || ttl == 0 || !h.cacheable() {
		// Not to be kept. A real answer still replaces the one held, which
		// is out of date.
		if el, held := c.items[key]; held && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError) {
			c.remove(el)
		}
		return
	}
	now := c.now()
	e := &cacheEntry{key: key, qname: strings.ToLower(q.Name), msg: h, stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}
	if el, ok := c.items[key]; ok {
		c.remove(el)
	}
	c.items[key] = c.ll.PushFront(e)
	c.bytes += e.msg.size
	c.shrink()
}

// due tells, once for each entry, that it is in the last tenth of its life and
// still asked for: renewed now, it never makes a client wait.
func (e *cacheEntry) due(now time.Time) bool {
	life := e.expires.Sub(e.stored)
	if e.renewed || e.bogus || life < prefetchMinLife || e.expires.Sub(now) > life/10 {
		return false
	}
	e.renewed = true
	return true
}

// get returns a copy of the cached answer with decremented TTLs, the answer
// held, and whether to renew it.
func (c *cache) get(q dns.Question, do, cd bool) (m *dns.Msg, h *heldMsg, renew bool) {
	key := cacheKey(q, do, cd)
	c.mu.Lock()
	el, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		c.misses.Add(1)
		return nil, nil, false
	}
	e := el.Value.(*cacheEntry)
	now := c.now()
	if !now.Before(e.expires) {
		if !now.Before(e.expires.Add(c.staleFor)) {
			c.remove(el)
		}
		c.mu.Unlock()
		c.misses.Add(1)
		return nil, nil, false
	}
	c.ll.MoveToFront(el)
	h, renew = e.msg, c.prefetch && e.due(now)
	elapsed := uint32(now.Sub(e.stored) / time.Second)
	remaining := uint32(e.expires.Sub(now) / time.Second)
	minTTL, maxTTL := c.minTTL, c.maxTTL
	c.mu.Unlock() // the copy grows with the answer: the others do not wait for it
	c.hits.Add(1)
	m = h.m.Copy()
	setTTLs(m, func(ttl uint32) uint32 {
		if ttl = min(max(ttl, minTTL), maxTTL); ttl > elapsed {
			ttl -= elapsed
		} else {
			ttl = 0
		}
		return min(ttl, remaining+1)
	})
	return m, h, renew
}

// setTTLs changes the TTL of every record of m.
func setTTLs(m *dns.Msg, f func(uint32) uint32) {
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				h.Ttl = f(h.Ttl)
			}
		}
	}
}

// stale returns a copy of an expired answer still held (nil: none), the
// answer held, and whether its last refresh failed too recently to try another
// one.
func (c *cache) stale(q dns.Question, do, cd bool) (m *dns.Msg, h *heldMsg, wait bool) {
	c.mu.Lock()
	el, ok := c.items[cacheKey(q, do, cd)]
	if !ok {
		c.mu.Unlock()
		return nil, nil, false
	}
	e := el.Value.(*cacheEntry)
	now := c.now()
	if e.bogus || now.Before(e.expires) || !now.Before(e.expires.Add(c.staleFor)) {
		c.mu.Unlock()
		return nil, nil, false
	}
	c.ll.MoveToFront(el)
	h, wait = e.msg, now.Before(e.retryAt)
	c.mu.Unlock()
	m = h.m.Copy()
	setTTLs(m, func(uint32) uint32 { return staleTTL })
	return m, h, wait
}

// refreshFailed notes that the expired answer held could not be refreshed
// (or not in time): it is served without asking again for staleRetry. An answer
// renewed before its end is not expired: once it is, the upstreams are asked.
func (c *cache) refreshFailed(q dns.Question, do, cd bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[cacheKey(q, do, cd)]; ok {
		if e, now := el.Value.(*cacheEntry), c.now(); !now.Before(e.expires) {
			e.retryAt = now.Add(staleRetry)
		}
	}
}

// distrust shortens the life of an answer that failed validation.
func (c *cache) distrust(q dns.Question, do, cd bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[cacheKey(q, do, cd)]; ok {
		e := el.Value.(*cacheEntry)
		e.bogus = true
		if t := c.now().Add(bogusTTL); t.Before(e.expires) {
			e.expires = t
		}
	}
}

// shrink drops the least recently used entries over the limits.
func (c *cache) shrink() {
	for c.ll.Len() > c.max || c.bytes > c.max*maxEntryBytes {
		c.remove(c.ll.Back())
	}
}

func (c *cache) remove(el *list.Element) {
	e := el.Value.(*cacheEntry)
	c.ll.Remove(el)
	c.bytes -= e.msg.size
	delete(c.items, e.key)
}

// flush removes everything (name == "") or name and its sub-names, with the
// answers whose aliases lead there.
func (c *cache) flush(name string) int { return c.flushAll([]string{name}) }

// flushAll is flush for several names, in one pass over the cache: thousands of
// zones may be loaded at once, and the queries wait meanwhile.
func (c *cache) flushAll(names []string) int {
	if len(names) == 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if slices.Contains(names, "") {
		n := c.ll.Len()
		c.ll.Init()
		c.bytes = 0
		c.items = map[string]*list.Element{}
		return n
	}
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[dns.CanonicalName(name)] = true
	}
	under := func(name string) bool {
		name = dns.CanonicalName(name)
		for off, end := 0, false; !end; off, end = dns.NextLabel(name, off) {
			if set[name[off:]] {
				return true
			}
		}
		return set["."]
	}
	n := 0
	for _, el := range c.items {
		e := el.Value.(*cacheEntry)
		if under(e.qname) || slices.ContainsFunc(e.msg.m.Answer, func(rr dns.RR) bool {
			c, ok := rr.(*dns.CNAME)
			return ok && under(c.Target)
		}) {
			c.remove(el)
			n++
		}
	}
	return n
}

func (c *cache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}
