package dnssrv

import (
	"container/list"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// cache is an LRU of upstream answers with TTL clamping and negative caching
// (RFC 2308).
type cache struct {
	mu     sync.Mutex
	max    int
	minTTL uint32
	maxTTL uint32
	negMax uint32
	bytes  int // size of the answers held
	ll     *list.List
	items  map[string]*list.Element
	now    func() time.Time
	hits   atomic.Uint64
	misses atomic.Uint64
}

type cacheEntry struct {
	key     string
	qname   string
	msg     *dns.Msg
	size    int
	stored  time.Time
	expires time.Time
}

// maxEntryBytes is the average size allowed per entry: the memory stays
// bounded when many answers are large (up to 64 KB over TCP).
const maxEntryBytes = 4096

func newCache() *cache {
	return &cache{ll: list.New(), items: map[string]*list.Element{}, now: time.Now}
}

func (c *cache) configure(max int, minTTL, maxTTL, negMax uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.max, c.minTTL, c.maxTTL, c.negMax = max, minTTL, maxTTL, negMax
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

func (c *cache) set(q dns.Question, do, cd bool, m *dns.Msg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.max <= 0 {
		return
	}
	ttl, ok := c.ttlOf(q.Qtype, m)
	if !ok {
		return
	}
	now := c.now()
	key := cacheKey(q, do, cd)
	e := &cacheEntry{key: key, qname: strings.ToLower(q.Name), msg: m.Copy(), size: m.Len(), stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}
	if el, ok := c.items[key]; ok {
		c.remove(el)
	}
	c.items[key] = c.ll.PushFront(e)
	c.bytes += e.size
	c.shrink()
}

// get returns a copy of the cached answer with decremented TTLs.
func (c *cache) get(q dns.Question, do, cd bool) *dns.Msg {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[cacheKey(q, do, cd)]
	if !ok {
		c.misses.Add(1)
		return nil
	}
	e := el.Value.(*cacheEntry)
	now := c.now()
	if !now.Before(e.expires) {
		c.remove(el)
		c.misses.Add(1)
		return nil
	}
	c.ll.MoveToFront(el)
	c.hits.Add(1)
	elapsed := uint32(now.Sub(e.stored) / time.Second)
	remaining := uint32(e.expires.Sub(now) / time.Second)
	m := e.msg.Copy()
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl := c.clamp(rr.Header().Ttl)
			if ttl > elapsed {
				ttl -= elapsed
			} else {
				ttl = 0
			}
			if ttl > remaining+1 {
				ttl = remaining + 1
			}
			rr.Header().Ttl = ttl
		}
	}
	return m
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
	c.bytes -= e.size
	delete(c.items, e.key)
}

// flush removes everything (name == "") or name and its sub-names.
func (c *cache) flush(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if name == "" {
		n := c.ll.Len()
		c.ll.Init()
		c.bytes = 0
		c.items = map[string]*list.Element{}
		return n
	}
	name = strings.ToLower(dns.Fqdn(name))
	n := 0
	for _, el := range c.items {
		q := el.Value.(*cacheEntry).qname
		if q == name || strings.HasSuffix(q, "."+name) {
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
