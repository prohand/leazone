package querylog

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prohand/leazone/internal/ratelimit"
)

// Queries of one client written to the log: far above what a device asks,
// also for a router that asks for a whole network. The rest is answered and
// counted in the statistics, but not logged. A network (IPv4 /24, IPv6 /64)
// has its own limit: a host may use many of its addresses.
const (
	clientRate, clientBurst   = 100, 3000
	networkRate, networkBurst = 1000, 30000
	maxTracked                = 20000
)

// clientLimit applies the limits and remembers what they left out.
type clientLimit struct {
	addr *ratelimit.Limiter[string]
	net  *ratelimit.Limiter[netip.Prefix]

	mu     sync.Mutex
	count  uint64
	client string
	at     time.Time
}

func newClientLimit() *clientLimit {
	return &clientLimit{addr: ratelimit.New[string](clientRate, clientBurst, maxTracked),
		net: ratelimit.New[netip.Prefix](networkRate, networkBurst, maxTracked)}
}

func (c *clientLimit) allow(client string, at time.Time) bool {
	if c.addr.Allow(client) {
		a, err := netip.ParseAddr(client)
		if err != nil {
			return true
		}
		bits := 64
		if a.Is4() {
			bits = 24
		}
		p, err := a.Prefix(bits)
		if err != nil || c.net.Allow(p) {
			return true
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count++
	c.client, c.at = client, at
	return false
}

func (c *clientLimit) status() (count uint64, client string, at *time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.count == 0 {
		return 0, "", nil
	}
	t := c.at.UTC()
	return c.count, c.client, &t
}

// The log shares its disk with the main database (leases, configuration),
// which must always be able to write: nothing is logged while less than
// lowSpace (a tenth of a small disk) is free, until half as much again is.
const (
	lowSpace   = 128 << 20
	spaceEvery = 5 * time.Second
)

// space is the last look at the disk.
type space struct {
	read    func(path string) (free, total int64, err error) // tests replace it
	low     atomic.Bool
	free    atomic.Int64
	checked time.Time // by the writer only
}

// checkSpace looks at the free space of the disk (now, or when the last look
// is older than spaceEvery) and tells whether the log must stop.
func (l *Log) checkSpace(now bool) bool {
	if !now && time.Since(l.space.checked) < spaceEvery {
		return l.space.low.Load()
	}
	l.space.checked = time.Now()
	free, total, err := l.space.read(l.path)
	if err != nil {
		return l.space.low.Load() // unknown: nothing changes
	}
	l.space.free.Store(free)
	limit := min(int64(lowSpace), total/10)
	was := l.space.low.Load()
	low := free < limit || (was && free < limit+limit/2)
	l.space.low.Store(low)
	switch {
	case low && !was:
		l.log.Warn("disk nearly full: the DNS and DHCP logs are paused until space is freed", "path", l.path, "freeBytes", free)
	case was && !low:
		l.log.Info("disk space is back: the DNS and DHCP logs resume", "path", l.path, "freeBytes", free)
	}
	return low
}

// Paused tells whether the log is stopped because the disk is nearly full,
// and the space left on it (0: unknown).
func (l *Log) Paused() (bool, int64) { return l.space.low.Load(), l.space.free.Load() }
