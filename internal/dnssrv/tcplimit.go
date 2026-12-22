package dnssrv

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// TCP connection limits (all listeners together, and per client address). An
// address with too many has its new ones closed at once; when all are taken, a
// new connection replaces the one idle for the longest time. Idle connections
// are already closed after 10 s, so the limits only bite on a flood.
const (
	maxTCPConns = 512
	// Clients outside the recursion networks have connections of their own.
	maxTCPConnsOutside = 256
	maxTCPConnsPerIP   = 32
	// tcpMinIdle is how long a connection is left alone after its last query.
	tcpMinIdle = time.Second
)

type connLimits struct {
	max, perIP int

	// outside holds the limits of the clients that are not local (nil: the
	// same for all).
	outside *connLimits
	local   func(netip.Addr) bool

	mu    sync.Mutex
	total int
	byIP  map[netip.Addr]int
	conns map[*limitConn]bool
}

func newConnLimits(max, perIP int) *connLimits {
	return &connLimits{max: max, perIP: perIP, byIP: map[netip.Addr]int{}, conns: map[*limitConn]bool{}}
}

// of returns the limits and the key of a client.
func (c *connLimits) of(ip netip.Addr) (*connLimits, netip.Addr) {
	if c.outside == nil || c.local(ip) {
		return c, clientKey(ip)
	}
	// Like the answer rate: a provider often gives a /56.
	if ip.Is6() {
		return c.outside, rrlKey(ip).Addr()
	}
	return c.outside, ip
}

// admit counts a connection, in the place of an idle one if needed.
func (c *connLimits) admit(conn *limitConn) bool {
	if !c.take(conn.ip) {
		old := c.idlest(conn.ip)
		if old == nil {
			return false
		}
		_ = old.Close() // gives its slot back
		if !c.take(conn.ip) {
			return false
		}
	}
	c.mu.Lock()
	c.conns[conn] = true
	c.mu.Unlock()
	return true
}

// idlest returns the connection idle for the longest time when ip is only
// refused because all are taken.
func (c *connLimits) idlest(ip netip.Addr) *limitConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.total < c.max || c.byIP[ip] >= c.perIP {
		return nil
	}
	var old *limitConn
	last := time.Now().Add(-tcpMinIdle).UnixNano()
	for conn := range c.conns {
		if t := conn.used.Load(); t < last {
			old, last = conn, t
		}
	}
	return old
}

// clientKey groups the addresses of one client: an IPv6 host usually owns a
// whole /64 and could otherwise take every slot with addresses of it.
func clientKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return ip
}

// take reserves a connection slot for ip.
func (c *connLimits) take(ip netip.Addr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.total >= c.max || c.byIP[ip] >= c.perIP {
		return false
	}
	c.total++
	c.byIP[ip]++
	return true
}

func (c *connLimits) give(ip netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total--
	if c.byIP[ip]--; c.byIP[ip] <= 0 {
		delete(c.byIP, ip)
	}
}

// wrap returns a listener applying the limits.
func (c *connLimits) wrap(l net.Listener) net.Listener { return &limitListener{Listener: l, c: c} }

type limitListener struct {
	net.Listener
	c *connLimits
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		limits, ip := l.c.of(addrOf(conn.RemoteAddr()))
		lc := &limitConn{Conn: conn, c: limits, ip: ip}
		lc.used.Store(time.Now().UnixNano())
		if !limits.admit(lc) {
			conn.Close()
			continue
		}
		return lc, nil
	}
}

type limitConn struct {
	net.Conn
	c    *connLimits
	ip   netip.Addr
	used atomic.Int64 // last read or write
	once sync.Once
}

// writeTimeout ends a connection whose client stops reading (zone transfer,
// large answers): miekg/dns sets no limit.
const writeTimeout = 20 * time.Second

func (c *limitConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	c.used.Store(time.Now().UnixNano())
	return c.Conn.Write(b)
}

func (c *limitConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.used.Store(time.Now().UnixNano())
	return n, err
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.c.mu.Lock()
		delete(c.c.conns, c)
		c.c.mu.Unlock()
		c.c.give(c.ip)
	})
	return err
}
