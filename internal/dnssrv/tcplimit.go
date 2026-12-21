package dnssrv

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// TCP connection limits (all listeners together, and per client address):
// beyond, a new connection is closed at once. Idle connections are already
// closed after 10 s, so the limits only bite on a flood.
const (
	maxTCPConns      = 512
	maxTCPConnsPerIP = 32
)

type connLimits struct {
	max, perIP int

	mu    sync.Mutex
	total int
	byIP  map[netip.Addr]int
}

func newConnLimits(max, perIP int) *connLimits {
	return &connLimits{max: max, perIP: perIP, byIP: map[netip.Addr]int{}}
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
		ip := clientKey(addrOf(conn.RemoteAddr()))
		if !l.c.take(ip) {
			conn.Close()
			continue
		}
		return &limitConn{Conn: conn, c: l.c, ip: ip}, nil
	}
}

type limitConn struct {
	net.Conn
	c    *connLimits
	ip   netip.Addr
	once sync.Once
}

// writeTimeout ends a connection whose client stops reading (zone transfer,
// large answers): miekg/dns sets no limit.
const writeTimeout = 20 * time.Second

func (c *limitConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return c.Conn.Write(b)
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.c.give(c.ip) })
	return err
}
