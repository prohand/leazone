// Package connlimit is a TCP listener that bounds the connections of an HTTPS
// server: the web interface and the cluster port run in the process that
// serves DNS and DHCP, and anybody on the network can open them.
package connlimit

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	// waitGrace is how long a connection may wait for its first request before
	// it can be closed for a new one. A client sends it at once, a slow link
	// included; one that opens connections only to hold them does not.
	waitGrace = 2 * time.Second
	// maxKnown bounds the addresses learnt (see Limits.Learn).
	maxKnown = 64
)

// Limits are the limits of a listener.
type Limits struct {
	// Max is the number of connections, of which Reserved for the addresses
	// without a limit of their own.
	Max, Reserved int
	// PerIP is the number of connections of a client address (IPv6: a /64),
	// PerIPLow the one when half of Max is taken: a few clients cannot keep the
	// others out.
	PerIP, PerIPLow int
	// Exempt tells the addresses with no limit of their own.
	Exempt func(netip.Addr) bool
	// Learn exempts the addresses that sent a request. Only for a server whose
	// clients all show a certificate (mutual TLS): none gets that far without.
	Learn bool
}

// Listener bounds the connections. At the limit, the connection idle for the
// longest time (of the client, or of all when the server is full) makes room
// for the new one: programs that open one for each request and leave it open
// are common. Then the one that waits for the longest time without having sent
// anything. Only when all are in use is the new one refused.
type Listener struct {
	net.Listener
	lim Limits
	now func() time.Time

	mu     sync.Mutex
	all    map[*conn]struct{}
	byIP   map[netip.Addr]int
	others int // connections of addresses that are not exempt
	known  map[netip.Addr]bool
}

// New returns a listener that bounds the connections of ln. Its ConnState must
// be the one of the http.Server.
func New(ln net.Listener, lim Limits) *Listener {
	return &Listener{Listener: ln, lim: lim, now: time.Now, all: map[*conn]struct{}{}, byIP: map[netip.Addr]int{}, known: map[netip.Addr]bool{}}
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if lc := l.take(c, connAddr(c)); lc != nil {
			return lc, nil
		}
		c.Close()
	}
}

// take counts c, a connection of ip (nil: refused).
func (l *Listener) take(c net.Conn, ip netip.Addr) *conn {
	exempt := l.lim.Exempt != nil && l.lim.Exempt(ip)
	l.mu.Lock()
	var closing []*conn
	defer func() {
		l.mu.Unlock()
		for _, o := range closing {
			o.Conn.Close()
		}
	}()
	exempt = exempt || l.known[ip]
	now := l.now()
	// room closes the oldest connection that match tells and that does nothing.
	room := func(match func(*conn) bool) bool {
		var idle, waiting *conn
		for o := range l.all {
			switch {
			case !match(o):
			case !o.idle.IsZero():
				if idle == nil || o.idle.Before(idle.idle) {
					idle = o
				}
			case !o.used && now.Sub(o.since) >= waitGrace:
				if waiting == nil || o.since.Before(waiting.since) {
					waiting = o
				}
			}
		}
		if idle == nil {
			idle = waiting
		}
		if idle == nil {
			return false
		}
		l.drop(idle)
		closing = append(closing, idle)
		return true
	}
	limit := l.lim.PerIP
	if len(l.all) >= l.lim.Max/2 {
		limit = l.lim.PerIPLow
	}
	if !exempt {
		if l.byIP[ip] >= limit && !room(func(o *conn) bool { return o.ip == ip }) {
			return nil
		}
		if l.others >= l.lim.Max-l.lim.Reserved && !room(func(o *conn) bool { return !o.exempt }) {
			return nil
		}
	}
	if len(l.all) >= l.lim.Max && !room(func(*conn) bool { return true }) {
		return nil
	}
	lc := &conn{Conn: c, l: l, ip: ip, exempt: exempt, since: now}
	l.all[lc] = struct{}{}
	l.byIP[ip]++
	if !exempt {
		l.others++
	}
	return lc
}

// drop stops counting c (l.mu held).
func (l *Listener) drop(c *conn) {
	if _, ok := l.all[c]; !ok {
		return
	}
	delete(l.all, c)
	if !c.exempt {
		l.others--
	}
	if l.byIP[c.ip]--; l.byIP[c.ip] <= 0 {
		delete(l.byIP, c.ip)
	}
}

// ConnState is the http.Server hook: it notes the connections that wait for
// their next request, and those that sent one.
func (l *Listener) ConnState(c net.Conn, st http.ConnState) {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	lc, ok := c.(*conn)
	if !ok {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lc.idle = time.Time{}
	switch st {
	case http.StateIdle:
		lc.used, lc.idle = true, l.now()
	case http.StateActive:
		lc.used = true
	default:
		return
	}
	if l.lim.Learn && len(l.known) < maxKnown {
		l.known[lc.ip] = true
	}
}

type conn struct {
	net.Conn
	l      *Listener
	ip     netip.Addr
	exempt bool

	// Protected by l.mu.
	since time.Time // accepted
	used  bool      // sent a request
	idle  time.Time // waiting for the next request since (zero: in use)
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	c.l.drop(c)
	return err
}

// connAddr is the client address of a connection, grouped by /64 in IPv6.
// Loopback and IPv4 addresses are kept as they are.
func connAddr(c net.Conn) netip.Addr {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is6() && !ip.IsLoopback() {
		if p, err := ip.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return ip
}

// Limits of a cluster port (node or witness). Its clients are two nodes, with a
// few connections each: the rest is somebody else, who cannot get past the
// handshake and must not make the process grow.
const (
	clusterMax      = 256
	clusterReserved = 64
	clusterPerIP    = 32
	clusterPerIPLow = 8
	// clusterIdle ends the connections that a node no longer uses, after it
	// closed them on its side (60 s).
	clusterIdle = 90 * time.Second
	// clusterHeader bounds the headers of a request: ours are short.
	clusterHeader = 16 << 10
)

// Cluster applies the limits of a cluster port to its server, whose clients
// must all show a certificate, and returns the listener to serve.
func Cluster(srv *http.Server, ln net.Listener) *Listener {
	l := New(ln, Limits{Max: clusterMax, Reserved: clusterReserved, PerIP: clusterPerIP, PerIPLow: clusterPerIPLow, Learn: true})
	srv.ConnState, srv.IdleTimeout, srv.MaxHeaderBytes = l.ConnState, clusterIdle, clusterHeader
	return l
}
