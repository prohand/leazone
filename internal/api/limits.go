package api

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Limits of the HTTPS server: it runs in the process that serves DNS and
// DHCP, and anybody on the network can open its port.
const (
	// maxConns is the number of connections, and maxConnsPerIP the one of a
	// client address (IPv6: a /64), fewer when half of them are taken: a few
	// clients cannot keep the others out.
	maxConns         = 1024
	maxConnsPerIP    = 64
	maxConnsPerIPLow = 16
	// maxHTTPStreams is the number of requests at once on an HTTP/2 connection.
	maxHTTPStreams = 64
	// writeTimeout ends a request whose client stops reading the answer. It
	// restarts at each write.
	writeTimeout = 30 * time.Second
	// maxEventStreams and maxEventStreamsUser bound the open dashboards.
	maxEventStreams     = 200
	maxEventStreamsUser = 20
)

// connLimiter is a listener that bounds the connections. At the limit, the
// connection idle for the longest time (of the client, or of all when the
// server is full) makes room for the new one: programs that open one for each
// request and leave it open are common. Only when all are in use is the new
// one refused.
type connLimiter struct {
	net.Listener
	// exempt tells the addresses with no limit of their own: the reverse
	// proxies, which carry the requests of everybody.
	exempt func(netip.Addr) bool

	mu   sync.Mutex
	all  map[*limitedConn]struct{}
	byIP map[netip.Addr]int
}

func limitConns(ln net.Listener, exempt func(netip.Addr) bool) *connLimiter {
	return &connLimiter{Listener: ln, exempt: exempt, all: map[*limitedConn]struct{}{}, byIP: map[netip.Addr]int{}}
}

func (l *connLimiter) Accept() (net.Conn, error) {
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
func (l *connLimiter) take(c net.Conn, ip netip.Addr) *limitedConn {
	l.mu.Lock()
	var closing []*limitedConn
	defer func() {
		l.mu.Unlock()
		for _, o := range closing {
			o.Conn.Close()
		}
	}()
	// room closes the oldest idle connection that match tells.
	room := func(match func(*limitedConn) bool) bool {
		var old *limitedConn
		for o := range l.all {
			if !o.idle.IsZero() && match(o) && (old == nil || o.idle.Before(old.idle)) {
				old = o
			}
		}
		if old == nil {
			return false
		}
		l.drop(old)
		closing = append(closing, old)
		return true
	}
	limit := maxConnsPerIP
	if len(l.all) >= maxConns/2 {
		limit = maxConnsPerIPLow
	}
	if l.byIP[ip] >= limit && !l.exempt(ip) && !room(func(o *limitedConn) bool { return o.ip == ip }) {
		return nil
	}
	if len(l.all) >= maxConns && !room(func(*limitedConn) bool { return true }) {
		return nil
	}
	lc := &limitedConn{Conn: c, l: l, ip: ip}
	l.all[lc] = struct{}{}
	l.byIP[ip]++
	return lc
}

// drop stops counting c (l.mu held).
func (l *connLimiter) drop(c *limitedConn) {
	if _, ok := l.all[c]; !ok {
		return
	}
	delete(l.all, c)
	if l.byIP[c.ip]--; l.byIP[c.ip] <= 0 {
		delete(l.byIP, c.ip)
	}
}

// connState is the http.Server hook: it notes the connections that wait for
// their next request.
func (l *connLimiter) connState(c net.Conn, st http.ConnState) {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	lc, ok := c.(*limitedConn)
	if !ok {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lc.idle = time.Time{}
	if st == http.StateIdle {
		lc.idle = time.Now()
	}
}

type limitedConn struct {
	net.Conn
	l    *connLimiter
	ip   netip.Addr
	idle time.Time // waiting for a request since (zero: in use); l.mu
}

func (c *limitedConn) Close() error {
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

// writeDeadlines gives each write of an answer its own time limit
// (http.Server.WriteTimeout would cover the whole request: long imports,
// event streams).
func writeDeadlines(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		// Not the one left by the previous request of the connection.
		_ = rc.SetWriteDeadline(time.Time{})
		next.ServeHTTP(&deadlineWriter{ResponseWriter: w, rc: rc}, r)
	})
}

type deadlineWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

// Unwrap is for http.ResponseController.
func (w *deadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *deadlineWriter) extend() { _ = w.rc.SetWriteDeadline(time.Now().Add(writeTimeout)) }

func (w *deadlineWriter) WriteHeader(status int) {
	w.extend()
	w.ResponseWriter.WriteHeader(status)
}

func (w *deadlineWriter) Write(b []byte) (int, error) {
	n := 0
	for {
		// In parts: a slow client gets the time for each of them.
		part := b[n:min(len(b), n+32<<10)]
		w.extend()
		m, err := w.ResponseWriter.Write(part)
		n += m
		if err != nil || n >= len(b) {
			return n, err
		}
	}
}

// FlushError is for http.ResponseController.
func (w *deadlineWriter) FlushError() error {
	w.extend()
	return w.rc.Flush()
}

// Flush implements http.Flusher.
func (w *deadlineWriter) Flush() { _ = w.FlushError() }

// ---- event streams ----

var errTooManyStreams = errors.New("trop de tableaux de bord ouverts en même temps : fermez des onglets")

// eventStreams counts the open event streams by user.
type eventStreams struct {
	mu     sync.Mutex
	total  int
	byUser map[string]int
}

func (e *eventStreams) open(user string) (done func(), ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.total >= maxEventStreams || e.byUser[user] >= maxEventStreamsUser {
		return nil, false
	}
	if e.byUser == nil {
		e.byUser = map[string]int{}
	}
	e.total++
	e.byUser[user]++
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.total--
		if e.byUser[user]--; e.byUser[user] <= 0 {
			delete(e.byUser, user)
		}
	}, true
}

// sharedDash keeps the last dashboard built, for the streams and requests
// that ask for one at the same time.
type sharedDash struct {
	mu   sync.Mutex
	from time.Time // start of the build
	d    *dashboard
}

// sharedDashboard returns a dashboard whose build started less than maxAge
// before this call. One is built at a time, whatever the number of callers.
func (s *Server) sharedDashboard(r *http.Request, maxAge time.Duration) (*dashboard, error) {
	oldest := time.Now().Add(-maxAge)
	s.dash.mu.Lock()
	defer s.dash.mu.Unlock()
	if s.dash.d == nil || s.dash.from.Before(oldest) {
		from := time.Now()
		d, err := s.buildDashboard(r)
		if err != nil {
			return nil, err
		}
		s.dash.from, s.dash.d = from, d
	}
	d := *s.dash.d // built for all: what depends on the caller is set here
	if !managesConfig(r) {
		list := slices.Clone(d.Forwarders)
		for i := range list {
			list[i].Config = list[i].Config.Public()
		}
		d.Forwarders = list
	}
	d.Setup.SelfSignedCertificate = s.tls != nil && s.tls.SelfSigned() && !client(r).ViaProxy
	return &d, nil
}
