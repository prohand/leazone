package api

import (
	"errors"
	"net/http"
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
