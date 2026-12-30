// Package api is the HTTPS server of the UI and the REST API.
package api

import (
	"context"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/backup"
	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/connlimit"
	"github.com/prohand/leazone/internal/devices"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpmgr"
	"github.com/prohand/leazone/internal/dnsmgr"
	"github.com/prohand/leazone/internal/history"
	"github.com/prohand/leazone/internal/notify"
	"github.com/prohand/leazone/internal/offsite"
	"github.com/prohand/leazone/internal/querylog"
	"github.com/prohand/leazone/internal/ratelimit"
	"github.com/prohand/leazone/internal/stats"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/sysconf"
	"github.com/prohand/leazone/internal/tlsmgr"
	"github.com/prohand/leazone/internal/update"
)

// Server holds the dependencies of the HTTP handlers.
type Server struct {
	// factorMu serializes the removal of second factors: the last-factor
	// check and the removal must not interleave between two requests.
	factorMu sync.Mutex

	cfg      *config.Config
	db       *store.DB
	auth     *auth.Service
	audit    *audit.Log
	tls      *tlsmgr.Manager
	dns      *dnsmgr.Manager
	dhcp     *dhcpmgr.Manager
	cluster  *cluster.Node // nil on a single node
	blocking *blocking.Manager
	stats    *stats.Recorder
	qlog     *querylog.Log
	backup   *backup.Service
	offsite  *offsite.Service
	notify   *notify.Service
	// afterRestore reloads every service after a restore.
	afterRestore func(ctx context.Context)
	log          *slog.Logger
	ui           fs.FS
	spec         []byte

	mux    *http.ServeMux
	routes []Route

	// stopping is closed when the server stops: the event streams, which
	// never end by themselves, end then.
	stopping chan struct{}
	stopOnce sync.Once

	// gz keeps the compressed files of the interface (see gzipped).
	gz sync.Map

	// importClient overrides the HTTP client of imports (tests).
	importClient *http.Client

	// sys holds the settings changed from the interface (general, node, cluster).
	sys *sysconf.Manager
	// restart stops the node, which then starts again (new settings).
	restart func()
	// setupCode is asked by the first start page ("" = no setup).
	setupCode string
	update    *update.Checker
	devices   *devices.Store
	history   *history.Store
	activity  *devices.Activity
	dhcp6     *dhcp6.Server
	setupMu   sync.Mutex
	hasUsers  atomic.Bool

	streams eventStreams
	dash    sharedDash
	reports sharedReports // GET /stats
	// perUser and selfUser bound the changes of one user (see tooFast).
	perUser, selfUser, dayUser *ratelimit.Limiter[string]
}

// Route documents a registered endpoint (used by the OpenAPI coverage test).
type Route struct {
	Method string
	Path   string // relative to /api/v1, with {params}
}

// Deps are the server dependencies.
type Deps struct {
	Config   *config.Config
	DB       *store.DB
	Auth     *auth.Service
	Audit    *audit.Log
	TLS      *tlsmgr.Manager
	DNS      *dnsmgr.Manager
	DHCP     *dhcpmgr.Manager
	Cluster  *cluster.Node
	Blocking *blocking.Manager
	Stats    *stats.Recorder
	QueryLog *querylog.Log
	Backup   *backup.Service
	// History keeps the configuration changes and undoes them.
	History *history.Store
	Offsite *offsite.Service
	// Notify stores the alert settings and sends the alerts (built from
	// Sys when nil).
	Notify *notify.Service
	// AfterRestore reloads every service after a restore.
	AfterRestore func(ctx context.Context)
	Log          *slog.Logger
	UI           fs.FS
	Spec         []byte // OpenAPI as JSON
	// Sys holds the settings changed from the interface.
	Sys *sysconf.Manager
	// Restart stops the node so that it starts again with new settings.
	Restart func()
	// SetupCode is the code of the first start page ("" when accounts exist).
	SetupCode string
	// Update checks for a new release (nil: no check).
	Update *update.Checker
	// Devices remembers the devices seen (built from DB when nil).
	Devices *devices.Store
	// Activity: last DNS question of each client address (nil: unknown).
	Activity *devices.Activity
	// DHCP6 is the stateless DHCPv6 server (nil: settings saved only).
	DHCP6 *dhcp6.Server
}

// New builds the server and registers all routes.
func New(d Deps) *Server {
	s := &Server{cfg: d.Config, db: d.DB, auth: d.Auth, audit: d.Audit, tls: d.TLS, dns: d.DNS, dhcp: d.DHCP, cluster: d.Cluster, blocking: d.Blocking, stats: d.Stats, qlog: d.QueryLog, backup: d.Backup, offsite: d.Offsite, afterRestore: d.AfterRestore, log: d.Log, ui: d.UI,
		spec: d.Spec, mux: http.NewServeMux(), sys: d.Sys, restart: d.Restart, setupCode: d.SetupCode, update: d.Update}
	if s.sys == nil {
		s.sys = &sysconf.Manager{DB: d.DB, Cfg: d.Config, Log: d.Log}
	}
	s.stopping = make(chan struct{})
	s.perUser = ratelimit.New[string](userRate, userBurst, 10000)
	s.selfUser = ratelimit.New[string](selfRate, selfBurst, 10000)
	s.dayUser = ratelimit.New[string](dayRate, dayBurst, 10000)
	s.history = d.History
	s.devices = d.Devices
	s.dhcp6 = d.DHCP6
	if s.devices == nil {
		s.devices = &devices.Store{DB: d.DB}
	}
	if s.activity = d.Activity; s.activity == nil {
		s.activity = &devices.Activity{}
	}
	s.notify = d.Notify
	if s.notify == nil && s.sys.Box != nil && d.Config != nil {
		s.notify = notify.New(d.DB, s.sys.Box, d.Config.NodeName, d.Log)
	}
	s.registerRoutes()
	return s
}

// Routes lists the registered API routes.
func (s *Server) Routes() []Route { return s.routes }

// Handler returns the root handler with all middlewares.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = s.allowList(h)
	h = s.doh(h) // before: the clients of the DNS server have no use for the interface
	h = s.clientInfo(h)
	h = securityHeaders(h)
	h = s.recoverer(h)
	h = writeDeadlines(h)
	return h
}

// ListenAndServe runs the HTTPS server until ctx is done.
func (s *Server) ListenAndServe(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.tls.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: maxHTTPStreams, WriteByteTimeout: writeTimeout},
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	limited := connlimit.New(ln, connlimit.Limits{Max: maxConns, PerIP: maxConnsPerIP, PerIPLow: maxConnsPerIPLow,
		// The reverse proxies carry the requests of everybody.
		Exempt: func(ip netip.Addr) bool { return inPrefixes(ip, s.cfg.Proxies()) }})
	srv.ConnState = limited.ConnState
	srv.RegisterOnShutdown(func() { s.stopOnce.Do(func() { close(s.stopping) }) })
	// ServeTLS returns as soon as Shutdown starts: wait for the end of the
	// grace period (requests in progress) before returning.
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err := srv.ServeTLS(limited, "", "")
	if err == http.ErrServerClosed {
		<-stopped
		return nil
	}
	return err
}

// ---- middlewares ----

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic in handler", append(logAttrs(r), "panic", v)...)
				problem(w, http.StatusInternalServerError, TInternal, "")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// radixStyleHash allows the one fixed <style> element Radix Select injects
// (its rule is also shipped in the CSS bundle). Nothing else inline is allowed.
const radixStyleHash = "'sha256-441zG27rExd4/il+NvIqyL8zFx5XmyNQtE381kSkUJk='"

// securityHeaders sets CSP and friends on every response.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' " + radixStyleHash + "; style-src-attr 'unsafe-inline'; " +
		"img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; " +
		"form-action 'self'; object-src 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		next.ServeHTTP(w, r)
	})
}

type ctxKey int

const (
	keyClient ctxKey = iota
	keyPrincipal
)

// clientInfo is what we know about the HTTP client after proxy handling.
type clientInfo struct {
	IP       netip.Addr
	ViaProxy bool   // request came through a trusted proxy
	Origin   string // https://host[:port] as seen by the browser (the public URL when the name is its own)
	Direct   string // https://host[:port] of this very request
	Host     string // host name without port, as seen by the browser
}

func client(r *http.Request) clientInfo {
	c, _ := r.Context().Value(keyClient).(clientInfo)
	return c
}

// clientInfo resolves the real client IP and the browser origin. X-Forwarded-*
// headers are only trusted when the TCP peer is a configured trusted proxy.
func (s *Server) clientInfo(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ci := clientInfo{Origin: "https://" + r.Host, Host: hostOnly(r.Host)}
		ci.Direct = ci.Origin
		if ci.IP, ci.ViaProxy = clientAddr(r, s.cfg.Proxies()); ci.ViaProxy {
			host := r.Header.Get("X-Forwarded-Host")
			if host == "" {
				host = r.Host
			}
			ci.Origin = "https://" + host
			ci.Direct = ci.Origin
			ci.Host = hostOnly(host)
		}
		if publicURL := s.cfg.Public(); publicURL != "" {
			if u, err := url.Parse(publicURL); err == nil && strings.EqualFold(hostOnly(u.Host), ci.Host) {
				ci.Origin = publicURL
			}
		}
		// HSTS on direct access with a trusted certificate (imported or
		// dropped in /data/tls). Never with the generated self-signed one
		// (the browser would refuse to continue past the warning), nor
		// behind a trusted proxy, which serves its own certificate and HSTS.
		if !ci.ViaProxy && s.tls != nil && !s.tls.SelfSigned() {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyClient, ci)))
	})
}

// clientAddr returns the address of the client with these trusted proxies, and
// whether the request came through one of them.
func clientAddr(r *http.Request, proxies []netip.Prefix) (ip netip.Addr, viaProxy bool) {
	peer := remoteAddr(r)
	if !inPrefixes(peer, proxies) {
		return peer, false
	}
	if ip, ok := forwardedFor(r.Header.Values("X-Forwarded-For"), proxies); ok {
		return ip, true
	}
	return peer, true
}

func remoteAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		a, _ := netip.ParseAddr(r.RemoteAddr)
		return a.Unmap().WithZone("")
	}
	// Without the zone (fe80::1%eth0): prefixes never match a zoned address.
	return ap.Addr().Unmap().WithZone("")
}

// forwardedFor returns the right-most address that is not a trusted proxy.
func forwardedFor(values []string, proxies []netip.Prefix) (netip.Addr, bool) {
	var hops []string
	for _, v := range values {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := hopAddr(strings.TrimSpace(hops[i]))
		if !ok {
			return netip.Addr{}, false
		}
		if !inPrefixes(a, proxies) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// hopAddr reads an address of X-Forwarded-For: some proxies write the port
// too ("192.0.2.1:4711", "[2001:db8::1]:4711").
func hopAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		ap, perr := netip.ParseAddrPort(s)
		if perr != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone(""), true
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

// addressAllowed tells whether the client is in the networks allowed to use
// the interface.
func (s *Server) addressAllowed(r *http.Request) bool {
	nets := s.auth.Security().AllowedNetworks()
	return len(nets) == 0 || inPrefixes(client(r).IP, nets)
}

// allowList enforces the optional UI/API network allow-list (/health excluded).
func (s *Server) allowList(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			if !s.addressAllowed(r) {
				http.Error(w, "Accès refusé depuis cette adresse IP.", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
