package dnssrv

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/keyex"
)

const (
	tryTimeout   = 2 * time.Second
	udpResend    = time.Second // without answer, a UDP query is sent once more
	totalTimeout = 5 * time.Second
	ednsSize     = 1232

	// A DoH connection silent for dohPingAfter is checked, and closed without
	// answer after dohPingWait: longer than a query waits, so that a slow link
	// is not taken for a dead one.
	dohPingAfter = 3 * time.Second
	dohPingWait  = 3 * time.Second
)

// upstream is a live forwarder. Its configuration never changes once
// built; a reload with the same connection settings makes a new upstream
// that shares the link (connection pool and health) of the previous one.
type upstream struct {
	cfg dnsconf.Forwarder
	*link
}

// link is the live part of an upstream: connections and health.
type link struct {
	tlsConf *tls.Config
	doh     *http.Client
	pool    chan *dns.Conn // idle DoT connections

	mu          sync.Mutex
	failures    int
	downUntil   time.Time
	lastErr     string
	lastLatency time.Duration
	lastCheck   time.Time
	speed       time.Duration // average of measure (0 = not known)
	lastMeasure time.Time
	keyex       *keyex.Info // of the last TLS connection (nil = not known)

	letters letterCase
}

// Health is the public health view of a forwarder.
type Health struct {
	ID            string     `json:"id"`
	Healthy       bool       `json:"healthy"`
	LastError     string     `json:"lastError"`
	LastLatencyMs float64    `json:"lastLatencyMs"`
	SpeedMs       float64    `json:"speedMs"` // what the forwarders are sorted by in mode "fastest" (0 = not known)
	LastCheckAt   *time.Time `json:"lastCheckAt"`
	// KeyExchange of the last connection; null for udp and tcp, or before the first one.
	KeyExchange *keyex.Info `json:"keyExchange"`
}

func newUpstream(f dnsconf.Forwarder, roots *x509.CertPool) *upstream {
	u := &upstream{cfg: f, link: &link{}}
	if f.Protocol == dnsconf.ProtoDoT || f.Protocol == dnsconf.ProtoDoH {
		name := f.TLSServerName
		if name == "" {
			name = f.Address
		}
		// The interface of a link-local address (fe80::1%eth0) says how to reach
		// the server: no certificate has it.
		if ip, err := netip.ParseAddr(name); err == nil {
			name = ip.WithZone("").String()
		}
		u.tlsConf = &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12, RootCAs: roots,
			InsecureSkipVerify: !f.TLSVerify} //nolint:gosec // only when the admin disables verification explicitly
	}
	switch f.Protocol {
	case dnsconf.ProtoDoT:
		u.pool = make(chan *dns.Conn, 4)
	case dnsconf.ProtoDoH:
		target := net.JoinHostPort(f.Address, strconv.Itoa(f.Port))
		dialer := &net.Dialer{Timeout: tryTimeout}
		tr := &http.Transport{
			Proxy: nil, // a LAN DNS server talks to its upstream directly
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				// Always dial the bootstrap IP: no DNS lookup for the DoH host.
				return dialer.DialContext(ctx, network, target)
			},
			TLSClientConfig:     u.tlsConf,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        8,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: tryTimeout,
			// Without it, a connection that goes silent (a router that forgot
			// it, a new WAN address) keeps every query for a quarter of an
			// hour: a query given up does not close it, unlike in HTTP/1.1. A
			// slow server still answers a ping.
			HTTP2: &http.HTTP2Config{SendPingTimeout: dohPingAfter, PingTimeout: dohPingWait},
		}
		u.doh = &http.Client{Transport: tr, Timeout: tryTimeout + time.Second}
	}
	return u
}

func (u *link) close() {
	if u.pool != nil {
		for {
			select {
			case c := <-u.pool:
				c.Close()
			default:
				return
			}
		}
	}
	if u.doh != nil {
		u.doh.CloseIdleConnections()
	}
}

func (u *upstream) label() string {
	if u.cfg.Protocol == dnsconf.ProtoDoH {
		return dnsconf.PublicDoHURL(u.cfg.DoHURL)
	}
	return strings.ToUpper(u.cfg.Protocol) + " " + net.JoinHostPort(u.cfg.Address, strconv.Itoa(u.cfg.Port))
}

// sawTLS keeps how the connection agreed on its keys, for the interface.
func (u *link) sawTLS(cs *tls.ConnectionState) {
	k := keyex.Of(cs)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.keyex = k
}

func (u *link) available(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return !now.Before(u.downUntil)
}

func (u *link) record(err error, latency time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.lastCheck = time.Now()
	if err == nil {
		u.failures, u.downUntil, u.lastErr, u.lastLatency = 0, time.Time{}, "", latency
		return
	}
	u.failures++
	u.lastErr = humanError(err)
	// Back off 5 s, 10 s, 20 s... up to 60 s after repeated failures.
	if u.failures >= 2 {
		d := 5 * time.Second << min(u.failures-2, 4)
		if d > time.Minute {
			d = time.Minute
		}
		u.downUntil = time.Now().Add(d)
	}
}

// Background probes: the health of an upstream comes from real traffic,
// but a backup one only gets traffic when those before it fail, so a single
// failure would stay on screen forever. Probes keep it current.
const (
	probeDownEvery = 30 * time.Second // upstream in failure: retry soon
	probeIdleEvery = 5 * time.Minute  // healthy but no recent traffic
	measureEvery   = 30 * time.Second // forwarders sorted by their speed
)

// needsProbe reports whether the health of this upstream is stale.
func (u *link) needsProbe(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.lastCheck.IsZero() {
		return true
	}
	age := now.Sub(u.lastCheck)
	if u.failures > 0 {
		return age >= probeDownEvery
	}
	return age >= probeIdleEvery
}

// needsMeasure is needsProbe for an upstream sorted by its speed.
func (u *link) needsMeasure(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return now.Sub(u.lastMeasure) >= measureEvery-time.Second // the ticks of the caller are not exact
}

// probeQuery is the query used by tests and probes: ". NS", always answered.
func probeQuery() *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeNS)
	q.SetEdns0(ednsSize, false)
	return q
}

// probeErr turns a probe answer into the error recorded for the upstream.
func probeErr(r *dns.Msg, err error) error {
	if err == nil && r.Rcode == dns.RcodeRefused {
		return errors.New("le serveur a refusé la requête (REFUSED)")
	}
	return err
}

// enabled returns every enabled upstream (global and conditional).
func (f *forwarders) enabled() []*upstream {
	if f == nil {
		return nil
	}
	out := append([]*upstream(nil), f.global...)
	for _, g := range f.conditional {
		out = append(out, g...)
	}
	return out
}

func (u *upstream) health() Health {
	u.mu.Lock()
	defer u.mu.Unlock()
	h := Health{ID: u.cfg.ID, Healthy: u.failures == 0, LastError: u.lastErr,
		LastLatencyMs: float64(u.lastLatency.Microseconds()) / 1000, SpeedMs: float64(u.speed.Microseconds()) / 1000, KeyExchange: u.keyex}
	if !u.lastCheck.IsZero() {
		t := u.lastCheck
		h.LastCheckAt = &t
	}
	return h
}

// exchange sends one query to this upstream. An old server refuses the queries
// with EDNS, and its answer has none: it is asked again without (RFC 6891 §7).
func (u *upstream) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	r, err := u.exchangeOnce(ctx, q)
	if err != nil || !notUnderstood(r) || r.IsEdns0() != nil || q.IsEdns0() == nil {
		return r, err
	}
	plain := withoutEDNS(q)
	again, err := u.exchangeOnce(ctx, plain)
	if err != nil {
		return r, nil // it did answer: not a failure of this upstream
	}
	again.Id = q.Id
	return again, nil
}

// notUnderstood reports an answer that says nothing of the name: the server
// cannot read or handle the query.
func notUnderstood(r *dns.Msg) bool {
	return r.Rcode == dns.RcodeFormatError || r.Rcode == dns.RcodeNotImplemented
}

// withoutEDNS is the same query without its OPT record, under another id.
func withoutEDNS(q *dns.Msg) *dns.Msg {
	p := q.Copy()
	p.Id = dns.Id()
	p.Extra = slices.DeleteFunc(p.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
	return p
}

func (u *upstream) exchangeOnce(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	addr := net.JoinHostPort(u.cfg.Address, strconv.Itoa(u.cfg.Port))
	switch u.cfg.Protocol {
	case dnsconf.ProtoUDP:
		c := &dns.Client{Net: "udp", Timeout: tryTimeout, UDPSize: ednsSize}
		r, err := exchangeDatagram(ctx, c, q, addr, udpResend, &u.letters)
		return checkAnswer(q, r, err)
	case dnsconf.ProtoTCP:
		c := &dns.Client{Net: "tcp", Timeout: tryTimeout}
		r, _, err := c.ExchangeContext(ctx, q, addr)
		return checkAnswer(q, r, err)
	case dnsconf.ProtoDoT:
		r, err := u.exchangeDoT(ctx, q, addr)
		return checkAnswer(q, r, err)
	case dnsconf.ProtoDoH:
		r, err := u.exchangeDoH(ctx, q)
		return checkAnswer(q, r, err)
	}
	return nil, fmt.Errorf("protocole inconnu %q", u.cfg.Protocol)
}

// answersTo tells whether r is an answer to q: same id, same question. An
// error without its question (some servers leave it out) is one too.
func answersTo(q, r *dns.Msg) bool {
	if r.Id != q.Id || !r.Response {
		return false
	}
	if len(r.Question) == 0 {
		return r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError
	}
	a, b := q.Question[0], r.Question[0]
	return len(r.Question) == 1 && a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

func checkAnswer(q, r *dns.Msg, err error) (*dns.Msg, error) {
	if err != nil {
		return nil, err
	}
	if !answersTo(q, r) {
		return nil, errors.New("réponse à une autre question")
	}
	if r.Rcode > 0xF {
		// Extended codes (RFC 6891) are errors of the exchange, not answers
		// for the client. It might read the low bits only: NOERROR.
		return nil, fmt.Errorf("réponse %s", dns.RcodeToString[r.Rcode])
	}
	return r, nil
}

func (u *upstream) exchangeDoT(ctx context.Context, q *dns.Msg, addr string) (*dns.Msg, error) {
	// Try a pooled connection first; a stale one fails fast and we redial.
	// The others are as old: they are closed, not tried.
	for attempt := 0; ; attempt++ {
		var conn *dns.Conn
		pooled := false
		if attempt == 0 {
			select {
			case conn = <-u.pool:
				pooled = true
			default:
			}
		} else {
			u.close()
		}
		if conn == nil {
			d := tls.Dialer{NetDialer: &net.Dialer{Timeout: tryTimeout}, Config: u.tlsConf}
			c, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			if tc, ok := c.(*tls.Conn); ok {
				cs := tc.ConnectionState()
				u.sawTLS(&cs)
			}
			conn = &dns.Conn{Conn: c}
		}
		deadline, _ := ctx.Deadline()
		_ = conn.SetDeadline(deadline)
		if err := conn.WriteMsg(q); err != nil {
			conn.Close()
			if pooled {
				continue
			}
			return nil, err
		}
		r, err := conn.ReadMsg()
		if err != nil {
			conn.Close()
			if pooled {
				continue
			}
			return nil, err
		}
		if r.Id != q.Id {
			conn.Close()
			return nil, errors.New("réponse DoT inattendue (identifiant différent)")
		}
		select {
		case u.pool <- conn:
		default:
			conn.Close()
		}
		return r, nil
	}
}

func (u *upstream) exchangeDoH(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	// RFC 8484: use ID 0 for cache friendliness, restore it afterwards.
	id := q.Id
	q2 := q.Copy()
	q2.Id = 0
	wire, err := q2.Pack()
	if err != nil {
		return nil, err
	}
	resp, err := u.postDoH(ctx, wire)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	u.sawTLS(resp.TLS)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("le serveur DoH a répondu HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, fmt.Errorf("réponse DoH illisible : %w", err)
	}
	r.Id = id
	return r, nil
}

// postDoH sends a DoH query. The server may close a kept-alive connection
// just as the query goes out on it (idle timeout, request limit, restart),
// and Go does not replay a POST by itself: a query lost on a reused
// connection is sent once more, on a new connection. A failure on a new
// connection is the server's: it is not retried. The other connections open are
// as old: they are closed, not tried, also when there was no answer in time.
func (u *upstream) postDoH(ctx context.Context, wire []byte) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.cfg.DoHURL, bytes.NewReader(wire))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		var reused atomic.Bool
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused.Store(i.Reused) },
		}))
		resp, err := u.doh.Do(req)
		if err != nil && reused.Load() && !errors.Is(ctx.Err(), context.Canceled) {
			u.doh.CloseIdleConnections() // those in use stay
		}
		if err == nil || attempt > 0 || !reused.Load() || ctx.Err() != nil {
			return resp, err
		}
	}
}

// humanError turns network errors into short French messages for the UI.
func humanError(err error) string {
	var cve *tls.CertificateVerificationError
	var uae x509.UnknownAuthorityError
	var hne x509.HostnameError
	var ne net.Error
	msg := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		msg = ue.Err.Error() // without the DoH address, which may hold a secret
	}
	switch {
	case errors.As(err, &hne):
		return "certificat TLS invalide : il ne correspond pas au nom attendu (" + hne.Host + ")"
	case errors.As(err, &uae):
		return "certificat TLS non reconnu (autorité inconnue)"
	case errors.As(err, &cve):
		return "certificat TLS invalide : " + cve.Err.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "pas de réponse (délai dépassé)"
	case strings.Contains(msg, "connection refused"):
		return "connexion refusée"
	case strings.Contains(msg, "network is unreachable"), strings.Contains(msg, "no route to host"):
		return "serveur injoignable (réseau)"
	case strings.Contains(msg, "connection reset"):
		return "connexion coupée par le serveur"
	}
	return msg
}

// forwarders is an immutable snapshot of the configured upstreams.
type forwarders struct {
	global      []*upstream
	conditional map[string][]*upstream // domain FQDN -> ordered upstreams
	all         map[string]*upstream   // by id
	fastest     bool                   // the global ones are tried from the fastest to the slowest
}

func buildForwarders(list []*dnsconf.Forwarder, old *forwarders, roots *x509.CertPool, fastest bool) *forwarders {
	f := &forwarders{conditional: map[string][]*upstream{}, all: map[string]*upstream{}, fastest: fastest}
	for _, c := range list {
		var u *upstream
		// Keep the live state (pool, health) of an unchanged forwarder; the
		// previous upstream may still be in use, so it is not modified.
		if old != nil {
			if prev := old.all[c.ID]; prev != nil && sameUpstream(prev.cfg, *c) {
				u = &upstream{cfg: *c, link: prev.link}
			}
		}
		if u == nil {
			u = newUpstream(*c, roots)
		}
		f.all[c.ID] = u
		if !c.Enabled {
			continue
		}
		if c.Domain == "" {
			f.global = append(f.global, u)
		} else {
			d := dns.Fqdn(c.Domain)
			f.conditional[d] = append(f.conditional[d], u)
		}
	}
	if old != nil {
		for id, u := range old.all {
			if n := f.all[id]; n == nil || n.link != u.link {
				u.close()
			}
		}
	}
	return f
}

// changedDomains lists the domains whose upstreams differ between two
// configurations ("" = the global ones).
func changedDomains(a, b *forwarders) []string {
	differ := func(x, y []*upstream) bool {
		return !slices.EqualFunc(x, y, func(p, q *upstream) bool { return sameUpstream(p.cfg, q.cfg) })
	}
	var out []string
	if differ(a.global, b.global) {
		out = append(out, "")
	}
	for d, g := range a.conditional {
		if differ(g, b.conditional[d]) {
			out = append(out, d)
		}
	}
	for d := range b.conditional {
		if len(a.conditional[d]) == 0 {
			out = append(out, d)
		}
	}
	return out
}

func sameUpstream(a, b dnsconf.Forwarder) bool {
	return a.Protocol == b.Protocol && a.Address == b.Address && a.Port == b.Port &&
		a.TLSServerName == b.TLSServerName && a.TLSVerify == b.TLSVerify && a.DoHURL == b.DoHURL
}

// pick returns the ordered upstreams for qname: the most specific
// conditional group, else the global list.
func (f *forwarders) pick(qname string) []*upstream {
	if f == nil {
		return nil
	}
	if g := f.pickConditional(qname); len(g) > 0 {
		return g
	}
	if f.fastest {
		return bySpeed(f.global)
	}
	return f.global
}

// bySpeed sorts upstreams from the fastest to the slowest. Those not measured
// yet come last, in their order.
func bySpeed(ups []*upstream) []*upstream {
	type timed struct {
		u     *upstream
		speed time.Duration
	}
	list := make([]timed, len(ups))
	for i, u := range ups {
		u.mu.Lock()
		list[i] = timed{u, u.speed}
		u.mu.Unlock()
		if list[i].speed == 0 {
			list[i].speed = time.Hour
		}
	}
	slices.SortStableFunc(list, func(a, b timed) int { return cmp.Compare(a.speed, b.speed) })
	out := make([]*upstream, len(ups))
	for i, l := range list {
		out[i] = l.u
	}
	return out
}

// measure updates the health and the speed of the upstream. The speed never
// comes from the queries of the clients: they depend on the names asked, and
// only go to the first upstream. The same question to all of them, twice, the
// first one opening the connection if needed, compares like with like.
func (u *upstream) measure(ctx context.Context) {
	u.mu.Lock()
	u.lastMeasure = time.Now()
	u.mu.Unlock()
	for i := range 2 {
		start := time.Now()
		r, err := u.exchange(ctx, probeQuery())
		took := time.Since(start)
		if ctx.Err() != nil {
			return
		}
		err = probeErr(r, err)
		u.record(err, took)
		if err != nil {
			return
		}
		if i == 1 {
			u.mu.Lock()
			if u.speed == 0 {
				u.speed = took
			} else { // smoothed: one slow answer does not change the order
				u.speed = (3*u.speed + took) / 4
			}
			u.mu.Unlock()
		}
	}
}

// pickConditional returns the most specific conditional group for qname.
func (f *forwarders) pickConditional(qname string) []*upstream {
	if f == nil {
		return nil
	}
	for n := strings.ToLower(dns.Fqdn(qname)); n != "."; n = parentName(n) {
		if g := f.conditional[n]; len(g) > 0 {
			return g
		}
	}
	return nil
}

// errNoForwarder is returned when nothing is configured for a name.
var errNoForwarder = errors.New("aucun redirecteur configuré")

// resolve tries each upstream in order, skipping those in back-off unless
// all of them are. Transport errors, REFUSED and the answers that say nothing
// of the name move to the next one.
func (f *forwarders) resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, *upstream, error) {
	ups := f.pick(q.Question[0].Name)
	if len(ups) == 0 {
		return nil, nil, errNoForwarder
	}
	now := time.Now()
	order := make([]*upstream, 0, len(ups))
	var down []*upstream
	for _, u := range ups {
		if u.available(now) {
			order = append(order, u)
		} else {
			down = append(down, u)
		}
	}
	order = append(order, down...)
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	var lastErr error
	var lastResp *dns.Msg
	var lastUp *upstream
	var errs []string
	for _, u := range order {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		r, err := u.exchange(ctx, q)
		if err == nil && r.Rcode == dns.RcodeRefused {
			err = errors.New("le serveur a refusé la requête (REFUSED)")
		}
		// A query cut short by the caller or by the overall budget (earlier
		// upstreams used it up) says nothing of this upstream.
		if err == nil || ctx.Err() == nil {
			u.record(err, time.Since(start))
		}
		if err != nil {
			lastErr = err
			errs = append(errs, u.label()+" : "+humanError(err))
			continue
		}
		if r.Rcode == dns.RcodeServerFailure || notUnderstood(r) {
			lastResp, lastUp = r, u // maybe a real upstream failure: try the next one
			continue
		}
		return r, u, nil
	}
	if lastResp != nil {
		return lastResp, lastUp, nil
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	if len(errs) > 0 {
		lastErr = &resolveError{last: lastErr, msg: strings.Join(errs, " ; ")}
	}
	return nil, nil, lastErr
}

// resolveError gives the error of every upstream tried (logs), and
// unwraps to the last one.
type resolveError struct {
	last error
	msg  string
}

func (e *resolveError) Error() string { return e.msg }
func (e *resolveError) Unwrap() error { return e.last }

// TestResult is the answer of a forwarder test.
type TestResult struct {
	OK        bool     `json:"ok"`
	LatencyMs float64  `json:"latencyMs"`
	Rcode     string   `json:"rcode"`
	Answers   []string `json:"answers"`
	Error     string   `json:"error"`
}
