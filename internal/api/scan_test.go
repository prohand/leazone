package api

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

// The password of an account whose second factor is the provider does not
// open the forced setup: a factor enrolled there would replace the provider.
func TestPasswordDoesNotReplaceTrustedProvider(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	admin.saveSSO(p.settings(map[string]any{"trustMfa": true}))
	u := h.user("marie", auth.RoleAdmin)

	// A setup opened before the account was linked.
	early := h.client()
	if st := early.login("marie", "user password 123"); st.State != "mfa_setup_required" {
		t.Fatalf("not linked yet: %s", st.State)
	}
	if err := h.auth.LinkSSO(ctx, u.ID, &auth.SSOIdentity{Issuer: p.ts.URL, Subject: "sub-1"}); err != nil {
		t.Fatal(err)
	}
	early.expect("POST", "/api/v1/me/totp/setup", nil, 403, TForbidden)

	in := map[string]string{"username": "marie", "password": "user password 123"}
	h.client().expect("POST", "/api/v1/auth/login", in, 403, TForbidden)
	c := h.client()
	h.expectPage(c.ssoLogin(p), "/")
	if c.state() != "authenticated" {
		t.Fatal("login at the provider")
	}
	// The way back when the provider is gone: the MFA reset.
	if err := h.auth.ResetMFA(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if st := h.client().login("marie", "user password 123"); st.State != "mfa_setup_required" {
		t.Fatalf("after the reset: %s", st.State)
	}
}

// A second forced setup does not add a factor once the account has one.
func TestSecondForcedSetupRefused(t *testing.T) {
	h := newHarness(t, nil)
	h.user("marie", auth.RoleAdmin)
	a, b := h.client(), h.client()
	a.login("marie", "user password 123")
	b.login("marie", "user password 123")
	var setup auth.TOTPSetup
	if s := a.do("POST", "/api/v1/me/totp/setup", nil, &setup); s != 200 {
		t.Fatalf("setup: %d", s)
	}
	if s := a.do("POST", "/api/v1/me/totp/confirm", map[string]string{"code": totpCode(t, setup.Secret, time.Now())}, nil); s != 200 {
		t.Fatalf("confirm: %d", s)
	}
	b.expect("POST", "/api/v1/me/passkeys/begin", nil, 401, TUnauthenticated)
}

// The API tokens created from a session of the provider end with it.
func TestProviderTokensEndWithIt(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	admin.saveSSO(p.settings(nil))
	u := h.user("marie", auth.RoleOperator)
	local := h.link(p, "marie")
	mint := func(c *testClient) string {
		t.Helper()
		var out struct {
			Token string `json:"token"`
		}
		c.do("POST", "/api/v1/auth/step-up/password", map[string]string{"password": "user password 123"}, nil)
		if s := c.do("POST", "/api/v1/me/tokens", map[string]any{"name": "t", "scope": "read"}, &out); s != 201 {
			t.Fatalf("token: %d", s)
		}
		return out.Token
	}
	valid := func(tok string) bool {
		_, _, err := h.auth.AuthenticateToken(ctx, tok)
		if err != nil && !errors.Is(err, auth.ErrBadToken) {
			t.Fatal(err)
		}
		return err == nil
	}
	viaSSO := func() string {
		t.Helper()
		p.claims["auth_time"] = time.Now().Unix()
		c := h.client()
		h.expectPage(c.ssoLogin(p), "/")
		c.state() // reads the CSRF token
		return mint(c)
	}
	own, first := mint(local), viaSSO()
	if !valid(own) || !valid(first) {
		t.Fatal("tokens refused")
	}
	admin.saveSSO(p.settings(map[string]any{"enabled": false}))
	if !valid(own) || valid(first) {
		t.Fatal("tokens after the end of the SSO")
	}
	admin.saveSSO(p.settings(nil))
	second := viaSSO()
	if err := h.auth.UnlinkSSO(ctx, u.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if !valid(own) || valid(second) {
		t.Fatal("tokens after the unlink")
	}
}

// The provider is no longer trusted for the second factor: the sessions that
// skipped the local one end, also for an account that has one.
func TestTrustWithdrawnEndsSessions(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	admin.saveSSO(p.settings(map[string]any{"trustMfa": true}))
	a, _ := h.auth.GetUserByName(ctx, "admin")
	if err := h.auth.LinkSSO(ctx, a.ID, &auth.SSOIdentity{Issuer: p.ts.URL, Subject: "sub-1"}); err != nil {
		t.Fatal(err)
	}
	c := h.client()
	h.expectPage(c.ssoLogin(p), "/")
	if c.state() != "authenticated" {
		t.Fatal("not logged in")
	}
	admin.saveSSO(p.settings(map[string]any{"trustMfa": false}))
	if c.state() != "anonymous" || admin.state() != "authenticated" {
		t.Fatal("sessions after the end of the trust")
	}
}

// Logins given up at the provider do not fill the audit log.
func TestCancelledSSOLoginsAggregated(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(nil))
	for i := 0; i < 30; i++ {
		c := h.client()
		q := p.authorize(c.begin("/auth/sso/begin", ""))
		q.Del("code")
		q.Set("error", "access_denied")
		h.expectPage(c.callback(q), "/login?sso=cancelled")
	}
	if n := len(h.audited("auth.login.failure")); n != 1 {
		t.Fatalf("%d entries", n)
	}
}

// An unknown challenge is not a guess: it locks nobody out.
func TestExpiredChallengeNotCounted(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 30; i++ {
		h.client().expect("POST", "/api/v1/auth/passkey/finish",
			map[string]any{"ceremonyId": "x", "credential": map[string]string{}}, 400, TBadRequest)
	}
	if n := len(h.audited("auth.login.failure")); n != 0 {
		t.Fatalf("%d entries", n)
	}
	if h.client().login("admin", adminPass).State == "" {
		t.Fatal("client locked out")
	}
}

func TestConnLimiter(t *testing.T) {
	proxy := netip.MustParseAddr("10.0.0.254")
	l := limitConns(nil, func(a netip.Addr) bool { return a == proxy })
	take := func(ip netip.Addr) *limitedConn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return l.take(a, ip)
	}
	host := netip.MustParseAddr("10.0.0.1")
	var conns []*limitedConn
	for c := take(host); c != nil; c = take(host) {
		conns = append(conns, c)
	}
	if len(conns) != maxConnsPerIP {
		t.Fatalf("%d connections for one client", len(conns))
	}
	// Two idle ones: the oldest makes room, then the other, then no more.
	l.connState(conns[5], http.StateIdle)
	time.Sleep(2 * time.Millisecond)
	l.connState(conns[3], http.StateIdle)
	for _, i := range []int{5, 3} {
		if take(host) == nil {
			t.Fatal("refused although a connection is idle")
		}
		if _, err := conns[i].Conn.Write([]byte("x")); err == nil {
			t.Fatalf("idle connection %d still open", i)
		}
		conns[i].Close() // counted once
	}
	if take(host) != nil || len(l.all) != maxConnsPerIP || l.byIP[host] != maxConnsPerIP {
		t.Fatalf("over the limit: %d", len(l.all))
	}
	for i := 0; i < maxConns/2; i++ {
		if take(proxy) == nil {
			t.Fatalf("proxy refused at %d", i)
		}
	}
	other := netip.MustParseAddr("10.0.0.2")
	n := 0
	var last *limitedConn
	for c := take(other); c != nil; c = take(other) {
		n, last = n+1, c
	}
	if n != maxConnsPerIPLow {
		t.Fatalf("%d connections for one client on a busy server", n)
	}
	last.Close()
	if take(other) == nil {
		t.Fatal("closed connection still counted")
	}
}

// A program that opens a connection for each request and leaves it open is
// always answered.
func TestIdleConnectionsMakeRoom(t *testing.T) {
	h := newHarness(t, nil)
	addr, cookie := serve(t, h)
	for _, h2 := range []bool{false, true} {
		for i := 0; i < maxConnsPerIP+20; i++ {
			tr := &http.Transport{ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test
			defer tr.CloseIdleConnections()
			req, _ := http.NewRequest("GET", "https://"+addr+"/api/v1/auth/session", nil)
			req.Header.Set("Cookie", cookie)
			resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				t.Fatalf("request %d (HTTP/2: %v): %v", i, h2, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("request %d: %d", i, resp.StatusCode)
			}
		}
	}
}

// serve runs the real server and returns its address and an admin cookie.
func serve(t *testing.T, h *harness) (addr, cookie string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	u, err := h.auth.GetUserByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := h.auth.CreateSession(ctx, u.ID, auth.LevelFull, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.srv.ListenAndServe(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String(), SessionCookie + "=" + tok
}

// An open dashboard ends within seconds of the end of its session, and one
// user cannot open them without limit.
func TestEventStreamLimits(t *testing.T) {
	h := newHarness(t, nil)
	addr, cookie := serve(t, h)
	hc := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test
	open := func() *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", "https://"+addr+"/api/v1/events", nil)
		req.Header.Set("Cookie", cookie)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	var streams []*http.Response
	for i := 0; i < maxEventStreamsUser; i++ {
		r := open()
		defer r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("stream %d: %d", i, r.StatusCode)
		}
		streams = append(streams, r)
	}
	over := open()
	over.Body.Close()
	if over.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("stream over the limit: %d", over.StatusCode)
	}
	u, _ := h.auth.GetUserByName(context.Background(), "admin")
	if err := h.auth.RevokeUserSessions(context.Background(), u.ID, ""); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, streams[0].Body); close(ended) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("stream still open after the end of the session")
	}
}

// The changes of one user are limited; the logout never is.
func TestChangesPerUserLimited(t *testing.T) {
	h := newHarness(t, nil)
	adminClient(t, h) // only the admins need a second factor
	h.user("ro", auth.RoleReadonly)
	c := h.client()
	c.login("ro", "user password 123")
	refused := false
	for i := 0; i < 2*selfBurst && !refused; i++ {
		refused = c.do("DELETE", "/api/v1/me/sessions/none", nil, nil) == http.StatusTooManyRequests
	}
	if !refused {
		t.Fatal("no limit")
	}
	if s := c.do("POST", "/api/v1/auth/logout", nil, nil); s != 204 {
		t.Fatalf("logout: %d", s)
	}
}

func TestAnonymousAuditBudgetReported(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	for i := 0; i < 700; i++ {
		h.audit.RecordAnonymous(ctx, audit.Entry{Action: "auth.login.failure", Result: audit.Failure})
	}
	var n int
	_ = h.srv.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login.failure'`).Scan(&n)
	if n != 500 {
		t.Fatalf("%d entries", n)
	}
	h.audit.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	h.audit.RecordAnonymous(ctx, audit.Entry{Action: "auth.login.failure", Result: audit.Failure})
	var d string
	_ = h.srv.db.QueryRowContext(ctx, `SELECT details FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&d)
	if !strings.Contains(d, `"suppressedOther":200`) {
		t.Fatalf("details: %s", d)
	}
}
