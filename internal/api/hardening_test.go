package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

// A refused login with a huge user name stores nothing big, and the
// attempts refused by the lockout are written once per client and window.
func TestLoginFailuresCannotFillTheAuditLog(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client()
	huge := strings.Repeat("x", 512<<10)
	for i := 0; i < 20; i++ {
		c.expect("POST", "/api/v1/auth/login", map[string]string{"username": huge, "password": "whatever pass"}, 401, TBadCredentials)
	}
	for i := 0; i < 10; i++ {
		c.expect("POST", "/api/v1/auth/login", map[string]string{"username": huge, "password": "whatever pass"}, 429, TRateLimited)
	}
	items, _, _ := h.audit.List(context.Background(), audit.Query{Action: "auth.login.failure", Limit: 500})
	limited := 0
	for _, e := range items {
		if len(e.Actor)+len(e.Target) > 300 {
			t.Fatalf("user name stored (%d bytes)", len(e.Actor))
		}
		if e.Details["reason"] == "rate_limited" {
			limited++
		}
	}
	if len(items) != 21 || limited != 1 {
		t.Fatalf("%d failure entries (%d rate limited), want 21 (1)", len(items), limited)
	}
}

// Too many password checks running: 429 with Retry-After, not 500.
func TestBusyAnswers429(t *testing.T) {
	h := newHarness(t, nil)
	w := httptest.NewRecorder()
	h.srv.fail(w, httptest.NewRequest("POST", "/api/v1/auth/login", nil), auth.ErrBusy)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), TRateLimited) {
		t.Fatalf("busy: %d %q", w.Code, w.Body.String())
	}
}

func rpFor(h *harness, host, origin string) (auth.RP, string) {
	r := httptest.NewRequest("GET", "https://"+host+"/", nil)
	r = r.WithContext(context.WithValue(r.Context(), keyClient, clientInfo{Host: host, Origin: origin}))
	return h.srv.rp(r)
}

func setRPID(t *testing.T, h *harness, id string) {
	t.Helper()
	sec := h.auth.Security()
	sec.WebAuthnRPID = id
	if _, err := h.auth.SetSecurity(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
}

// The origin a passkey answer must carry comes from the configuration, not
// from the Host header: a parent RP ID does not open the door to every
// sub-domain.
func TestWebAuthnOriginFromConfig(t *testing.T) {
	h := newHarness(t, nil)
	if rp, why := rpFor(h, "leazone.test", "https://leazone.test"); why != "" || rp.ID != "leazone.test" || rp.Origins[0] != "https://leazone.test" {
		t.Fatalf("simple install: %+v %q", rp, why)
	}
	setRPID(t, h, "test")
	if rp, why := rpFor(h, "evil.test", "https://evil.test"); why == "" {
		t.Fatalf("sub-domain accepted without a public URL: %+v", rp)
	} else if !strings.Contains(why, "Adresse publique") {
		t.Fatalf("unclear reason: %q", why)
	}
	if _, why := rpFor(h, "test", "https://test"); why != "" {
		t.Fatalf("RP ID itself refused: %q", why)
	}

	h = newHarness(t, map[string]string{"LEAZONE_PUBLIC_URL": "https://leazone.test"})
	setRPID(t, h, "test")
	rp, why := rpFor(h, "leazone.test", "https://leazone.test")
	if why != "" || rp.ID != "test" || len(rp.Origins) != 1 || rp.Origins[0] != "https://leazone.test" {
		t.Fatalf("public URL: %+v %q", rp, why)
	}
	if rp, why := rpFor(h, "evil.test", "https://evil.test"); why == "" {
		t.Fatalf("other host accepted with a public URL: %+v", rp)
	}
}

// Several addresses under one domain (each cluster node, the virtual IP):
// one passkey works at each of them, and only at them.
func TestWebAuthnSeveralOrigins(t *testing.T) {
	h := newHarness(t, map[string]string{"LEAZONE_PUBLIC_URL": "https://dns.test"})
	sec := h.auth.Security()
	sec.WebAuthnOrigins = []string{"https://dns1.test:8443", "dns2.test", "https://dns2.test:443"}
	if _, err := h.auth.SetSecurity(context.Background(), sec); err == nil {
		t.Fatal("several addresses accepted without a common domain")
	}
	sec.WebAuthnRPID = "test"
	sec.WebAuthnOrigins = append(sec.WebAuthnOrigins, "https://dns.other:8443")
	if _, err := h.auth.SetSecurity(context.Background(), sec); err == nil {
		t.Fatal("address outside the domain accepted")
	}
	sec.WebAuthnOrigins = []string{"https://dns1.test:8443", "dns2.test", "https://DNS2.test:443/"}
	saved, err := h.auth.SetSecurity(context.Background(), sec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(saved.WebAuthnOrigins, ",") != "https://dns1.test:8443,https://dns2.test" {
		t.Fatalf("normalized: %v", saved.WebAuthnOrigins)
	}
	for _, c := range [][2]string{{"dns1.test", "https://dns1.test:8443"}, {"dns2.test", "https://dns2.test"}, {"dns.test", "https://dns.test"}} {
		rp, why := rpFor(h, c[0], c[1])
		if why != "" || rp.ID != "test" || len(rp.Origins) != 3 {
			t.Fatalf("%s: %+v %q", c[1], rp, why)
		}
	}
	for _, c := range [][2]string{{"dns1.test", "https://dns1.test"}, {"evil.test", "https://evil.test"}} {
		if rp, why := rpFor(h, c[0], c[1]); why == "" {
			t.Fatalf("%s accepted: %+v", c[1], rp)
		}
	}
}

// Operators manage records and leases, not the blocking module.
func TestBlockingNeedsConfigWrite(t *testing.T) {
	h := newHarness(t, nil)
	adminClient(t, h) // policy: MFA for admins only
	if _, err := h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password 1"); err != nil {
		t.Fatal(err)
	}
	c := h.client()
	if st := c.login("op", "operator password 1"); st.State != "authenticated" {
		t.Fatalf("operator login: %s", st.State)
	}
	c.expect("POST", "/api/v1/blocking/pause", map[string]int{"minutes": 5}, 403, TForbidden)
	c.expect("POST", "/api/v1/blocking/refresh", nil, 403, TForbidden)
	c.expect("POST", "/api/v1/blocking/rules", map[string]string{"domain": "ads.example.com", "kind": "deny"}, 403, TForbidden)
	c.expect("DELETE", "/api/v1/blocking/rules/x", nil, 403, TForbidden)
	if s := c.do("GET", "/api/v1/blocking/rules", nil, nil); s != 200 {
		t.Fatalf("operator read: %d", s)
	}
}

// After the policy switched to "passkey only", a TOTP-only user in the
// forced setup must prove the TOTP before enrolling a passkey.
func TestPasskeyOnlySetupNeedsTheOldTOTP(t *testing.T) {
	h := newHarness(t, nil)
	_, secret, _ := adminWithSecret(t, h)
	sec := h.auth.Security()
	sec.MFAMethods = "passkey"
	if _, err := h.auth.SetSecurity(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
	c := h.client()
	if st := c.login("admin", adminPass); st.State != "mfa_setup_required" {
		t.Fatalf("login: %s", st.State)
	}
	c.expect("POST", "/api/v1/me/passkeys/begin", nil, 403, TStepUp)
	c.expect("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": "000000"}, 401, TBadCredentials)
	h.clock = 31 * time.Second
	if s := c.do("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}, nil); s != 200 {
		t.Fatalf("TOTP proof: %d", s)
	}
	// The proof only opens the enrollment.
	c.expect("GET", "/api/v1/users", nil, 403, TMFARequired)
	var begin struct {
		CeremonyID string          `json:"ceremonyId"`
		Options    json.RawMessage `json:"options"`
	}
	if s := c.do("POST", "/api/v1/me/passkeys/begin", nil, &begin); s != 200 {
		t.Fatalf("passkey begin after the proof: %d", s)
	}
	sa := newSoftAuthenticator(t, "https://"+testHost, testHost)
	var enroll struct {
		Session stateResp `json:"session"`
	}
	finish := map[string]any{"ceremonyId": begin.CeremonyID, "name": "clé", "credential": sa.create(begin.Options)}
	if s := c.do("POST", "/api/v1/me/passkeys/finish", finish, &enroll); s != 200 || enroll.Session.State != "authenticated" {
		t.Fatalf("passkey finish: %d %+v", s, enroll)
	}
}

// The session cookie and the CSRF token change when the login completes;
// the pending cookie is worthless afterwards.
func TestSessionRenewedAfterSecondFactor(t *testing.T) {
	h := newHarness(t, nil)
	_, secret, _ := adminWithSecret(t, h)
	c := h.client()
	st := c.login("admin", adminPass)
	u, _ := url.Parse("https://" + testHost + "/")
	old := c.hc.Jar.Cookies(u)
	h.clock = 31 * time.Second
	var full stateResp
	if s := c.do("POST", "/api/v1/auth/mfa/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}, &full); s != 200 {
		t.Fatalf("mfa: %d", s)
	}
	if full.State != "authenticated" || full.CSRFToken == st.CSRFToken || full.CSRFToken == "" {
		t.Fatalf("CSRF token not renewed: %+v", full)
	}
	if now := c.hc.Jar.Cookies(u); len(now) != 1 || len(old) != 1 || now[0].Value == old[0].Value {
		t.Fatal("session cookie not renewed")
	}
	if s := c.do("GET", "/api/v1/me", nil, nil); s != 200 {
		t.Fatalf("new session: %d", s)
	}
	thief := h.client()
	thief.hc.Jar.SetCookies(u, old)
	var anon stateResp
	thief.do("GET", "/api/v1/auth/session", nil, &anon)
	if anon.State != "anonymous" {
		t.Fatalf("pending cookie still works: %s", anon.State)
	}
}

// An account without a factor re-enters its password before adding one
// (or a token) from a session that is no longer fresh.
func TestFirstFactorNeedsPasswordWhenSessionIsOld(t *testing.T) {
	h := newHarness(t, nil)
	admin := adminClient(t, h)
	if _, err := h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password 1"); err != nil {
		t.Fatal(err)
	}
	c := h.client()
	c.login("op", "operator password 1")
	if s := c.do("POST", "/api/v1/me/totp/setup", nil, nil); s != 200 {
		t.Fatalf("right after login: %d", s)
	}
	h.clock = 6 * time.Minute
	c.expect("POST", "/api/v1/me/passkeys/begin", nil, 403, TStepUp)
	c.expect("POST", "/api/v1/me/totp/setup", nil, 403, TStepUp)
	c.expect("POST", "/api/v1/me/tokens", map[string]string{"name": "a", "scope": "read"}, 403, TStepUp)
	c.expect("POST", "/api/v1/auth/step-up/password", map[string]string{"password": "wrong password!"}, 422, TValidation)
	if s := c.do("POST", "/api/v1/auth/step-up/password", map[string]string{"password": "operator password 1"}, nil); s != 200 {
		t.Fatalf("password step-up: %d", s)
	}
	if s := c.do("POST", "/api/v1/me/totp/setup", nil, nil); s != 200 {
		t.Fatalf("after the password step-up: %d", s)
	}
	// An account with a factor must use it.
	admin.expect("POST", "/api/v1/auth/step-up/password", map[string]string{"password": adminPass}, 403, TForbidden)
}

func importTestCert(t *testing.T, h *harness) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: testHost}, DNSNames: []string{testHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	if _, err := h.srv.tls.Import(context.Background(), string(certPEM), string(keyPEM)); err != nil {
		t.Fatal(err)
	}
}

func hsts(t *testing.T, c *testClient) string {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://"+testHost+"/api/v1/system/info", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Strict-Transport-Security")
}

// HSTS on direct access with an imported certificate only.
func TestHSTSWithImportedCertificate(t *testing.T) {
	h := newHarness(t, nil)
	if v := hsts(t, h.client()); v != "" {
		t.Fatalf("HSTS with the self-signed certificate: %q", v)
	}
	importTestCert(t, h)
	if v := hsts(t, h.client()); v != "max-age=31536000" {
		t.Fatalf("HSTS with an imported certificate: %q", v)
	}
	p := newHarness(t, map[string]string{"LEAZONE_TRUSTED_PROXIES": "127.0.0.1"})
	importTestCert(t, p)
	if v := hsts(t, p.client()); v != "" {
		t.Fatalf("HSTS behind a trusted proxy: %q", v)
	}
}

// addPasskey registers a passkey for the user signed in on c.
func addPasskey(t *testing.T, c *testClient, sa *softAuthenticator) {
	t.Helper()
	var begin struct {
		CeremonyID string          `json:"ceremonyId"`
		Options    json.RawMessage `json:"options"`
	}
	if s := c.do("POST", "/api/v1/me/passkeys/begin", nil, &begin); s != 200 {
		t.Fatalf("passkey begin: %d", s)
	}
	if s := c.do("POST", "/api/v1/me/passkeys/finish", map[string]any{"ceremonyId": begin.CeremonyID, "name": "k",
		"credential": sa.create(begin.Options)}, nil); s != 200 {
		t.Fatalf("passkey finish: %d", s)
	}
}

// "Passkeys only" is refused while it would leave no admin able to log in.
func TestPasskeyOnlyNeedsAWorkingPasskey(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	put := func(sec auth.SecuritySettings) (int, string) {
		var p struct{ Errors map[string]string }
		s := c.do("PUT", "/api/v1/settings/security", sec, &p)
		return s, p.Errors["mfaMethods"]
	}
	sec := h.auth.Security()
	sec.MFAMethods = "passkey"
	if s, msg := put(sec); s != 422 || !strings.Contains(msg, "aucun administrateur") {
		t.Fatalf("without any passkey: %d %q", s, msg)
	}
	// The passkey of a disabled admin, or of somebody else, opens nothing.
	ctx := context.Background()
	old, err := h.auth.CreateUser(ctx, "old", auth.RoleAdmin, "a long enough one")
	if err != nil {
		t.Fatal(err)
	}
	o := h.client()
	o.login("old", "a long enough one")
	addPasskey(t, o, newSoftAuthenticator(t, "https://"+testHost, testHost))
	off := true
	if _, err := h.auth.UpdateUser(ctx, old.ID, nil, &off); err != nil {
		t.Fatal(err)
	}
	if s, _ := put(sec); s != 422 {
		t.Fatalf("passkey of a disabled admin: %d", s)
	}
	addPasskey(t, c, newSoftAuthenticator(t, "https://"+testHost, testHost))
	// With another domain, the passkeys die at once.
	moved := sec
	moved.WebAuthnRPID, moved.WebAuthnOrigins = "test", []string{"https://" + testHost}
	if s, msg := put(moved); s != 422 || !strings.Contains(msg, "RP ID") {
		t.Fatalf("with another domain: %d %q", s, msg)
	}
	// An address where passkeys do not work.
	h.srv.cfg.PublicURL = "https://autre.test"
	if s, msg := put(sec); s != 422 || !strings.Contains(msg, "https://autre.test") {
		t.Fatalf("at another address: %d %q", s, msg)
	}
	h.srv.cfg.PublicURL = ""
	if h.auth.Security().MFAMethods == "passkey" {
		t.Fatal("refused settings saved")
	}
	if s, msg := put(sec); s != 200 {
		t.Fatalf("with a passkey: %d %q", s, msg)
	}
	// Already chosen: the other settings can still be saved.
	h.srv.cfg.PublicURL = "https://autre.test"
	sec.SessionMaxHours = 8
	if s, _ := put(sec); s != 200 {
		t.Fatalf("other setting: %d", s)
	}
}

// The only passkey of the admin was registered under the previous name of the
// server. "Passkeys only" is accepted under the new name, where it cannot work.
func TestPasskeyOnlyAfterRename(t *testing.T) {
	h := newHarness(t, nil)
	first, secret, _ := adminWithSecret(t, h)
	addPasskey(t, first, newSoftAuthenticator(t, "https://"+testHost, testHost))
	const now = "https://nouveau.test"
	c := h.client()
	at := func(method, path string, body any) (int, string) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, now+path, strings.NewReader(string(b)))
		req.Header.Set("Origin", now)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", c.csrf)
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		var st stateResp
		if json.Unmarshal(out, &st) == nil && st.CSRFToken != "" {
			c.csrf = st.CSRFToken
		}
		return resp.StatusCode, string(out)
	}
	if s, out := at("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPass}); s != 200 {
		t.Fatalf("login: %d %s", s, out)
	}
	h.clock = 31 * time.Second
	if s, out := at("POST", "/api/v1/auth/mfa/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}); s != 200 {
		t.Fatalf("totp: %d %s", s, out)
	}
	sec := h.auth.Security()
	sec.MFAMethods = "passkey"
	s, out := at("PUT", "/api/v1/settings/security", sec)
	if s != 422 || !strings.Contains(out, "nouveau.test") {
		t.Fatalf("passkeys only accepted: %d %s", s, out)
	}
	// Under the first name, it works.
	if s := first.do("PUT", "/api/v1/settings/security", sec, nil); s != 200 {
		t.Fatalf("under the name of the passkey: %d", s)
	}
}

// Trusted proxies that would close the interface to the admin are refused.
func TestTrustedProxiesKeepTheAdminIn(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	via := func(method, path string, body any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, "https://"+testHost+path, strings.NewReader(string(b)))
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", c.csrf)
		req.Header.Set("X-Forwarded-For", "192.168.5.10")
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var p struct{ Errors map[string]string }
		_ = json.NewDecoder(resp.Body).Decode(&p)
		return resp.StatusCode, p.Errors["trustedProxies"]
	}
	const general = "/api/v1/settings/general"
	proxies := func(v ...string) map[string]any { return map[string]any{"trustedProxies": append([]string{}, v...)} }
	if s, _ := via("PUT", general, proxies("127.0.0.1")); s != 200 {
		t.Fatalf("no allow-list: %d", s)
	}
	sec := h.auth.Security()
	sec.UIAllowedNetworks = []string{"192.168.5.0/24"}
	if s, _ := via("PUT", "/api/v1/settings/security", sec); s != 200 {
		t.Fatalf("allow-list: %d", s)
	}
	for _, v := range []map[string]any{proxies(), proxies("127.0.0.2"), proxies("127.0.0.1", "192.168.5.10")} {
		if s, msg := via("PUT", general, v); s != 422 || !strings.Contains(msg, "127.0.0.1") {
			t.Fatalf("%v: %d %q", v, s, msg)
		}
	}
	if s, msg := via("PUT", general, proxies("127.0.0.1", "nope")); s != 422 || !strings.Contains(msg, "invalide") {
		t.Fatalf("invalid proxy: %d %q", s, msg)
	}
	if s, msg := via("PUT", general, proxies("127.0.0.0/8")); s != 200 {
		t.Fatalf("wider proxy network: %d %q", s, msg)
	}
	if s, _ := via("GET", "/api/v1/me", nil); s != 200 {
		t.Fatalf("locked out: %d", s)
	}
}

// Passkeys work at the public address only, port included: on another port they
// are announced off with the reason, and trying does not lock the second factor.
func TestPasskeysOnAnotherPort(t *testing.T) {
	const direct = "https://" + testHost + ":8443"
	h := newHarness(t, map[string]string{"LEAZONE_PUBLIC_URL": "https://" + testHost})
	_, secret, _ := adminWithSecret(t, h)
	c := h.client()
	at := func(method, host, page, path string, body any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, host+path, strings.NewReader(string(b)))
		if method == "GET" {
			req.Header.Set(PageHeader, page)
		} else {
			req.Header.Set("Origin", page)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", c.csrf)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		var st stateResp
		if json.Unmarshal(out, &st) == nil && st.CSRFToken != "" {
			c.csrf = st.CSRFToken
		}
		return resp.StatusCode, string(out)
	}
	for _, x := range []struct {
		host, page string
		want       bool
	}{
		{"https://" + testHost, "https://" + testHost, true},
		{direct, direct, false},
		{direct, "https://" + testHost, true},  // a proxy passing its own port
		{"https://" + testHost, direct, false}, // a proxy dropping the port
		{"https://" + testHost, "", true},      // not said: as before
	} {
		_, info := at("GET", x.host, x.page, "/api/v1/system/info", nil)
		if got := strings.Contains(info, `"passkeysAvailable":true`); got != x.want {
			t.Errorf("host %s, page %q: available %v, want %v", x.host, x.page, got, x.want)
		}
	}
	if s, out := at("POST", direct, direct, "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPass}); s != 200 {
		t.Fatalf("login: %d %s", s, out)
	}
	for range 2 * 5 {
		for path, body := range map[string]any{"begin": nil, "finish": map[string]any{"ceremonyId": "x", "credential": map[string]any{}}} {
			if s, out := at("POST", direct, direct, "/api/v1/auth/mfa/passkey/"+path, body); s != 400 || !strings.Contains(out, "pas par "+direct) {
				t.Fatalf("%s: %d %s", path, s, out)
			}
		}
	}
	h.clock = 31 * time.Second
	if s, out := at("POST", direct, direct, "/api/v1/auth/mfa/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}); s != 200 {
		t.Fatalf("TOTP after the refused passkeys: %d %s", s, out)
	}
}
