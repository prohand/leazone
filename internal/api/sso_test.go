package api

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/cluster"
)

const (
	ssoClientID = "leazone-client"
	ssoSecret   = "secret très secret/+"
)

// fakeIDP is an identity provider. It checks what a real one checks
// (redirect URI, client secret, PKCE, one use per code) and lets a test
// change the token.
type fakeIDP struct {
	t   *testing.T
	ts  *httptest.Server
	key *rsa.PrivateKey

	mu     sync.Mutex
	codes  map[string]url.Values // code -> authorization request
	sub    string
	claims map[string]any       // added to the token
	edit   func(map[string]any) // last change of the claims
	alg    string               // RS256 (default), none, HS256, or other-key
	tokens int                  // calls of the token endpoint
	last   url.Values           // last authorization request
}

func newFakeIDP(t *testing.T) *fakeIDP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIDP{t: t, key: key, codes: map[string]url.Values{}, sub: "sub-1", claims: map[string]any{"preferred_username": "marie"}}
	mux := http.NewServeMux()
	p.ts = httptest.NewTLSServer(mux)
	t.Cleanup(p.ts.Close)
	iss := p.ts.URL
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256", "HS256", "none"},
			"code_challenge_methods_supported": []string{"S256"}})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64.EncodeToString(key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("POST /token", p.token)
	return p
}

func (p *fakeIDP) ca() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ts.Certificate().Raw}))
}

func (p *fakeIDP) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens++
	refuse := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": "repeats " + ssoSecret})
	}
	id, secret, _ := r.BasicAuth()
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	if id != ssoClientID || secret != ssoSecret {
		refuse(401, "invalid_client")
		return
	}
	req, ok := p.codes[r.FormValue("code")]
	delete(p.codes, r.FormValue("code"))
	sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
	if !ok || req.Get("redirect_uri") != r.FormValue("redirect_uri") || req.Get("code_challenge") != b64.EncodeToString(sum[:]) {
		refuse(400, "invalid_grant")
		return
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": p.ts.URL, "aud": ssoClientID, "sub": p.sub, "nonce": req.Get("nonce"), "iat": now, "exp": now + 300}
	for k, v := range p.claims {
		claims[k] = v
	}
	if p.edit != nil {
		p.edit(claims)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": p.sign(claims)})
}

func (p *fakeIDP) sign(claims map[string]any) string {
	alg := p.alg
	if alg == "" || alg == "other-key" {
		alg = "RS256"
	}
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": "k1", "typ": "JWT"})
	c, _ := json.Marshal(claims)
	msg := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	switch p.alg {
	case "none":
		return msg + "."
	case "HS256":
		m := hmac.New(sha256.New, []byte(ssoSecret))
		m.Write([]byte(msg))
		return msg + "." + b64.EncodeToString(m.Sum(nil))
	}
	key := p.key
	if p.alg == "other-key" {
		key, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	sum := sha256.Sum256([]byte(msg))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		p.t.Error(err)
	}
	return msg + "." + b64.EncodeToString(sig)
}

// authorize is the page of the provider: the user logs in and comes back
// with a code. It returns the query of the callback.
func (p *fakeIDP) authorize(addr string) url.Values {
	p.t.Helper()
	u, err := url.Parse(addr)
	if err != nil || !strings.HasPrefix(addr, p.ts.URL+"/authorize?") {
		p.t.Fatalf("not the provider: %s", addr)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != ssoClientID ||
		q.Get("redirect_uri") != "https://"+testHost+"/api/v1/auth/sso/callback" || q.Get("state") == "" || q.Get("nonce") == "" ||
		!strings.Contains(q.Get("scope"), "openid") {
		p.t.Fatalf("authorization request: %v", q)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code := "code-" + strconv.Itoa(len(p.codes)) + q.Get("state")
	p.codes[code], p.last = q, q
	return url.Values{"code": {code}, "state": {q.Get("state")}}
}

func (p *fakeIDP) settings(more map[string]any) map[string]any {
	in := map[string]any{"enabled": true, "name": "Authentik", "issuer": p.ts.URL, "clientId": ssoClientID, "clientSecret": ssoSecret,
		"scopes": []string{"openid", "profile"}, "caPem": p.ca()}
	for k, v := range more {
		in[k] = v
	}
	return in
}

func ssoHarness(t *testing.T) (*harness, *fakeIDP, *testClient) {
	h := newHarness(t, map[string]string{"LEAZONE_PUBLIC_URL": "https://" + testHost})
	return h, newFakeIDP(t), adminClient(t, h)
}

func (c *testClient) saveSSO(in map[string]any) {
	c.h.t.Helper()
	var p problemFull
	if s := c.do("PUT", "/api/v1/settings/sso", in, &p); s != 200 {
		c.h.t.Fatalf("save the SSO settings: %d %+v", s, p)
	}
}

type problemFull struct {
	Detail string            `json:"detail"`
	Errors map[string]string `json:"errors"`
}

// begin asks for the address of the provider.
func (c *testClient) begin(path string, next string) string {
	c.h.t.Helper()
	var out struct{ URL, Detail string }
	if s := c.do("POST", "/api/v1"+path, map[string]string{"next": next}, &out); s != 200 {
		c.h.t.Fatalf("POST %s: %d %s", path, s, out.Detail)
	}
	return out.URL
}

// callback opens the callback like a browser sent by another site: only the
// SameSite=Lax cookie goes with it. It returns the page to open.
func (c *testClient) callback(q url.Values) string {
	c.h.t.Helper()
	u, _ := url.Parse("https://" + testHost + "/api/v1/auth/sso/callback?" + q.Encode())
	req, _ := http.NewRequest("GET", u.String(), nil)
	for _, ck := range c.hc.Jar.Cookies(u) {
		if ck.Name == SSOCookie {
			req.AddCookie(ck)
		}
	}
	resp, err := c.hc.Transport.RoundTrip(req)
	if err != nil {
		c.h.t.Fatal(err)
	}
	resp.Body.Close()
	c.hc.Jar.SetCookies(u, resp.Cookies())
	if resp.StatusCode != http.StatusSeeOther {
		c.h.t.Fatalf("callback: HTTP %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func (c *testClient) state() string {
	c.h.t.Helper()
	c.csrf = ""
	var st stateResp
	c.do("GET", "/api/v1/auth/session", nil, &st)
	return st.State
}

// ssoLogin is a whole login. It returns the page opened at the end.
func (c *testClient) ssoLogin(p *fakeIDP) string {
	c.h.t.Helper()
	return c.callback(p.authorize(c.begin("/auth/sso/begin", "")))
}

func (h *harness) expectPage(got, want string) {
	h.t.Helper()
	if got != want {
		h.t.Fatalf("page opened: %q, want %q", got, want)
	}
}

func (h *harness) user(name string, role auth.Role) *auth.User {
	h.t.Helper()
	u, err := h.auth.CreateUser(context.Background(), name, role, "user password 123")
	if err != nil {
		h.t.Fatal(err)
	}
	return u
}

// link links an account like the user would do it.
func (h *harness) link(p *fakeIDP, name string) *testClient {
	h.t.Helper()
	c := h.client()
	c.login(name, "user password 123")
	h.expectPage(c.callback(p.authorize(c.begin("/me/sso", ""))), "/account?sso=ok")
	return c
}

func (h *harness) audited(action string) []audit.Entry {
	h.t.Helper()
	list, _, err := h.audit.List(context.Background(), audit.Query{Action: action, Limit: 100})
	if err != nil {
		h.t.Fatal(err)
	}
	return list
}

func TestSSOSettings(t *testing.T) {
	h, p, c := ssoHarness(t)
	// Defaults, for a page never saved.
	var v map[string]any
	c.do("GET", "/api/v1/settings/sso", nil, &v)
	if v["enabled"] != false || v["redirectUri"] != "https://"+testHost+"/api/v1/auth/sso/callback" || v["secretSaved"] != false {
		t.Fatalf("defaults: %v", v)
	}
	c.saveSSO(p.settings(nil))
	var raw json.RawMessage
	c.do("GET", "/api/v1/settings/sso", nil, &raw)
	var info struct{ SSO *ssoInfo }
	c.do("GET", "/api/v1/system/info", nil, &info)
	if info.SSO == nil || info.SSO.Name != "Authentik" || !info.SSO.Available {
		t.Fatalf("login page: %+v", info.SSO)
	}
	// Never returned nor written in clear, not even sealed in the answers.
	if strings.Contains(string(raw), "ecretSealed") || strings.Contains(string(raw), ssoSecret) || !strings.Contains(string(raw), `"secretSaved":true`) {
		t.Fatalf("answer: %s", raw)
	}
	st, err := h.auth.SSO(context.Background())
	if err != nil || st.Secret == "" || strings.Contains(st.Secret, "secret") {
		t.Fatalf("saved secret: %q %v", st.Secret, err)
	}
	for _, e := range h.audited("settings.update") {
		if d, _ := json.Marshal(e.Details); strings.Contains(string(d), st.Secret) || strings.Contains(string(d), ssoSecret) {
			t.Fatalf("secret in the audit log: %s", d)
		}
	}

	refused := func(field string, more map[string]any) {
		t.Helper()
		in := p.settings(map[string]any{"clientSecret": ""})
		for k, v := range more {
			in[k] = v
		}
		var pr problemFull
		if s := c.do("PUT", "/api/v1/settings/sso", in, &pr); s != 422 || pr.Errors[field] == "" {
			t.Fatalf("%v: %d %+v", more, s, pr)
		}
	}
	// The saved secret never goes to another server.
	refused("clientSecret", map[string]any{"issuer": "https://evil.example"})
	refused("issuer", map[string]any{"issuer": "http://auth.lan"})
	refused("issuer", map[string]any{"issuer": "https://user:pw@auth.lan"})
	refused("groups", map[string]any{"groups": []map[string]string{{"group": "g", "role": "root"}}})
	refused("groups", map[string]any{"autoCreate": true})
	refused("defaultRole", map[string]any{"defaultRole": "admin"})
	refused("caPem", map[string]any{"caPem": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"})
	c.saveSSO(p.settings(map[string]any{"clientSecret": "", "name": "SSO"})) // kept
	if after, _ := h.auth.SSO(context.Background()); after.Secret != st.Secret {
		t.Fatal("saved secret not kept")
	}

	// Recent identity check, and administrators only.
	h.clock = 10 * time.Minute
	c.expect("PUT", "/api/v1/settings/sso", p.settings(nil), 403, TStepUp)
	c.expect("POST", "/api/v1/settings/sso/test", map[string]string{"issuer": p.ts.URL}, 403, TStepUp)
	h.clock = 0
	h.user("ops", auth.RoleOperator)
	o := h.client()
	o.login("ops", "user password 123")
	o.expect("GET", "/api/v1/settings/sso", nil, 403, TForbidden)
}

func TestSSONeedsPublicURL(t *testing.T) {
	h := newHarness(t, nil)
	c, p := adminClient(t, h), newFakeIDP(t)
	var pr problemFull
	if s := c.do("PUT", "/api/v1/settings/sso", p.settings(nil), &pr); s != 422 || pr.Errors["enabled"] == "" {
		t.Fatalf("turned on without a public address: %d %+v", s, pr)
	}
	c.saveSSO(p.settings(map[string]any{"enabled": false}))
	c.expect("POST", "/api/v1/auth/sso/begin", map[string]string{}, 409, TConflict)
}

func TestSSOProviderCheck(t *testing.T) {
	_, p, c := ssoHarness(t)
	check := func(issuer, ca string) auth.SSOTest {
		t.Helper()
		var out auth.SSOTest
		if s := c.do("POST", "/api/v1/settings/sso/test", map[string]string{"issuer": issuer, "caPem": ca}, &out); s != 200 {
			t.Fatalf("test: %d", s)
		}
		return out
	}
	if r := check(p.ts.URL, p.ca()); !r.OK || r.Error != "" {
		t.Fatalf("good provider: %+v", r)
	}
	if r := check(p.ts.URL, ""); r.OK || !strings.Contains(r.Error, "autorité inconnue") {
		t.Fatalf("unknown authority: %+v", r)
	}
	if r := check(p.ts.URL+"/", p.ca()); r.OK || !strings.Contains(r.Error, "émetteur") {
		t.Fatalf("other issuer: %+v", r)
	}
	if r := check(p.ts.URL+"/nothing", p.ca()); r.OK || !strings.Contains(r.Error, "404") {
		t.Fatalf("no document: %+v", r)
	}
	c.expect("POST", "/api/v1/settings/sso/test", map[string]string{"issuer": "ftp://x"}, 422, TValidation)
}

func TestSSOLinkLoginUnlink(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(nil))
	marie := h.user("marie", auth.RoleOperator)

	// Unknown identity: refused, although a local account has the same name.
	v := h.client()
	h.expectPage(v.ssoLogin(p), "/login?sso=not_linked")
	if v.state() != "anonymous" {
		t.Fatal("logged in without a link")
	}

	// Linking needs a recent identity check.
	c := h.client()
	c.login("marie", "user password 123")
	h.clock = 10 * time.Minute
	c.expect("POST", "/api/v1/me/sso", nil, 403, TStepUp)
	h.clock = 0
	h.expectPage(c.callback(p.authorize(c.begin("/me/sso", ""))), "/account?sso=ok")
	c.expect("POST", "/api/v1/me/sso", nil, 409, TConflict)

	// The page asked for opens after the login.
	h.expectPage(v.callback(p.authorize(v.begin("/auth/sso/begin", "/dns?x=1"))), "/dns?x=1")
	if v.state() != "authenticated" {
		t.Fatal("not logged in")
	}
	var me meResp
	v.do("GET", "/api/v1/me", nil, &me)
	if me.ID != marie.ID || me.SSO == nil || me.SSO.Label != "marie" || !me.HasPassword {
		t.Fatalf("me: %+v", me)
	}
	// The same identity cannot be linked to a second account.
	h.user("eve", auth.RoleOperator)
	e := h.client()
	e.login("eve", "user password 123")
	h.expectPage(e.callback(p.authorize(e.begin("/me/sso", ""))), "/account?sso=linked_elsewhere")

	// An administrator unlinks: the session of the provider ends, not the others.
	if s := admin.do("DELETE", "/api/v1/users/"+marie.ID+"/sso", nil, nil); s != 204 {
		t.Fatalf("unlink: %d", s)
	}
	if v.state() != "anonymous" || c.state() != "authenticated" {
		t.Fatal("sessions after the unlink")
	}
	h.expectPage(v.ssoLogin(p), "/login?sso=not_linked")
	if len(h.audited("sso.link")) != 2 || len(h.audited("sso.unlink")) != 1 || len(h.audited("auth.login.failure")) != 2 {
		t.Fatal("audit log incomplete")
	}
	admin.expect("DELETE", "/api/v1/users/"+marie.ID+"/sso", nil, 404, "")
	// The user does it too.
	c = h.link(p, "marie")
	if s := c.do("DELETE", "/api/v1/me/sso", nil, nil); s != 204 {
		t.Fatalf("own unlink: %d", s)
	}
}

// What a hostile provider, network or page can send.
func TestSSOTokenAttacks(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(nil))
	h.user("marie", auth.RoleAdmin)
	c := h.client()
	c.login("marie", "user password 123")
	// marie must set up a second factor first: linked directly.
	u, _ := h.auth.GetUserByName(context.Background(), "marie")
	if err := h.auth.LinkSSO(context.Background(), u.ID, &auth.SSOIdentity{Issuer: p.ts.URL, Subject: "sub-1"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		alg  string
		edit func(map[string]any)
	}{
		{name: "nonce of another login", edit: func(c map[string]any) { c["nonce"] = "x" }},
		{name: "no nonce", edit: func(c map[string]any) { delete(c, "nonce") }},
		{name: "other audience", edit: func(c map[string]any) { c["aud"] = "other-app" }},
		{name: "several audiences without azp", edit: func(c map[string]any) { c["aud"] = []string{ssoClientID, "other-app"} }},
		{name: "other authorized party", edit: func(c map[string]any) { c["azp"] = "other-app" }},
		{name: "other issuer", edit: func(c map[string]any) { c["iss"] = "https://evil.example" }},
		{name: "expired", edit: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{name: "no expiry", edit: func(c map[string]any) { delete(c, "exp") }},
		{name: "no subject", edit: func(c map[string]any) { delete(c, "sub") }},
		{name: "not signed", alg: "none"},
		{name: "signed with the client secret", alg: "HS256"},
		{name: "signed with another key", alg: "other-key"},
	} {
		p.alg, p.edit = tc.alg, tc.edit
		v := h.client()
		if got := v.ssoLogin(p); got != "/login?sso=bad_token" || v.state() != "anonymous" {
			t.Errorf("%s: %s, %s", tc.name, got, v.state())
		}
	}
	p.alg, p.edit = "", nil
	if v := h.client(); v.ssoLogin(p) != "/" {
		t.Fatal("the unchanged token is refused")
	}
	for _, e := range h.audited("auth.login.failure") {
		if d, _ := json.Marshal(e.Details); strings.Contains(string(d), "eyJ") {
			t.Fatalf("token in the audit log: %s", d)
		}
	}
}

func TestSSOStateCookieAndReplay(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(nil))
	h.user("marie", auth.RoleOperator)
	h.link(p, "marie")
	victim, attacker := h.client(), h.client()

	// Login CSRF: the answer of the attacker's login opened by the victim.
	q := p.authorize(attacker.begin("/auth/sso/begin", ""))
	h.expectPage(victim.callback(q), "/login?sso=browser")
	// The state is spent, also for the browser that started it.
	h.expectPage(attacker.callback(q), "/login?sso=expired")

	// With a cookie, but the one of another login.
	victim.begin("/auth/sso/begin", "")
	h.expectPage(victim.callback(p.authorize(attacker.begin("/auth/sso/begin", ""))), "/login?sso=browser")

	// Unknown state (also: a login started before a failover).
	h.expectPage(victim.callback(url.Values{"code": {"x"}, "state": {"nope"}}), "/login?sso=expired")

	// Replay of a whole answer.
	v := h.client()
	q = p.authorize(v.begin("/auth/sso/begin", ""))
	h.expectPage(v.callback(q), "/")
	h.expectPage(h.client().callback(q), "/login?sso=expired")

	// Refused by the user, and error of the provider: never repeated as is.
	v = h.client()
	q = p.authorize(v.begin("/auth/sso/begin", "/dns"))
	h.expectPage(v.callback(url.Values{"error": {"access_denied"}, "state": q["state"]}), "/login?next=%2Fdns&sso=cancelled")
	q = p.authorize(v.begin("/auth/sso/begin", ""))
	h.expectPage(v.callback(url.Values{"error": {"<script>"}, "state": q["state"]}), "/login?sso=provider")
	// Answer mixed up with another provider (RFC 9207).
	q = p.authorize(v.begin("/auth/sso/begin", ""))
	q.Set("iss", "https://evil.example")
	h.expectPage(v.callback(q), "/login?sso=bad_token")
	// Settings changed meanwhile.
	q = p.authorize(v.begin("/auth/sso/begin", ""))
	admin.saveSSO(p.settings(map[string]any{"enabled": false}))
	h.expectPage(v.callback(q), "/login?sso=off")
	if v.state() != "anonymous" {
		t.Fatal("session opened")
	}
}

func TestSSOCallbackIsGuarded(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(nil))
	c := h.client()
	// Without the cookie (a page of another site can do it): not counted.
	for range 25 {
		h.expectPage(h.client().callback(url.Values{"state": {"x"}, "code": {"y"}}), "/login?sso=expired")
	}
	if n := len(h.audited("auth.login.failure")); n != 1 {
		t.Fatalf("%d audit entries for anonymous requests", n)
	}
	got := ""
	for range 25 {
		var out struct{ URL string }
		if s := c.do("POST", "/api/v1/auth/sso/begin", map[string]string{}, &out); s == 429 {
			got = "begin"
			break
		}
		c.callback(p.authorize(out.URL)) // not linked
	}
	if got != "begin" {
		t.Fatal("failed logins are not limited")
	}
	calls := p.tokens
	h.expectPage(c.callback(url.Values{"state": {"x"}, "code": {"y"}}), "/login?sso=rate_limited")
	if p.tokens != calls {
		t.Fatal("the provider was called while locked")
	}
	// An embedded request of another site is not a login.
	req, _ := http.NewRequest("GET", "https://"+testHost+"/api/v1/auth/sso/callback?state=x", nil)
	req.Header.Set("Sec-Fetch-Mode", "no-cors")
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("embedded callback: %d", resp.StatusCode)
	}
}

func TestSSOClientSecretRefused(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(map[string]any{"clientSecret": "wrong"}))
	h.expectPage(h.client().ssoLogin(p), "/login?sso=client_refused")
	if d, _ := json.Marshal(h.audited("auth.login.failure")[0].Details); strings.Contains(string(d), "repeats") {
		t.Fatalf("answer of the provider in the audit log: %s", d)
	}
}

func TestSSOAutoCreateAndRoles(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	groups := []map[string]string{{"group": "leazone-ops", "role": "operator"}, {"group": "leazone-admins", "role": "admin"}}
	conf := map[string]any{"autoCreate": true, "syncRole": true, "groups": groups}
	admin.saveSSO(p.settings(conf))

	// No group: no account.
	c := h.client()
	h.expectPage(c.ssoLogin(p), "/login?sso=no_access")
	if _, err := h.auth.GetUserByName(ctx, "marie"); err == nil {
		t.Fatal("account created without access")
	}
	// Too many groups for the token (Entra ID): said, not taken as "none".
	p.claims["_claim_names"] = map[string]string{"groups": "src1"}
	p.claims["_claim_sources"] = map[string]any{"src1": map[string]string{"endpoint": "https://graph.example/groups"}}
	h.expectPage(c.ssoLogin(p), "/login?sso=groups_overage")
	delete(p.claims, "_claim_names")
	delete(p.claims, "_claim_sources")

	// The name of an existing account is never taken over.
	h.user("paul", auth.RoleReadonly)
	p.claims["groups"], p.claims["preferred_username"] = []string{"leazone-ops"}, "Paul@corp.example"
	h.expectPage(c.ssoLogin(p), "/login?sso=name")
	h.allowSSO(admin)

	p.claims["preferred_username"] = "Marie@corp.example"
	h.expectPage(c.ssoLogin(p), "/")
	if c.state() != "authenticated" {
		t.Fatal("not logged in")
	}
	u, err := h.auth.GetUserByName(ctx, "marie")
	if err != nil || u.Role != auth.RoleOperator || u.HasPassword() {
		t.Fatalf("created account: %+v %v", u, err)
	}
	// No password: no login with an empty one, no password change.
	h.client().expect("POST", "/api/v1/auth/login", map[string]string{"username": "marie", "password": ""}, 401, "")
	c.expect("POST", "/api/v1/me/password", map[string]string{"currentPassword": "", "newPassword": "user password 123"}, 409, TConflict)
	// It would lock the user out.
	c.expect("DELETE", "/api/v1/me/sso", nil, 403, TStepUp)

	// Lower role at the next login, and the open sessions end.
	admin.saveSSO(p.settings(map[string]any{"clientSecret": "", "autoCreate": true, "syncRole": true, "groups": groups, "defaultRole": "readonly"}))
	p.claims["groups"] = []string{"other"}
	c2 := h.client()
	h.expectPage(c2.ssoLogin(p), "/")
	if u, _ = h.auth.GetUser(ctx, u.ID); u.Role != auth.RoleReadonly {
		t.Fatalf("role: %s", u.Role)
	}
	if c.state() != "anonymous" {
		t.Fatal("session with the former role kept")
	}
	// No access any more: refused, and the open sessions end.
	admin.saveSSO(p.settings(map[string]any{"clientSecret": "", "autoCreate": true, "syncRole": true, "groups": groups}))
	h.expectPage(h.client().ssoLogin(p), "/login?sso=no_access")
	if c2.state() != "anonymous" {
		t.Fatal("session kept without access")
	}

	// Disabled here: stays disabled.
	p.claims["groups"] = "leazone-admins" // one group as a string
	off := true
	if _, err := h.auth.UpdateUser(ctx, u.ID, nil, &off); err != nil {
		t.Fatal(err)
	}
	h.expectPage(c.ssoLogin(p), "/login?sso=disabled")
	if u, _ = h.auth.GetUser(ctx, u.ID); !u.Disabled || u.Role != auth.RoleReadonly {
		t.Fatalf("disabled account changed: %+v", u)
	}
}

// allowSSO removes the refusals as an administrator does, and returns them.
func (h *harness) allowSSO(admin *testClient) []auth.SSORefusal {
	h.t.Helper()
	var v struct{ Refused []auth.SSORefusal }
	admin.do("GET", "/api/v1/settings/sso", nil, &v)
	for _, r := range v.Refused {
		if s := admin.do("DELETE", "/api/v1/settings/sso/refused/"+r.ID, nil, nil); s != 204 {
			h.t.Fatalf("allow %s: %d", r.Label, s)
		}
	}
	return v.Refused
}

// The automatic creation does not tell which user names exist: one identity
// asks for one name, and every refusal reads the same.
func TestSSONameAskedOnce(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	admin.saveSSO(p.settings(map[string]any{"autoCreate": true, "defaultRole": "readonly"}))
	h.user("paul", auth.RoleReadonly)
	login := func(name, page string) {
		t.Helper()
		// The lock of the failed attempts is not what is tested.
		if _, err := h.srv.db.Exec(`DELETE FROM login_guard`); err != nil {
			t.Fatal(err)
		}
		p.claims["preferred_username"] = name
		h.expectPage(h.client().ssoLogin(p), page)
	}
	login("é à", "/login?sso=name") // tells nothing: corrected at the provider, it works
	login("paul", "/login?sso=name")
	login("free-name", "/login?sso=name")
	login("é à", "/login?sso=name")
	login("paul", "/login?sso=name")
	if _, err := h.auth.GetUserByName(ctx, "free-name"); err == nil {
		t.Fatal("account created with another name")
	}
	var reasons []string
	for _, e := range h.audited("auth.login.failure") {
		reasons = append(reasons, fmt.Sprint(e.Details["reason"]))
	}
	slices.Sort(reasons)
	if got := strings.Join(slices.Compact(reasons), " "); got != "bad_username other_name username_taken" {
		t.Fatalf("audit log: %s", got)
	}
	// Another identity is not concerned.
	sub := p.sub
	p.sub = "someone-else"
	login("lea", "/")
	p.sub = sub

	if r := h.allowSSO(admin); len(r) != 1 || r[0].Username != "paul" || r[0].Reason != auth.RefusedName {
		t.Fatalf("refused: %+v", r)
	}
	login("marie", "/")

	// Unlinked, the identity gets no second account, under any name.
	u, err := h.auth.GetUserByName(ctx, "marie")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.auth.ResetPassword(ctx, u.ID, "user password 123", ""); err != nil {
		t.Fatal(err)
	}
	if err := h.auth.UnlinkSSO(ctx, u.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	login("marie2", "/login?sso=not_linked")
	login("marie", "/login?sso=not_linked")
	// Linked again, it works as before.
	h.link(p, "marie")
	login("marie2", "/")
	if r := h.allowSSO(admin); len(r) != 0 {
		t.Fatalf("refused: %+v", r)
	}
}

func TestSSONeverRemovesTheLastAdmin(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	admin.saveSSO(p.settings(map[string]any{"syncRole": true, "groups": []map[string]string{{"group": "ops", "role": "operator"}, {"group": "adm", "role": "admin"}}}))
	a, _ := h.auth.GetUserByName(ctx, "admin")
	if err := h.auth.LinkSSO(ctx, a.ID, &auth.SSOIdentity{Issuer: p.ts.URL, Subject: "sub-1"}); err != nil {
		t.Fatal(err)
	}
	// Another administrator without a password does not count: with the
	// provider down, nobody could log in.
	if _, err := h.auth.CreateSSOUser(ctx, &auth.SSOIdentity{Issuer: p.ts.URL, Subject: "other", Name: "other"}, auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	p.claims["groups"] = []string{"ops"}
	h.expectPage(h.client().ssoLogin(p), "/")
	if a, _ = h.auth.GetUser(ctx, a.ID); a.Role != auth.RoleAdmin {
		t.Fatal("last administrator demoted")
	}
	h.user("second", auth.RoleAdmin)
	h.client().ssoLogin(p)
	if a, _ = h.auth.GetUser(ctx, a.ID); a.Role != auth.RoleOperator {
		t.Fatal("role not updated")
	}
}

func TestSSOSecondFactor(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	admin.saveSSO(p.settings(nil))
	a, _ := h.auth.GetUserByName(ctx, "admin")
	if err := h.auth.LinkSSO(ctx, a.ID, &auth.SSOIdentity{Issuer: p.ts.URL, Subject: "sub-1"}); err != nil {
		t.Fatal(err)
	}
	state := func(acr any, amr ...string) string {
		t.Helper()
		delete(p.claims, "acr")
		delete(p.claims, "amr")
		if acr != nil {
			p.claims["acr"] = acr
		}
		if len(amr) > 0 {
			p.claims["amr"] = amr
		}
		c := h.client()
		h.expectPage(c.ssoLogin(p), "/")
		return c.state()
	}
	// By default the local factor is asked, whatever the provider says.
	if got := state("gold", "mfa"); got != "mfa_required" {
		t.Fatalf("local factor skipped: %s", got)
	}
	admin.saveSSO(p.settings(map[string]any{"trustMfa": true}))
	for _, tc := range []struct {
		acr  any
		amr  []string
		want string
	}{
		{nil, nil, "authenticated"}, // nothing said: the word of the administrator
		{nil, []string{"pwd", "otp"}, "authenticated"},
		{nil, []string{"pwd"}, "mfa_required"}, // the provider says: password only
		{"0", nil, "mfa_required"},
	} {
		if got := state(tc.acr, tc.amr...); got != tc.want {
			t.Errorf("acr %v amr %v: %s, want %s", tc.acr, tc.amr, got, tc.want)
		}
	}
	admin.saveSSO(p.settings(map[string]any{"trustMfa": true, "acrValues": []string{"2fa"}}))
	if state("1", "mfa") != "mfa_required" || state(nil) != "mfa_required" || state("2fa") != "authenticated" {
		t.Fatal("acr values not enforced")
	}
	if p.last.Get("acr_values") != "2fa" {
		t.Fatal("acr values not asked")
	}
}

// An account without password nor local factor confirms its identity by a
// new login at the provider.
func TestSSOStepUp(t *testing.T) {
	h, p, admin := ssoHarness(t)
	trust := map[string]any{"autoCreate": true, "trustMfa": true, "groups": []map[string]string{{"group": "adm", "role": "admin"}}}
	admin.saveSSO(p.settings(trust))
	p.claims["groups"], p.claims["amr"] = []string{"adm"}, []string{"mfa"}
	c := h.client()
	h.expectPage(c.ssoLogin(p), "/")
	if c.state() != "authenticated" {
		t.Fatal("not logged in")
	}
	var me meResp
	c.do("GET", "/api/v1/me", nil, &me)
	if me.HasPassword || me.PasswordStepUp || !me.SSOStepUp {
		t.Fatalf("me: %+v", me)
	}
	// The provider may have reused an old session: no elevation.
	c.expect("DELETE", "/api/v1/me/sso", nil, 403, TStepUp)
	c.expect("POST", "/api/v1/auth/step-up/password", map[string]string{"password": "x"}, 403, "")

	step := func(want string) {
		t.Helper()
		addr := c.begin("/auth/step-up/sso", "")
		if q, _ := url.Parse(addr); q.Query().Get("prompt") != "login" || q.Query().Get("max_age") != "0" {
			t.Fatalf("no new login asked: %s", addr)
		}
		h.expectPage(c.callback(p.authorize(addr)), "/sso-done?sso="+want)
	}
	now := func() int64 { return time.Now().Unix() }
	step("not_fresh") // no auth_time
	p.claims["auth_time"] = now() - 3600
	step("not_fresh")
	p.claims["auth_time"] = now()
	p.claims["amr"] = []string{"pwd"}
	step("no_mfa")
	p.claims["amr"] = []string{"mfa"}
	p.sub = "sub-2"
	step("wrong_account")
	p.sub = "sub-1"
	c.expect("DELETE", "/api/v1/me/sso", nil, 403, TStepUp) // still not
	step("ok")
	// Elevated; but the link is the only way in.
	c.expect("DELETE", "/api/v1/me/sso", nil, 409, TConflict)

	// Signed out meanwhile.
	addr := c.begin("/auth/step-up/sso", "/users")
	c.do("POST", "/api/v1/auth/logout", nil, nil)
	h.expectPage(c.callback(p.authorize(addr)), "/sso-done?next=%2Fusers&sso=session_ended")

	// The accounts with a local factor use it.
	admin.expect("POST", "/api/v1/auth/step-up/sso", map[string]string{}, 403, "")

	// The provider is no longer trusted for the second factor: the session
	// ends, and the next login asks for a local one.
	h.expectPage(c.ssoLogin(p), "/")
	if c.state() != "authenticated" {
		t.Fatal("not logged in")
	}
	trust["trustMfa"] = false
	admin.saveSSO(p.settings(trust))
	if c.state() != "anonymous" {
		t.Fatal("session kept although its second factor is no longer trusted")
	}
	h.expectPage(c.ssoLogin(p), "/")
	if got := c.state(); got != "mfa_setup_required" {
		t.Fatalf("state: %s", got)
	}
}

// Turning the SSO off ends the sessions it opened, and the password login
// still works.
func TestSSOOffEndsSessions(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(nil))
	h.user("marie", auth.RoleOperator)
	local := h.link(p, "marie")
	c := h.client()
	h.expectPage(c.ssoLogin(p), "/")
	admin.saveSSO(p.settings(map[string]any{"enabled": false}))
	if c.state() != "anonymous" || local.state() != "authenticated" {
		t.Fatal("sessions after the end of the SSO")
	}
	h.client().expect("POST", "/api/v1/auth/sso/begin", map[string]string{}, 409, TConflict)
	if h.client().login("marie", "user password 123").State != "authenticated" {
		t.Fatal("password login")
	}
}

// On a read-only node, a login that changes nothing works, the rest says why
// it does not.
func TestSSOOnSecondary(t *testing.T) {
	h, p, admin := ssoHarness(t)
	ctx := context.Background()
	admin.saveSSO(p.settings(map[string]any{"autoCreate": true, "syncRole": true, "groups": []map[string]string{{"group": "ops", "role": "operator"},
		{"group": "ro", "role": "readonly"}}}))
	h.user("marie", auth.RoleOperator)
	h.link(p, "marie")
	h.user("paul", auth.RoleOperator)
	paul := h.client()
	paul.login("paul", "user password 123")
	linking := paul.begin("/me/sso", "")
	h.srv.cluster = &cluster.Node{} // never primary
	defer func() { h.srv.cluster = nil }()

	p.claims["groups"] = []string{"ops"}
	c := h.client()
	h.expectPage(c.ssoLogin(p), "/")
	p.claims["groups"] = []string{"ro"}
	h.expectPage(h.client().ssoLogin(p), "/login?sso=not_primary")
	p.sub, p.claims["preferred_username"] = "sub-9", "new"
	h.expectPage(h.client().ssoLogin(p), "/login?sso=not_primary")
	h.expectPage(paul.callback(p.authorize(linking)), "/account?sso=not_primary")
	if _, err := h.auth.GetUserByName(ctx, "new"); err == nil {
		t.Fatal("account created on a read-only node")
	}
}

// The provider is down: said at once, and the password still works.
func TestSSOProviderDown(t *testing.T) {
	h, p, admin := ssoHarness(t)
	admin.saveSSO(p.settings(nil))
	p.ts.Close()
	h.client().expect("POST", "/api/v1/auth/sso/begin", map[string]string{}, 502, TUpstream)
	if h.client().login("admin", adminPass).State != "mfa_required" {
		t.Fatal("password login")
	}
}

// Same cases as web/src/lib/safe-next.test.ts.
func TestSafeNext(t *testing.T) {
	for _, v := range []string{"/dhcp/leases?scope=a&q=b#x", "/logs?q=http://exemple.fr"} {
		if got := safeNext(v); got != v {
			t.Errorf("safeNext(%q) = %q", v, got)
		}
	}
	for _, v := range []string{"https://evil.com", "//evil.com", "/\\evil.com", "/\t/evil.com", "/\n/evil.com", "\t//evil.com",
		"javascript:alert(1)", "evil", "", "/login", "/login?next=/x", "/login/mfa", "/setup", "/a/../login", "/%2e%2e/login", "/sso-done?sso=ok",
		"/x\r\nSet-Cookie: a=b", "/api/v1/auth/logout"} {
		if got := safeNext(v); got != "/" {
			t.Errorf("safeNext(%q) = %q", v, got)
		}
	}
}
