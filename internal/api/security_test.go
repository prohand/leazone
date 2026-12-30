package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	apispec "github.com/prohand/leazone/api"
	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

// A stolen full session must not add a second factor or an API token
// without a step-up (lasting access); the forced enrollment is not asked.
func TestAddFactorOrTokenNeedsStepUp(t *testing.T) {
	h := newHarness(t, nil)
	c, secret, _ := adminWithSecret(t, h) // enrolled in mfa_setup: no step-up asked

	// The enrollment counts as a fresh step-up for 5 minutes.
	if s := c.do("POST", "/api/v1/me/tokens", map[string]string{"name": "a", "scope": "read"}, nil); s != 201 {
		t.Fatalf("token right after login: %d", s)
	}
	h.clock = 6 * time.Minute
	c.expect("POST", "/api/v1/me/tokens", map[string]string{"name": "b", "scope": "read"}, 403, TStepUp)
	c.expect("POST", "/api/v1/me/passkeys/begin", nil, 403, TStepUp)
	c.expect("POST", "/api/v1/me/totp/setup", nil, 403, TStepUp)

	if s := c.do("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}, nil); s != 200 {
		t.Fatalf("step-up: %d", s)
	}
	if s := c.do("POST", "/api/v1/me/tokens", map[string]string{"name": "b", "scope": "read"}, nil); s != 201 {
		t.Fatalf("token after step-up: %d", s)
	}
}

// Changing the password revokes the API tokens (they may be an intruder's).
func TestPasswordChangeRevokesTokens(t *testing.T) {
	h := newHarness(t, nil)
	c, _, _ := adminWithSecret(t, h)
	u, _ := h.auth.GetUserByName(context.Background(), "admin")
	plain, _, _ := h.auth.CreateToken(context.Background(), u.ID, "script", "read", nil)
	if s := c.do("POST", "/api/v1/me/password", map[string]string{"currentPassword": adminPass, "newPassword": "a brand new password"}, nil); s != 204 {
		t.Fatalf("password change: %d", s)
	}
	tc := h.client()
	tc.origin, tc.token = "", plain
	tc.expect("GET", "/api/v1/users", nil, 401, TUnauthenticated)
	// The session used for the change is kept.
	if s := c.do("GET", "/api/v1/me", nil, nil); s != 200 {
		t.Fatalf("own session after password change: %d", s)
	}
}

// A good password must not reset the counter of second factor codes:
// logging in again does not give new TOTP attempts.
func TestMFACounterSurvivesPasswordLogin(t *testing.T) {
	h := newHarness(t, nil)
	adminWithSecret(t, h)
	for i := 0; i < 5; i++ {
		c := h.client()
		if st := c.login("admin", adminPass); st.State != "mfa_required" {
			t.Fatalf("login %d: %s", i, st.State)
		}
		c.expect("POST", "/api/v1/auth/mfa/totp", map[string]string{"code": "000000"}, 401, TBadCredentials)
	}
	c := h.client()
	c.login("admin", adminPass)
	c.expect("POST", "/api/v1/auth/mfa/totp", map[string]string{"code": "000000"}, 429, TRateLimited)
	c.expect("POST", "/api/v1/auth/mfa/recovery", map[string]string{"code": "AAAAA-BBBBB"}, 429, TRateLimited)
}

// A user who enrolled a TOTP always gives a second factor, even when the
// policy does not require MFA for the role. Once the policy accepts
// passkeys only, the password alone must not open a full session: the
// forced setup asks for a proof of the TOTP before a passkey replaces it.
func TestEnrolledFactorAlwaysRequired(t *testing.T) {
	h := newHarness(t, nil)
	adminClient(t, h) // policy: MFA for admins only
	if _, err := h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password 1"); err != nil {
		t.Fatal(err)
	}
	c := h.client()
	if st := c.login("op", "operator password 1"); st.State != "authenticated" {
		t.Fatalf("operator login: %s", st.State)
	}
	var setup struct{ Secret string }
	c.do("POST", "/api/v1/me/totp/setup", nil, &setup)
	if s := c.do("POST", "/api/v1/me/totp/confirm", map[string]string{"code": totpCode(t, setup.Secret, time.Now())}, nil); s != 200 {
		t.Fatalf("TOTP enrollment: %d", s)
	}
	sec := h.auth.Security()
	sec.MFAMethods = "passkey"
	if _, err := h.auth.SetSecurity(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
	// The open session ends with the policy change.
	c.expect("GET", "/api/v1/me/tokens", nil, 401, TUnauthenticated)

	c = h.client()
	if st := c.login("op", "operator password 1"); st.State != "mfa_setup_required" {
		t.Fatalf("password only with a TOTP enrolled: %s", st.State)
	}
	c.expect("POST", "/api/v1/me/tokens", map[string]string{"name": "a", "scope": "read"}, 403, TMFARequired)
	c.expect("DELETE", "/api/v1/me/totp", nil, 403, TMFARequired)
	c.expect("POST", "/api/v1/me/passkeys/begin", nil, 403, TStepUp)
	h.clock = 31 * time.Second
	if s := c.do("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": totpCode(t, setup.Secret, time.Now().Add(h.clock))}, nil); s != 200 {
		t.Fatalf("TOTP proof: %d", s)
	}
	if s := c.do("POST", "/api/v1/me/passkeys/begin", nil, nil); s != 200 {
		t.Fatalf("passkey begin after the proof: %d", s)
	}
}

// Refused passkey answers (second factor, step-up, enrollment) go through
// the login counters: a flood writes a bounded number of audit entries.
func TestPasskeyFailuresAreThrottled(t *testing.T) {
	h := newHarness(t, nil)
	c, _, _ := adminWithSecret(t, h)
	addPasskey(t, c, newSoftAuthenticator(t, "https://"+testHost, testHost))
	// An unknown or expired challenge guesses nothing: it locks nobody out.
	for range 30 {
		for _, path := range []string{"/api/v1/auth/step-up/passkey/finish", "/api/v1/me/passkeys/finish"} {
			c.expect("POST", path, map[string]any{"ceremonyId": "inconnue", "name": "k", "credential": map[string]string{"id": "x"}}, 400, TBadRequest)
		}
	}
	bad := func(begin string) map[string]any {
		var b struct{ CeremonyID string }
		c.do("POST", begin, nil, &b)
		return map[string]any{"ceremonyId": b.CeremonyID, "name": "k", "credential": map[string]string{"id": "x"}}
	}
	limited := 0
	for i := 0; i < 40; i++ {
		var p problemResp
		switch s := c.do("POST", "/api/v1/auth/step-up/passkey/finish", bad("/api/v1/auth/step-up/passkey/begin"), &p); s {
		case 401:
		case 429:
			limited++
		default:
			t.Fatalf("attempt %d: HTTP %d", i, s)
		}
		c.do("POST", "/api/v1/me/passkeys/finish", bad("/api/v1/me/passkeys/begin"), nil)
	}
	if limited == 0 {
		t.Fatal("bad passkey answers never locked")
	}
	for _, action := range []string{"auth.stepup.failure", "passkey.add"} {
		items, _, _ := h.audit.List(context.Background(), audit.Query{Action: action, Limit: 500})
		if len(items) == 0 || len(items) > 12 {
			t.Fatalf("%s: %d audit entries for 40 attempts", action, len(items))
		}
	}
}

// A TOTP secret set up before the policy changed to "passkey only" cannot
// be confirmed afterwards to finish the forced setup.
func TestPendingTOTPRefusedAfterPasskeyOnly(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client()
	c.login("admin", adminPass)
	var setup struct{ Secret string }
	if s := c.do("POST", "/api/v1/me/totp/setup", nil, &setup); s != 200 {
		t.Fatalf("totp setup: %d", s)
	}
	sec := h.auth.Security()
	sec.MFAMethods = "passkey"
	if _, err := h.auth.SetSecurity(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
	c = h.client()
	if st := c.login("admin", adminPass); st.State != "mfa_setup_required" {
		t.Fatalf("login: %s", st.State)
	}
	c.expect("POST", "/api/v1/me/totp/confirm", map[string]string{"code": totpCode(t, setup.Secret, time.Now())}, 403, TForbidden)
	c.expect("GET", "/api/v1/users", nil, 403, TMFARequired)
}

// A malformed audit page cursor is a client error, not a 500.
func TestAuditBadCursor(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	c.expect("GET", "/api/v1/audit?cursor=abc", nil, 422, TValidation)
}

// The Basic credentials of a reverse proxy do not break the session, and
// the "Bearer" scheme is case-insensitive.
func TestAuthorizationSchemes(t *testing.T) {
	h := newHarness(t, nil)
	c, _, _ := adminWithSecret(t, h)
	u, _ := h.auth.GetUserByName(context.Background(), "admin")
	plain, _, _ := h.auth.CreateToken(context.Background(), u.ID, "script", "read", nil)
	get := func(authz string, withCookies bool) int {
		req, _ := http.NewRequest("GET", "https://"+testHost+"/api/v1/users", nil)
		req.Header.Set("Authorization", authz)
		hc := c.hc
		if !withCookies {
			hc = h.client().hc
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := get("Basic cHJveHk6c2VjcmV0", true); s != 200 {
		t.Fatalf("session with a Basic header: %d", s)
	}
	if s := get("Basic cHJveHk6c2VjcmV0", false); s != 401 {
		t.Fatalf("Basic header alone: %d", s)
	}
	if s := get("bearer "+plain, false); s != 200 {
		t.Fatalf("lower-case bearer: %d", s)
	}
	if s := get("Bearer wrong", true); s != 401 {
		t.Fatalf("bad bearer token: %d", s)
	}
}

// A session waiting for the second factor ends with a policy change that
// leaves the account without an accepted factor: a recovery code does not
// finish it.
func TestPendingSessionEndsWithPolicyChange(t *testing.T) {
	h := newHarness(t, nil)
	_, _, codes := adminWithSecret(t, h)
	c := h.client()
	if st := c.login("admin", adminPass); st.State != "mfa_required" {
		t.Fatalf("login: %s", st.State)
	}
	sec := h.auth.Security()
	sec.MFAMethods = "passkey"
	if _, err := h.auth.SetSecurity(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
	c.expect("POST", "/api/v1/auth/mfa/recovery", map[string]string{"code": codes[0]}, 401, TUnauthenticated)
	// The code was not spent.
	u, _ := h.auth.GetUserByName(context.Background(), "admin")
	if m, _ := h.auth.MFA(context.Background(), u.ID); m.RecoveryRemaining != len(codes) {
		t.Fatalf("recovery codes left: %d", m.RecoveryRemaining)
	}
}

// A session that is gone (already promoted or revoked) answers 401, not 500.
func TestNoSessionIs401(t *testing.T) {
	h := newHarness(t, nil)
	w := httptest.NewRecorder()
	h.srv.fail(w, httptest.NewRequest("POST", "/api/v1/auth/mfa/totp", nil), auth.ErrNoSession)
	if w.Code != 401 || !strings.Contains(w.Body.String(), TUnauthenticated) {
		t.Fatalf("no session: %d %q", w.Code, w.Body.String())
	}
}

// The specification follows the handlers: step-up of POST /users, nodeId of
// audit entries, search in the IP.
func TestSpecMatchesAuditAndUsers(t *testing.T) {
	var spec struct {
		Paths      map[string]map[string]any `yaml:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(apispec.YAML, &spec); err != nil {
		t.Fatal(err)
	}
	op := func(path, method string) map[string]any { m, _ := spec.Paths[path][method].(map[string]any); return m }
	if s, _ := op("/users", "post")["summary"].(string); !strings.Contains(s, "step-up") {
		t.Fatalf("POST /users: step-up not documented: %q", s)
	}
	if _, ok := spec.Components.Schemas["AuditEntry"].Properties["nodeId"]; !ok {
		t.Fatal("AuditEntry.nodeId not documented")
	}
	raw, _ := yaml.Marshal(op("/audit", "get")["parameters"])
	if !strings.Contains(string(raw), "IP") {
		t.Fatal("search in the IP not documented")
	}
}

// limit above 500 gives 500 entries, not the default 50; deleting an
// unknown passkey is a 404, not the last-factor conflict.
func TestAuditLimitAndUnknownPasskey(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	for i := 0; i < 60; i++ {
		h.audit.Record(context.Background(), audit.Entry{Action: "test.entry"})
	}
	var page struct{ Items []audit.Entry }
	if s := c.do("GET", "/api/v1/audit?limit=1000", nil, &page); s != 200 || len(page.Items) <= 50 {
		t.Fatalf("limit=1000: %d, %d items", s, len(page.Items))
	}
	c.expect("DELETE", "/api/v1/me/passkeys/inconnue", nil, 404, TNotFound)
}

// A refused password, code or passkey has its own problem type: the UI
// tells it from a lost session without reading the message.
func TestBadCredentialsType(t *testing.T) {
	h := newHarness(t, nil)
	for _, err := range []error{auth.ErrInvalidCredentials, auth.ErrBadCode, auth.ErrPasskeyRefused} {
		w := httptest.NewRecorder()
		h.srv.fail(w, httptest.NewRequest("POST", "/api/v1/auth/login", nil), err)
		if w.Code != 401 || !strings.Contains(w.Body.String(), TBadCredentials) || !strings.Contains(w.Body.String(), err.Error()) {
			t.Fatalf("%v: %d %q", err, w.Code, w.Body.String())
		}
	}
	c := h.client()
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "nope nope nope"}, 401, TBadCredentials)
	c.expect("GET", "/api/v1/me", nil, 401, TUnauthenticated)
}
