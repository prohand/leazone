package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

// The public URL does not lock out the interface opened on another port of
// the same name (direct :8443 beside nginx), nor does an explicit :443.
func TestOriginOnAnotherPortOfThePublicName(t *testing.T) {
	try := func(h *harness, host, origin string) int {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"wrong password"}`))
		r.Host = host
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	h := newHarness(t, map[string]string{"LEAZONE_PUBLIC_URL": "https://leazone.test"})
	for _, c := range []struct {
		host, origin string
		want         int
	}{
		{"leazone.test", "https://leazone.test", 401},
		{"leazone.test:443", "https://leazone.test", 401},
		{"leazone.test:8443", "https://leazone.test:8443", 401},
		{"leazone.test:8443", "https://leazone.test", 401}, // nginx passing its own port
		{"leazone.test:8443", "https://leazone.test:9999", 403},
		{"leazone.test:8443", "https://evil.test", 403},
		{"leazone.test:8443", "http://leazone.test:8443", 403},
		{"leazone.test", "null", 403},
	} {
		if got := try(h, c.host, c.origin); got != c.want {
			t.Errorf("host %s, origin %s: %d, want %d", c.host, c.origin, got, c.want)
		}
	}
	h = newHarness(t, map[string]string{"LEAZONE_PUBLIC_URL": "https://Leazone.test:443"})
	if got := try(h, "leazone.test", "https://leazone.test"); got != 401 {
		t.Errorf("public URL with :443: %d", got)
	}
}

// A replacing import that would leave the zone empty changes nothing.
func TestZoneImportReplaceKeepsTheZone(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var z struct{ ID string }
	if s := c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z); s != 201 {
		t.Fatalf("zone: %d", s)
	}
	recs := "/api/v1/dns/zones/" + z.ID + "/records"
	imp := "/api/v1/dns/zones/" + z.ID + "/import"
	if s := c.do("POST", recs, map[string]any{"name": "www", "type": "A", "data": map[string]any{"ip": "192.168.1.2"}}, nil); s != 201 {
		t.Fatalf("record: %d", s)
	}
	for _, content := range []string{"www.autre.lan. 300 IN A 10.0.0.1\n", "; rien\n"} {
		c.expect("POST", imp, map[string]any{"content": content, "replace": true}, 422, TValidation)
	}
	count := func() int {
		var l struct{ Items []struct{ Name string } }
		c.do("GET", recs, nil, &l)
		return len(l.Items)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d records left, want 1", n)
	}
	if s := c.do("POST", imp, map[string]any{"content": "a 300 IN A 10.0.0.1\nb 300 IN A 10.0.0.2\n", "replace": true}, nil); s != 200 {
		t.Fatalf("import: %d", s)
	}
	if n := count(); n != 2 {
		t.Fatalf("%d records after the import, want 2", n)
	}
}

// The temporary password given by an admin works on a locked account.
func TestPasswordResetUnlocksTheAccount(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	u, err := h.auth.CreateUser(ctx, "bob", auth.RoleOperator, "a long enough one")
	if err != nil {
		t.Fatal(err)
	}
	c := adminClient(t, h)
	bob := h.client()
	for i := 0; i < 5; i++ {
		bob.expect("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "wrong password"}, 401, TBadCredentials)
	}
	bob.expect("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "a long enough one"}, 429, TRateLimited)
	var out struct{ TemporaryPassword string }
	if s := c.do("POST", "/api/v1/users/"+u.ID+"/reset-password", nil, &out); s != 200 {
		t.Fatalf("reset: %d", s)
	}
	if s := bob.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": out.TemporaryPassword}, nil); s != 200 {
		t.Fatalf("login with the temporary password: %d", s)
	}
}

// Password changes refused by the lockout are audited once per window.
func TestPasswordChangeCannotFillTheAuditLog(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	for i := 0; i < 30; i++ {
		c.do("POST", "/api/v1/me/password", map[string]string{"currentPassword": "wrong password", "newPassword": "another long one"}, nil)
	}
	items, _, _ := h.audit.List(context.Background(), audit.Query{Action: "user.password.change", Limit: 500})
	bad, limited := 0, 0
	for _, e := range items {
		if e.Details["reason"] == "rate_limited" {
			limited++
		} else {
			bad++
		}
	}
	if bad != 5 || limited != 1 {
		t.Fatalf("%d refused and %d rate limited entries, want 5 and 1", bad, limited)
	}
}

func TestAuditURLHidesSecrets(t *testing.T) {
	if got := auditURL("http://user:pass@10.0.0.5:5380/api?token=secret#x"); got != "http://10.0.0.5:5380/api" {
		t.Fatalf("got %q", got)
	}
}

// The counters of failed logins do not stay in the database for ever.
func TestLoginCountersPurged(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	rows := func() (n int) {
		if err := h.srv.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_guard`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	h.client().expect("POST", "/api/v1/auth/login", map[string]string{"username": "nobody", "password": "wrong password"}, 401, TBadCredentials)
	if err := h.auth.PurgeGuard(ctx); err != nil || rows() == 0 {
		t.Fatalf("recent counters purged (%v)", err)
	}
	h.clock = 25 * time.Hour
	if err := h.auth.PurgeGuard(ctx); err != nil || rows() != 0 {
		t.Fatalf("%d counters left (%v)", rows(), err)
	}
}
