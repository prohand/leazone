package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/devices"
)

// The DoH address may hold an account: only those who manage the forwarders
// read it whole.
func TestDoHURLNotDisclosed(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	const secret = "k3y-of-the-account"
	in := map[string]any{"protocol": "doh", "address": "127.0.0.1", "port": 9, "dohUrl": "https://doh.example/" + secret + "/dns-query?t=" + secret, "tlsVerify": true}
	if s := c.do("POST", "/api/v1/dns/forwarders", in, nil); s != 201 {
		t.Fatalf("create: %d", s)
	}
	h.auth.CreateUser(context.Background(), "ro", auth.RoleReadonly, "readonly password")
	ro := h.client()
	ro.login("ro", "readonly password")
	read := func(c *testClient, method, path string, body any) string {
		t.Helper()
		var raw json.RawMessage
		if s := c.do(method, path, body, &raw); s != 200 {
			t.Fatalf("%s: %d", path, s)
		}
		return string(raw)
	}
	for _, p := range []string{"/api/v1/dns/forwarders", "/api/v1/dashboard"} {
		if got := read(ro, "GET", p, nil); strings.Contains(got, secret) || !strings.Contains(got, "https://doh.example/…") {
			t.Errorf("%s for a readonly user: %s", p, got)
		}
		if got := read(c, "GET", p, nil); !strings.Contains(got, secret) {
			t.Errorf("%s: an administrator reads the whole address: %s", p, got)
		}
	}
	// The event streams share one dashboard between the users.
	for _, tc := range []struct {
		name  string
		whole bool
	}{{"admin", true}, {"ro", false}, {"admin", true}} {
		u, err := h.auth.GetUserByName(context.Background(), tc.name)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/api/v1/events", nil)
		r = r.WithContext(context.WithValue(r.Context(), keyPrincipal, &principal{User: u}))
		d, err := h.srv.sharedDashboard(r, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(d); strings.Contains(string(b), secret) != tc.whole {
			t.Errorf("shared dashboard for %s: %s", tc.name, b)
		}
	}
	if got := read(ro, "POST", "/api/v1/dns/lookup", map[string]any{"name": "www.example.org", "type": "A"}); strings.Contains(got, secret) {
		t.Errorf("lookup: %s", got)
	}
	if got := read(c, "GET", "/api/v1/audit", nil); strings.Contains(got, secret) || !strings.Contains(got, "doh.example") {
		t.Errorf("audit log: %s", got)
	}
}

// The MAC address written in an IPv6 address gives the name of a device only
// when the network confirms it.
func TestNameFromIPv6Address(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.srv.devices.SetLabel(context.Background(), "b8:27:eb:01:02:03", devices.Label{Name: "Camera"}); err != nil {
		t.Fatal(err)
	}
	ip := "2001:db8::ba27:ebff:fe01:203"
	a := netip.MustParseAddr(ip)
	if devices.MACOf(a) != "b8:27:eb:01:02:03" {
		t.Fatal(devices.MACOf(a))
	}
	old := neighbors
	defer func() { neighbors = old }()
	for _, tc := range []struct {
		macs []string
		want string
	}{{nil, ""}, {[]string{"b8:27:eb:01:02:03"}, "Camera"}, {[]string{"02:00:00:00:00:66"}, ""}} {
		neighbors = func() map[netip.Addr][]string { return map[netip.Addr][]string{a: tc.macs} }
		if got := h.srv.hostNames(context.Background(), map[string]bool{ip: true})[ip]; got != tc.want {
			t.Errorf("neighbor %v: %q, want %q", tc.macs, got, tc.want)
		}
	}
}

// Nobody reads the whole address of a webhook, which is often all it takes to
// post: not an API token, not a session, not the audit log.
func TestWebhookURLNotDisclosed(t *testing.T) {
	const addr = "https://hooks.example/T0/s3cret-path"
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var tok struct{ Token string }
	c.do("POST", "/api/v1/me/tokens", map[string]any{"name": "r", "scope": "read"}, &tok)
	tc := h.client()
	tc.origin, tc.token = "", tok.Token
	in := map[string]any{"channels": []map[string]any{{"type": "webhook", "name": "Chat", "enabled": true, "url": addr}}}
	var raw json.RawMessage
	check := func(who string, status int) {
		t.Helper()
		if status != 200 || strings.Contains(string(raw), "s3cret-path") || !strings.Contains(string(raw), "hooks.example") {
			t.Fatalf("%s: %d %s", who, status, raw)
		}
	}
	check("save", c.do("PUT", "/api/v1/settings/notifications", in, &raw))
	check("token", tc.do("GET", "/api/v1/settings/notifications", nil, &raw))
	check("session", c.do("GET", "/api/v1/settings/notifications", nil, &raw))

	// The form sent back as it was read keeps the address.
	var v struct{ Settings map[string]any }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	stored := func() (out string) {
		t.Helper()
		if err := h.srv.db.QueryRow(`SELECT value FROM settings WHERE key = 'notify'`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ch := v.Settings["channels"].([]any)[0].(map[string]any)
	delete(ch, "secretSet")
	delete(ch, "masked")
	if s := c.do("PUT", "/api/v1/settings/notifications", v.Settings, nil); s != 200 {
		t.Fatalf("save again: %d", s)
	}
	if !strings.Contains(stored(), addr) {
		t.Fatalf("address lost: %s", stored())
	}

	// What an earlier version wrote in full is masked when read.
	h.audit.Record(context.Background(), audit.Entry{Actor: "admin", Action: "settings.update", Target: "notifications", Result: audit.Success,
		Details: map[string]any{"after": map[string]any{"channels": []any{map[string]any{"type": "webhook", "url": addr}}}}})
	check("audit log", c.do("GET", "/api/v1/audit", nil, &raw))
	row, _ := json.Marshal(map[string]any{"key": "notify", "value": stored()})
	if got := maskNotifyRow(string(row)); strings.Contains(got, "s3cret-path") || !strings.Contains(got, "hooks.example") {
		t.Fatalf("cluster conflict: %s", got)
	}
}

// The page of the devices does not add such an address to the device either.
func TestInventoryIPv6Address(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	const mac = "b8:27:eb:01:02:03"
	if _, err := h.srv.devices.SetLabel(ctx, mac, devices.Label{Name: "Camera"}); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("2001:db8::ba27:ebff:fe01:203")
	h.srv.activity.Touch(a, time.Now())
	old := neighbors
	defer func() { neighbors = old }()
	for _, confirmed := range []bool{false, true} {
		neighbors = func() map[netip.Addr][]string {
			if confirmed {
				return map[netip.Addr][]string{a: {mac}}
			}
			return nil
		}
		items, err := h.srv.inventory(ctx)
		if err != nil {
			t.Fatal(err)
		}
		active := map[string]bool{}
		for _, it := range items {
			active[it.ID] = it.Active
		}
		if active[mac] != confirmed || active[a.String()] == confirmed {
			t.Errorf("confirmed=%v: %v", confirmed, active)
		}
	}
}
