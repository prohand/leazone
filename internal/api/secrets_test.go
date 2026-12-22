package api

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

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
	if got := read(ro, "POST", "/api/v1/dns/lookup", map[string]any{"name": "www.example.org", "type": "A"}); strings.Contains(got, secret) {
		t.Errorf("lookup: %s", got)
	}
	if got := read(c, "GET", "/api/v1/audit", nil); strings.Contains(got, secret) || !strings.Contains(got, "doh.example") {
		t.Errorf("audit log: %s", got)
	}
}

// A name deduced from the MAC address written in an IPv6 address gives way to
// what the network shows.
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
	}{{nil, "Camera"}, {[]string{"b8:27:eb:01:02:03"}, "Camera"}, {[]string{"02:00:00:00:00:66"}, ""}} {
		neighbors = func() map[netip.Addr][]string { return map[netip.Addr][]string{a: tc.macs} }
		if got := h.srv.hostNames(context.Background(), map[string]bool{ip: true})[ip]; got != tc.want {
			t.Errorf("neighbor %v: %q, want %q", tc.macs, got, tc.want)
		}
	}
}
