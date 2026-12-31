package api

import (
	"strings"
	"testing"
)

// A mistake in the allowed networks is named as such: it is not told as "your
// address would be refused".
func TestInvalidAllowedNetworkMessage(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	sec := h.auth.Security()
	sec.UIAllowedNetworks = []string{"192.168.1.0/99"}
	var p Problem
	if s := c.do("PUT", "/api/v1/settings/security", sec, &p); s != 422 {
		t.Fatalf("status %d: %+v", s, p)
	}
	if m := p.Errors["uiAllowedNetworks"]; m == "" || strings.Contains(m, "votre adresse actuelle") {
		t.Errorf("message %q", m)
	}
	if n := h.auth.Security().UIAllowedNetworks; len(n) != 0 {
		t.Errorf("saved all the same: %v", n)
	}
}
