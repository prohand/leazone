package notify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/auth"
)

func TestSecurityAlerts(t *testing.T) {
	s, h, now, m := monitored(t)
	ctx := context.Background()
	admins := map[string]string{"1": "admin"}
	var locked []auth.LockedLogin
	tokens := []auth.ExpiringToken{{ID: "t1", Name: "script", Username: "admin", ExpiresAt: now.Add(48 * time.Hour)}}
	size := 95
	m.Src = Sources{
		Admins:    func(context.Context) (map[string]string, error) { return admins, nil },
		Locked:    func(context.Context) ([]auth.LockedLogin, error) { return locked, nil },
		Tokens:    func(context.Context) ([]auth.ExpiringToken, error) { return tokens, nil },
		AuditSize: func(context.Context) (int, int, error) { return size, 100, nil },
	}
	check := func(want ...string) {
		t.Helper()
		m.Check(ctx)
		s.Wait()
		if got := events(h); !same(got, want) {
			t.Fatalf("events %v, want %v", got, want)
		}
	}
	all := []string{EvToken + ":t1", EvAudit + ":audit"}
	check(all...) // the first administrator is not new
	check(all...) // told once

	*now = now.Add(time.Minute)
	admins = map[string]string{"1": "admin", "2": "eve"}
	locked = []auth.LockedLogin{{Username: "admin", MFA: true}, {Username: "bob", IP: "10.0.0.9"}, {IP: "10.0.0.66"}}
	size = 10
	all = append(all, EvAdmin+":2", EvLocked+":mfa", EvLocked+":login", EvAudit+":audit:resolved")
	check(all...)
	for _, b := range h.got() {
		if b.Key == "login" && (!strings.Contains(b.Text, "compte bob depuis 10.0.0.9") || !strings.Contains(b.Text, "adresse 10.0.0.66")) {
			t.Fatalf("text: %s", b.Text)
		}
	}
	// Strangers cannot make more than a message an hour.
	*now = now.Add(45 * time.Minute)
	check(all...)
	*now = now.Add(20 * time.Minute)
	check(append(all, EvLocked+":mfa", EvLocked+":login")...)
}

func TestOtherDHCPAlert(t *testing.T) {
	s, h, _, m := monitored(t)
	ctx := context.Background()
	st := OtherDHCPState{ScopeID: "s1", Scope: "Maison"}
	m.Src = Sources{OtherDHCP: func(context.Context) ([]OtherDHCPState, error) { return []OtherDHCPState{st}, nil }}
	for _, server := range []string{"", "10.0.0.1", "10.0.0.1", ""} {
		st.Server = server
		m.Check(ctx)
		s.Wait()
	}
	if got := events(h); !same(got, []string{EvOtherDHCP + ":s1", EvOtherDHCP + ":s1:resolved"}) {
		t.Fatalf("events %v", got)
	}
}
