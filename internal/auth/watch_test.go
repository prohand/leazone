package auth

import (
	"context"
	"testing"
	"time"
)

func TestWatched(t *testing.T) {
	ctx := context.Background()
	s, now := newTestService(t)
	u, err := s.CreateUser(ctx, "Bob", RoleAdmin, "a long enough one")
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		_ = s.GuardFail(ctx, MFAKey("Bob"), userNetKey("bob", "10.0.0.9"), userNetKey("my-secret-password", "10.0.0.9"))
	}
	list, err := s.LockedLogins(ctx)
	if err != nil || len(list) != 2 || !list[0].MFA || list[0].Username != "Bob" && list[0].Username != "bob" || list[1].IP != "10.0.0.9" {
		t.Fatalf("locked: %+v %v", list, err)
	}
	if a, _ := s.AdminNames(ctx); a[u.ID] == "" {
		t.Fatalf("admins: %v", a)
	}
	soon, far, short := now.Add(20*24*time.Hour), now.Add(90*24*time.Hour), now.Add(3*24*time.Hour)
	for name, exp := range map[string]*time.Time{"soon": &soon, "far": &far, "short": &short, "never": nil} {
		if _, _, err := s.CreateToken(ctx, u.ID, name, "read", exp); err != nil {
			t.Fatal(err)
		}
	}
	if l, _ := s.ExpiringTokens(ctx, 7*24*time.Hour); len(l) != 0 {
		t.Fatalf("expiring: %+v", l)
	}
	*now = now.Add(15 * 24 * time.Hour)
	if l, _ := s.ExpiringTokens(ctx, 7*24*time.Hour); len(l) != 1 || l[0].Name != "soon" {
		t.Fatalf("expiring: %+v", l)
	}
}
