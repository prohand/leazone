package auth

import (
	"context"
	"testing"
	"time"
)

// A revoked session is remembered until it would have expired: in a cluster,
// a node cut off meanwhile still has it as valid. A reset of the second
// factors dates the account, for the sessions opened there.
func TestRevokedSessionsAreRemembered(t *testing.T) {
	ctx := context.Background()
	s, now := newTestService(t)
	sec := s.Security()
	sec.SessionMaxHours = 72
	if _, err := s.SetSecurity(ctx, sec); err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(ctx, "bob", RoleReadonly, "bob quiet river 47")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateSession(ctx, u.ID, LevelFull, "", ""); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Hour)
	if err := s.ResetMFA(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	var updated int64
	if err := s.db.QueryRow(`SELECT updated_at FROM users WHERE id = ?`, u.ID).Scan(&updated); err != nil || updated != now.UnixMilli() {
		t.Fatalf("reset not dated: %d %v", updated, err)
	}
	for _, c := range []struct{ hours, left int }{{48, 1}, {48, 0}} {
		*now = now.Add(time.Duration(c.hours) * time.Hour)
		if err := s.PurgeSessions(ctx); err != nil {
			t.Fatal(err)
		}
		var n int
		s.db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n)
		if n != c.left {
			t.Fatalf("%d sessions left, want %d", n, c.left)
		}
	}
}
