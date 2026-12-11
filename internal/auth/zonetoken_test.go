package auth

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A zone limit is kept with the token; an unreadable limit refuses the
// token (never read as "not limited").
func TestZoneTokens(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "dave", RoleOperator, "a long enough one")
	giveTOTP(t, s, u.ID)
	if _, _, err := s.CreateZoneToken(ctx, u.ID, "none", "write", nil, []string{}); err == nil {
		t.Fatal("token limited to no zone accepted")
	}
	plain, tk, err := s.CreateZoneToken(ctx, u.ID, "acme", "write", nil, []string{"z1", "z2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := s.AuthenticateToken(ctx, plain); err != nil || !slices.Equal(got.Zones, []string{"z1", "z2"}) {
		t.Fatalf("zones: %+v %v", got, err)
	}
	all, _, _ := s.CreateToken(ctx, u.ID, "all", "write", nil)
	if _, got, err := s.AuthenticateToken(ctx, all); err != nil || got.Zones != nil {
		t.Fatalf("plain token limited: %+v %v", got, err)
	}
	list, _ := s.ListTokens(ctx, u.ID)
	if len(list) != 2 {
		t.Fatalf("list: %d", len(list))
	}
	for _, bad := range []string{"garbage", "null"} {
		s.db.Exec(`UPDATE api_tokens SET zones = ? WHERE id = ?`, bad, tk.ID)
		_, got, err := s.AuthenticateToken(ctx, plain)
		if bad == "null" {
			// Present but empty: limited to nothing.
			if err != nil || got.Zones == nil || len(got.Zones) != 0 {
				t.Fatalf("null limit: %+v %v", got, err)
			}
			continue
		}
		if !errors.Is(err, ErrBadToken) {
			t.Fatalf("unreadable limit: %v", err)
		}
	}
}
