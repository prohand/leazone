package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func mustUser(t *testing.T, s *Service, name string, role Role) *User {
	t.Helper()
	u, err := s.CreateUser(context.Background(), name, role, "a long enough one")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A client that hangs up during the check is counted all the same.
func TestFailureCountedAfterDisconnect(t *testing.T) {
	s, _ := newTestService(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < ipThreshold; i++ {
		if err := s.GuardFail(ctx, ipKey("10.0.0.9")); err != nil {
			t.Fatal(err)
		}
	}
	var rl *RateLimitError
	if err := s.GuardCheck(context.Background(), ipKey("10.0.0.9")); !errors.As(err, &rl) {
		t.Fatalf("client not locked: %v", err)
	}
}

// A host of the /64 does not lock its neighbours with its own failures, but
// changing address does not give it endless attempts.
func TestIPv6Neighbours(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	for i := 0; i < ipThreshold; i++ {
		_ = s.GuardFail(ctx, ipKey("2001:db8::bad"))
	}
	var rl *RateLimitError
	if err := s.GuardCheck(ctx, ipKey("2001:db8::bad")); !errors.As(err, &rl) {
		t.Fatalf("attacker not locked: %v", err)
	}
	if err := s.GuardCheck(ctx, ipKey("2001:db8::1")); err != nil {
		t.Fatalf("neighbour locked: %v", err)
	}
	for i := 0; i < netThreshold; i++ {
		_ = s.GuardFail(ctx, ipKey(fmt.Sprintf("2001:db8::%x", 0x1000+i)))
	}
	if err := s.GuardCheck(ctx, ipKey("2001:db8::2")); !errors.As(err, &rl) || rl.RetryAfter > maxNetLock {
		t.Fatalf("/64 lock: %v", err)
	}
	// Somebody logged in from this address today: not held back.
	u := mustUser(t, s, "admin", RoleAdmin)
	if _, _, err := s.CreateSession(ctx, u.ID, LevelFull, "2001:db8::2", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.GuardCheck(ctx, ipKey("2001:db8::2")); err != nil {
		t.Fatalf("known client locked: %v", err)
	}
}

// Strangers cannot lock an account out of the address its owner uses.
func TestAccountLockSparesTheOwner(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	u := mustUser(t, s, "admin", RoleAdmin)
	mustUser(t, s, "other", RoleAdmin)
	if _, _, err := s.CreateSession(ctx, u.ID, LevelFull, "10.0.0.5", ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < userThreshold; i++ {
		_ = s.GuardFail(ctx, userKey("admin"))
		_ = s.GuardFail(ctx, userKey("other"))
	}
	var rl *RateLimitError
	if _, err := s.Authenticate(ctx, "admin", "a long enough one", "10.0.0.6"); !errors.As(err, &rl) {
		t.Fatalf("unknown address: %v", err)
	}
	// The address is known for admin only.
	if _, err := s.Authenticate(ctx, "other", "a long enough one", "10.0.0.5"); !errors.As(err, &rl) {
		t.Fatalf("other account: %v", err)
	}
	// Its own counter still applies to the owner's address.
	for i := 0; i < userNetThreshold; i++ {
		if _, err := s.Authenticate(ctx, "admin", "wrong", "10.0.0.5"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := s.Authenticate(ctx, "admin", "a long enough one", "10.0.0.5"); !errors.As(err, &rl) {
		t.Fatalf("guesses from the owner's address: %v", err)
	}
	if err := s.UnlockUser(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, "admin", "a long enough one", "10.0.0.5"); err != nil {
		t.Fatalf("owner: %v", err)
	}
}

// One network cannot push out the pending logins of the others.
func TestPendingLoginsPerNetwork(t *testing.T) {
	c := newChallengeStore[webauthn.SessionData](time.Hour)
	victim := c.put(ipKey("192.0.2.1"), CeremonyLogin, "", webauthn.SessionData{})
	for i := 0; i < 2*ceremonyMaxAnon; i++ {
		c.put(ipKey(fmt.Sprintf("2001:db8:1:%x::1", i)), CeremonyLogin, "", webauthn.SessionData{})
	}
	if n := c.anon.Len(); n != ceremonyPerGroup+1 {
		t.Fatalf("%d pending logins", n)
	}
	if _, ok := c.take(victim, CeremonyLogin, ""); !ok {
		t.Fatal("pending login of another network evicted")
	}
}

// A request held open during a reset does not add a credential afterwards.
func TestCredentialNeedsALiveSession(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	u := mustUser(t, s, "bob", RoleOperator)
	_, se, err := s.CreateSession(ctx, u.ID, LevelFull, "10.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	held := WithSession(ctx, se)
	if _, _, err := s.CreateToken(held, u.ID, "before", "read", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(ctx, u.ID, "another long one", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateToken(held, u.ID, "after", "read", nil); !errors.Is(err, ErrNoSession) {
		t.Fatalf("token created after the reset: %v", err)
	}
	// Nor does a login checked before the reset open a session after it.
	if _, _, err := s.CreateLoginSession(ctx, u, LevelFull, "10.0.0.1", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("session opened with the old password: %v", err)
	}
}

func TestDisabledAccountLosesItsTokens(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	mustUser(t, s, "admin", RoleAdmin)
	u := mustUser(t, s, "ro", RoleReadonly)
	tok, _, err := s.CreateToken(ctx, u.ID, "t", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	off, on := true, false
	for _, v := range []*bool{&off, &on} {
		if _, err := s.UpdateUser(ctx, u.ID, nil, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.AuthenticateToken(ctx, tok); !errors.Is(err, ErrBadToken) {
		t.Fatalf("old token accepted again: %v", err)
	}
}

func TestTokenLimit(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	u := mustUser(t, s, "ro", RoleReadonly)
	var last *APIToken
	for i := 0; i < maxTokens; i++ {
		var err error
		if _, last, err = s.CreateToken(ctx, u.ID, "t", "read", nil); err != nil {
			t.Fatal(err)
		}
	}
	var v ErrValidation
	if _, _, err := s.CreateToken(ctx, u.ID, "t", "read", nil); !errors.As(err, &v) {
		t.Fatalf("over the limit: %v", err)
	}
	for i := 0; i < 2*maxOldTokens; i++ {
		if err := s.RevokeToken(ctx, u.ID, last.ID); err != nil {
			t.Fatal(err)
		}
		var err error
		if _, last, err = s.CreateToken(ctx, u.ID, "t", "read", nil); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens`).Scan(&n)
	if n > maxTokens+maxOldTokens+1 {
		t.Fatalf("%d rows kept", n)
	}
}

// An administrator's reset also removes the identity linked at the provider,
// except on an account that has nothing else to log in with.
func TestResetUnlinksSSO(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	links := func(id string) (n int) {
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_links WHERE user_id = ?`, id).Scan(&n)
		return n
	}
	link := func(id string) {
		t.Helper()
		if err := s.LinkSSO(ctx, id, &SSOIdentity{Issuer: "https://idp", Subject: id}); err != nil {
			t.Fatal(err)
		}
	}
	u := mustUser(t, s, "bob", RoleOperator)
	link(u.ID)
	if err := s.SetPassword(ctx, u.ID, "another long one", ""); err != nil || links(u.ID) != 1 {
		t.Fatalf("own password change: %v, %d links", err, links(u.ID))
	}
	if err := s.ResetMFA(ctx, u.ID); err != nil || links(u.ID) != 0 {
		t.Fatalf("MFA reset: %v, %d links", err, links(u.ID))
	}
	link(u.ID)
	if err := s.ResetPassword(ctx, u.ID, "one more long one", ""); err != nil || links(u.ID) != 0 {
		t.Fatalf("password reset: %v, %d links", err, links(u.ID))
	}
	link(u.ID)
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = '' WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetMFA(ctx, u.ID); err != nil || links(u.ID) != 1 {
		t.Fatalf("SSO-only account: %v, %d links", err, links(u.ID))
	}
	if err := s.ResetPassword(ctx, u.ID, "a first long one", ""); err != nil || links(u.ID) != 1 {
		t.Fatalf("first password: %v, %d links", err, links(u.ID))
	}
}

// Storing the first factor ends the other forced setups of the account.
func TestFirstFactorEndsOtherSetups(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	u := mustUser(t, s, "bob", RoleOperator)
	_, mine, _ := s.CreateSession(ctx, u.ID, LevelMFASetup, "10.0.0.1", "")
	other, _, _ := s.CreateSession(ctx, u.ID, LevelMFASetup, "10.0.0.2", "")
	if err := s.db.Tx(ctx, func(tx *sql.Tx) error { return s.bindCredential(WithSession(ctx, mine), tx, u.ID) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupSession(ctx, other); !errors.Is(err, ErrNoSession) {
		t.Fatalf("other setup still open: %v", err)
	}
}

// The refused identities are bounded: the refused names leave first.
func TestSSORefusalsBounded(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	if err := s.db.PutSetting(ctx, SSOKey, SSOSettings{Issuer: "https://idp"}); err != nil {
		t.Fatal(err)
	}
	u := mustUser(t, s, "bob", RoleOperator)
	id := &SSOIdentity{Issuer: "https://idp", Subject: "bob", Name: "bob"}
	if err := s.LinkSSO(ctx, u.ID, id); err != nil {
		t.Fatal(err)
	}
	if err := s.UnlinkSSO(ctx, u.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO sso_refusals(id, issuer, subject, username, reason, created_at) SELECT 'r' || i, 'https://idp', 's' || i, 'x', 'name', ? + i FROM n`,
		maxRefusals, s.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	other := &SSOIdentity{Issuer: "https://idp", Subject: "last", Name: "bob"}
	if _, err := s.CreateSSOUser(ctx, other, RoleReadonly); err == nil {
		t.Fatal("taken name accepted")
	}
	list, err := s.SSORefusals(ctx)
	if err != nil || len(list) != maxRefusals {
		t.Fatalf("%d kept, %v", len(list), err)
	}
	var serr *SSOError
	if _, err := s.CreateSSOUser(ctx, id, RoleReadonly); !errors.As(err, &serr) || serr.Code != SSOUnlinked || serr.Public() != SSONotLinked {
		t.Fatalf("unlinked identity: %v", err)
	}
}
