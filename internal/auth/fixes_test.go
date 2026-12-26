package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// Two requests at the same time: the secret in force is always the one
// whose code was checked.
func TestTOTPSetupRace(t *testing.T) {
	ctx := context.Background()
	s, now := newTestService(t)
	u, err := s.CreateUser(ctx, "bob", RoleReadonly, "bob quiet river 47")
	if err != nil {
		t.Fatal(err)
	}
	clock := s.Now
	// during runs fn once, inside the next operation (at its first look at
	// the clock, after its checks).
	during := func(fn func()) {
		s.Now = func() time.Time {
			s.Now = clock
			fn()
			return clock()
		}
	}
	confirm := func(setup TOTPSetup) error {
		code, _ := totp.GenerateCode(setup.Secret, *now)
		return s.ConfirmTOTP(ctx, u, code)
	}

	// The secret is replaced while its code is checked.
	first, err := s.BeginTOTP(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	var second TOTPSetup
	during(func() { second, err = s.BeginTOTP(ctx, u) })
	if cerr := confirm(first); !errors.Is(cerr, ErrTOTPNoSetup) || err != nil {
		t.Fatalf("confirmation of a replaced secret: %v (setup %v)", cerr, err)
	}
	// The secret is confirmed while another setup starts.
	during(func() { err = confirm(second) })
	if _, berr := s.BeginTOTP(ctx, u); !errors.Is(berr, ErrTOTPAlreadyOn) || err != nil {
		t.Fatalf("setup over a confirmed secret: %v (confirmation %v)", berr, err)
	}
	if secret, _, confirmed, err := s.totpSecret(ctx, u.ID); err != nil || !confirmed || secret != second.Secret {
		t.Fatalf("secret in force: confirmed %v, expected one %v, %v", confirmed, secret == second.Secret, err)
	}
}

// SSOLink gives the link to the current provider only.
func TestSSOLinkOfUser(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	if err := s.db.PutSetting(ctx, SSOKey, SSOSettings{Issuer: "https://idp.example.org"}); err != nil {
		t.Fatal(err)
	}
	for name, issuer := range map[string]string{"linked": "https://idp.example.org", "former": "https://old.example.org", "none": ""} {
		u, err := s.CreateUser(ctx, name, RoleReadonly, "lemon harbour 47")
		if err != nil {
			t.Fatal(err)
		}
		if issuer != "" {
			if err := s.LinkSSO(ctx, u.ID, &SSOIdentity{Issuer: issuer, Subject: "s-" + name, Label: name + "@example.org"}); err != nil {
				t.Fatal(err)
			}
		}
		all, err := s.SSOLinks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		l, err := s.SSOLink(ctx, u.ID)
		if err != nil || (l != nil) != (name == "linked") || (l != nil && *l != *all[u.ID]) {
			t.Fatalf("%s: %+v %v, all %+v", name, l, err, all)
		}
	}
}
