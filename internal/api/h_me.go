package api

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/store"
)

type meResp struct {
	ID                     string    `json:"id"`
	Username               string    `json:"username"`
	Role                   auth.Role `json:"role"`
	CreatedAt              time.Time `json:"createdAt"`
	TOTPEnabled            bool      `json:"totpEnabled"`
	PasskeyCount           int       `json:"passkeyCount"`
	RecoveryCodesRemaining int       `json:"recoveryCodesRemaining"`
	// TOTPAllowed: the security policy accepts TOTP as a second factor
	// (step-up, enrollment). A TOTP enabled under an older policy may be
	// refused.
	TOTPAllowed bool `json:"totpAllowed"`
	// HasPassword is false for an account created by the SSO.
	HasPassword bool `json:"hasPassword"`
	// PasswordStepUp and SSOStepUp: how to confirm the identity without a
	// usable passkey or TOTP.
	PasswordStepUp bool `json:"passwordStepUp"`
	SSOStepUp      bool `json:"ssoStepUp"`
	// SSO is the linked account of the provider (nil: none).
	SSO *ssoLinkResp `json:"sso"`
}

type ssoLinkResp struct {
	Label    string    `json:"label"`
	LinkedAt time.Time `json:"linkedAt"`
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	u := current(r).User
	m, err := s.auth.MFA(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	password, sso, err := s.auth.StepUpMethods(r.Context(), u, m)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	l, err := s.auth.SSOLink(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var link *ssoLinkResp
	if l != nil {
		link = &ssoLinkResp{Label: l.Label, LinkedAt: l.CreatedAt}
	}
	writeJSON(w, http.StatusOK, meResp{u.ID, u.Username, u.Role, u.CreatedAt, m.TOTPEnabled, m.PasskeyCount, m.RecoveryRemaining,
		s.auth.Security().TOTPAllowed(), u.HasPassword(), password, sso, link})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	p := current(r)
	if !p.User.HasPassword() {
		problem(w, http.StatusConflict, TConflict, "Ce compte n'a pas de mot de passe : demandez à un administrateur de le réinitialiser.")
		return
	}
	if _, err := s.auth.Authenticate(r.Context(), p.User.Username, in.CurrentPassword, client(r).IP.String()); err != nil {
		// Attempts refused by the lockout are not password failures: they are
		// audited once per window, not one by one.
		var rl *auth.RateLimitError
		if errors.As(err, &rl) {
			s.audit.RecordThrottled(r.Context(), "user.password.change:"+p.User.ID, rateLimitedAuditWindow, audit.Entry{Actor: p.actor(),
				IP: client(r).IP.String(), Action: "user.password.change", Target: p.User.Username, Result: audit.Failure,
				Details: map[string]any{"reason": "rate_limited"}})
		}
		if errors.Is(err, auth.ErrInvalidCredentials) {
			s.record(r, "user.password.change", p.User.Username, audit.Failure, map[string]any{"reason": "bad_current_password"})
			s.fail(w, r, auth.ErrValidation{"currentPassword": "mot de passe actuel incorrect"})
			return
		}
		s.fail(w, r, err)
		return
	}
	if err := s.auth.SetPassword(r.Context(), p.User.ID, in.NewPassword, p.Session.PublicID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "user.password.change", p.User.Username, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- passkeys ----

type passkeyResp struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt"`
	BackupEligible bool       `json:"backupEligible"`
}

func toPasskey(p *auth.Passkey) passkeyResp {
	return passkeyResp{p.ID, p.Name, p.CreatedAt, p.LastUsedAt, p.BackupEligible}
}

func (s *Server) listPasskeys(w http.ResponseWriter, r *http.Request) {
	pks, err := s.auth.ListPasskeys(r.Context(), current(r).User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]passkeyResp, 0, len(pks))
	for _, p := range pks {
		out = append(out, toPasskey(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	rp, ok := s.rpOrFail(w, r)
	if !ok {
		return
	}
	id, opts, err := s.auth.BeginPasskeyRegistration(r.Context(), rp, current(r).User)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, beginResp{id, opts})
}

type enrollResp struct {
	Session       sessionState `json:"session"`
	RecoveryCodes []string     `json:"recoveryCodes"`
}

func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	rp, ok := s.rpOrFail(w, r)
	if !ok {
		return
	}
	in, err := readFinish(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := current(r)
	var pk *auth.Passkey
	if !s.guardedAttempt(w, r, "passkey.add", nil, []string{auth.IPKey(client(r).IP.String())}, func() (err error) {
		pk, err = s.auth.FinishPasskeyRegistration(r.Context(), rp, p.User, in.CeremonyID, in.Name, in.Credential)
		return err
	}) {
		return
	}
	s.record(r, "passkey.add", p.User.Username, audit.Success, map[string]any{"name": pk.Name, "id": pk.ID})
	s.afterEnroll(w, r, p)
}

// afterEnroll gives recovery codes on the first MFA method and finishes a
// forced MFA setup, only when the account now has a factor the policy
// accepts.
func (s *Server) afterEnroll(w http.ResponseWriter, r *http.Request, p *principal) {
	if p.Session != nil && p.Session.Level == auth.LevelMFASetup {
		m, err := s.auth.MFA(r.Context(), p.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !s.auth.Security().FactorUsable(m) {
			s.fail(w, r, auth.ErrTOTPNotAllowed)
			return
		}
	}
	codes, err := s.auth.EnsureRecoveryCodes(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if codes != nil {
		s.record(r, "recovery_codes.generate", p.User.Username, audit.Success, nil)
	}
	if p.Session != nil && p.Session.Level == auth.LevelMFASetup {
		if err := s.completeMFA(w, r, p, "enroll"); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	st, err := s.stateOf(r, p.User, p.Session)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, enrollResp{Session: st, RecoveryCodes: codes})
}

func (s *Server) renamePasskey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	pks, err := s.auth.ListPasskeys(r.Context(), current(r).User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if i := slices.IndexFunc(pks, func(p *auth.Passkey) bool { return p.ID == r.PathValue("id") }); i >= 0 && pks[i].Name == auth.SanitizeName(in.Name, 64) {
		writeJSON(w, http.StatusOK, toPasskey(pks[i])) // nothing changes
		return
	}
	pk, err := s.auth.RenamePasskey(r.Context(), current(r).User.ID, r.PathValue("id"), in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "passkey.rename", current(r).User.Username, audit.Success, map[string]any{"id": pk.ID, "name": pk.Name})
	writeJSON(w, http.StatusOK, toPasskey(pk))
}

// lastFactorGuard refuses to remove the only MFA method when MFA is required.
func (s *Server) lastFactorGuard(r *http.Request, removingPasskey bool) error {
	u := current(r).User
	sec := s.auth.Security()
	if !sec.MFARequired(u.Role) {
		return nil
	}
	m, err := s.auth.MFA(r.Context(), u.ID)
	if err != nil {
		return err
	}
	passkeys := m.PasskeyCount
	totp := m.TOTPEnabled && sec.TOTPAllowed()
	if removingPasskey {
		passkeys--
	} else {
		totp = false
	}
	if passkeys <= 0 && !totp {
		return errLastFactor
	}
	return nil
}

func (s *Server) deletePasskey(w http.ResponseWriter, r *http.Request) {
	// An unknown passkey is a 404, not the last-factor conflict.
	pks, err := s.auth.ListPasskeys(r.Context(), current(r).User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !slices.ContainsFunc(pks, func(p *auth.Passkey) bool { return p.ID == r.PathValue("id") }) {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	s.factorMu.Lock()
	defer s.factorMu.Unlock()
	if err := s.lastFactorGuard(r, true); err != nil {
		s.fail(w, r, err)
		return
	}
	id := r.PathValue("id")
	if err := s.auth.DeletePasskey(r.Context(), current(r).User.ID, id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "passkey.remove", current(r).User.Username, audit.Success, map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

// ---- TOTP ----

func (s *Server) getTOTP(w http.ResponseWriter, r *http.Request) {
	m, err := s.auth.MFA(r.Context(), current(r).User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": m.TOTPEnabled})
}

func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request) {
	setup, err := s.auth.BeginTOTP(r.Context(), current(r).User)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, setup)
}

func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	if !s.codeCheck(w, r, "totp.enable", func(c string) error { return s.auth.ConfirmTOTP(r.Context(), p.User, c) }) {
		return
	}
	s.record(r, "totp.enable", p.User.Username, audit.Success, nil)
	s.afterEnroll(w, r, p)
}

func (s *Server) deleteTOTP(w http.ResponseWriter, r *http.Request) {
	s.factorMu.Lock()
	defer s.factorMu.Unlock()
	if err := s.lastFactorGuard(r, false); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.auth.DisableTOTP(r.Context(), current(r).User.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "totp.disable", current(r).User.Username, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- recovery codes ----

func (s *Server) getRecovery(w http.ResponseWriter, r *http.Request) {
	m, err := s.auth.MFA(r.Context(), current(r).User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"remaining": m.RecoveryRemaining})
}

func (s *Server) regenRecovery(w http.ResponseWriter, r *http.Request) {
	codes, err := s.auth.RegenerateRecoveryCodes(r.Context(), current(r).User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "recovery_codes.generate", current(r).User.Username, audit.Success, nil)
	writeJSON(w, http.StatusOK, map[string]any{"codes": codes})
}

// ---- sessions ----

type sessionResp struct {
	ID         string    `json:"id"`
	Current    bool      `json:"current"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"userAgent"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

func toSession(se *auth.Session, p *principal) sessionResp {
	cur := p.Session != nil && se.PublicID == p.Session.PublicID
	return sessionResp{se.PublicID, cur, se.IP, se.UserAgent, se.CreatedAt, se.LastSeenAt, se.ExpiresAt}
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	list, err := s.auth.ListSessions(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]sessionResp, 0, len(list))
	for _, se := range list {
		out = append(out, toSession(se, p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.auth.RevokeSessionByPublicID(r.Context(), current(r).User.ID, id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "session.revoke", current(r).User.Username, audit.Success, map[string]any{"session": id})
	w.WriteHeader(http.StatusNoContent)
}

// revokeOtherSessions ends the sessions of the caller except this one.
func (s *Server) revokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	if p.Session == nil {
		s.fail(w, r, forbidden("Action impossible avec un jeton d'API."))
		return
	}
	if err := s.auth.EndOtherSessions(r.Context(), p.User.ID, p.Session.PublicID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "session.revoke_others", p.User.Username, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- API tokens ----

type tokenResp struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scope      string     `json:"scope"`
	Zones      []string   `json:"zones"` // null = every zone
	Networks   []string   `json:"networks"`
	Names      []string   `json:"names"`
	Types      []string   `json:"types"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
}

func toToken(t *auth.APIToken) tokenResp {
	l := auth.TokenLimits{}
	if t.Limits != nil {
		l = *t.Limits
	}
	return tokenResp{t.ID, t.Name, t.Prefix, t.Scope, t.Zones, nonNil(l.Networks), nonNil(l.Names), nonNil(l.Types), t.CreatedAt, t.ExpiresAt, t.LastUsedAt}
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	list, err := s.auth.ListTokens(r.Context(), current(r).User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]tokenResp, 0, len(list))
	for _, t := range list {
		out = append(out, toToken(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name      string     `json:"name"`
		Scope     string     `json:"scope"`
		ExpiresAt *time.Time `json:"expiresAt"`
		Zones     []string   `json:"zones"` // null = every zone
		auth.TokenLimits
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	zones, err := s.checkTokenZones(r, in.Zones)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	plain, t, err := s.auth.CreateLimitedToken(r.Context(), current(r).User.ID, in.Name, in.Scope, in.ExpiresAt, zones, &in.TokenLimits)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	details := map[string]any{"name": t.Name, "scope": t.Scope}
	if zones != nil {
		details["zones"] = zones
	}
	if t.Limits != nil {
		details["limits"] = t.Limits
	}
	s.record(r, "token.create", current(r).User.Username, audit.Success, details)
	writeJSON(w, http.StatusCreated, map[string]any{"token": plain, "item": toToken(t)})
}

// checkTokenZones checks the zones a new token is limited to (ids, without
// duplicates). nil stays nil: a token for every zone.
func (s *Server) checkTokenZones(r *http.Request, in []string) ([]string, error) {
	if in == nil {
		return nil, nil
	}
	out := []string{}
	seen := map[string]bool{}
	for _, id := range in {
		if seen[id] {
			continue
		}
		seen[id] = true
		if s.dns == nil {
			return nil, auth.ErrValidation{"zones": "zone inconnue"}
		}
		if _, err := s.dns.Store.Zone(r.Context(), id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, auth.ErrValidation{"zones": "zone inconnue : " + id}
			}
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.auth.RevokeToken(r.Context(), current(r).User.ID, id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "token.revoke", current(r).User.Username, audit.Success, map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}
