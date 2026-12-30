package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/version"
)

// ---- DTOs ----

type userRef struct {
	ID       string    `json:"id"`
	Username string    `json:"username"`
	Role     auth.Role `json:"role"`
}

type sessionState struct {
	State             string     `json:"state"`
	CSRFToken         string     `json:"csrfToken,omitempty"`
	User              *userRef   `json:"user,omitempty"`
	MFAMethods        []string   `json:"mfaMethods,omitempty"`
	AllowedMFAMethods []string   `json:"allowedMfaMethods,omitempty"`
	ExpiresAt         *time.Time `json:"expiresAt,omitempty"`
	ElevatedUntil     *time.Time `json:"elevatedUntil"`
}

var levelState = map[auth.Level]string{
	auth.LevelMFAPending: "mfa_required",
	auth.LevelMFASetup:   "mfa_setup_required",
	auth.LevelFull:       "authenticated",
}

func (s *Server) stateOf(r *http.Request, u *auth.User, se *auth.Session) (sessionState, error) {
	if u == nil || se == nil {
		return sessionState{State: "anonymous"}, nil
	}
	st := sessionState{State: levelState[se.Level], CSRFToken: se.CSRF,
		User: &userRef{ID: u.ID, Username: u.Username, Role: u.Role}, ExpiresAt: &se.ExpiresAt}
	if se.ElevatedUntil != nil && se.ElevatedUntil.After(time.Now()) {
		st.ElevatedUntil = se.ElevatedUntil
	}
	switch se.Level {
	case auth.LevelMFAPending:
		m, err := s.auth.MFA(r.Context(), u.ID)
		if err != nil {
			return st, err
		}
		st.MFAMethods = s.auth.SecondFactors(m)
	case auth.LevelMFASetup:
		st.AllowedMFAMethods = s.auth.Security().EnrollableMethods()
	}
	return st, nil
}

func (s *Server) writeState(w http.ResponseWriter, r *http.Request, u *auth.User, se *auth.Session) {
	st, err := s.stateOf(r, u, se)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) record(r *http.Request, action, target, result string, details map[string]any) {
	if before, ok := details["before"]; ok && result == audit.Success && sameJSON(before, details["after"]) &&
		details["secretChanged"] != true && details["caChanged"] != true { // what before and after leave out
		return // saved again as it was: nothing to tell
	}
	actor := current(r).actor()
	s.audit.Record(r.Context(), audit.Entry{Actor: actor, IP: client(r).IP.String(), Action: action,
		Target: target, Result: result, Details: details})
	s.remember(r, action, target)
}

func sameJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

func (s *Server) recordAs(r *http.Request, actor, action, target, result string, details map[string]any) {
	s.audit.Record(r.Context(), audit.Entry{Actor: actor, IP: client(r).IP.String(), Action: action,
		Target: target, Result: result, Details: details})
}

// ---- system ----

type systemInfo struct {
	Product string `json:"product"`
	// Version is only told once logged in: it says which known flaws to try.
	Version                   string `json:"version,omitempty"`
	RPID                      string `json:"rpId"`
	PasskeysAvailable         bool   `json:"passkeysAvailable"`
	PasskeysUnavailableReason string `json:"passkeysUnavailableReason,omitempty"`
	SelfSignedCertificate     bool   `json:"selfSignedCertificate"`
	// SSO: login at an identity provider (nil when off).
	SSO *ssoInfo `json:"sso,omitempty"`
}

type ssoInfo struct {
	Name              string `json:"name"`
	Available         bool   `json:"available"`
	UnavailableReason string `json:"unavailableReason,omitempty"`
}

func (s *Server) systemInfo(w http.ResponseWriter, r *http.Request) {
	rp, reason := s.rp(r)
	var sso *ssoInfo
	if st, err := s.auth.SSO(r.Context()); err != nil {
		s.log.Error("sso: settings unreadable", "err", err) // the password login must stay possible
	} else if st.Enabled {
		why := s.ssoReason(r)
		sso = &ssoInfo{Name: st.Name, Available: why == "", UnavailableReason: why}
	}
	v := ""
	if p := current(r); p != nil && p.User != nil && (p.Session == nil || p.Session.Level == auth.LevelFull) {
		v = version.Version
	}
	writeJSON(w, http.StatusOK, systemInfo{
		Product: "Leazone", Version: v, RPID: rp.ID, PasskeysAvailable: reason == "",
		PasskeysUnavailableReason: reason,
		// Behind a trusted proxy the browser sees the proxy certificate.
		SelfSignedCertificate: s.tls.SelfSigned() && !client(r).ViaProxy,
		SSO:                   sso,
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.db.PingContext(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) openapi(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(s.spec)
}

// rp returns the WebAuthn relying party for this request, or a French
// explanation of why passkeys cannot work.
//
// The origin the browser must report never comes from the request alone:
// with LEAZONE_PUBLIC_URL it is that URL (and the request must use it);
// without it, the browser address is accepted only when it is the RP ID
// itself. Otherwise, with a parent RP ID, a page on any sub-domain could
// get an assertion and replay it here with a matching Host header.
func (s *Server) rp(r *http.Request) (auth.RP, string) { return s.rpWith(r, s.auth.Security()) }

// rpWith is rp with other security settings.
func (s *Server) rpWith(r *http.Request, sec auth.SecuritySettings) (auth.RP, string) {
	c := client(r)
	page := pageOrigin(r)
	if net.ParseIP(c.Host) != nil || c.Host == "" {
		return auth.RP{}, "Les passkeys exigent un nom de domaine. Ouvrez l'interface par son nom (ex : https://leazone.mondomaine.lan), pas par une adresse IP."
	}
	id := sec.WebAuthnRPID
	if len(sec.WebAuthnOrigins) > 0 && id != "" {
		// Several addresses (each node, the virtual IP...) under one
		// common domain: one passkey works at all of them.
		allowed := append([]string{}, sec.WebAuthnOrigins...)
		if publicURL := s.cfg.Public(); publicURL != "" {
			if o, _, err := auth.NormalizeOrigin(publicURL); err == nil && !slices.Contains(allowed, o) {
				allowed = append(allowed, o)
			}
		}
		here, _, err := auth.NormalizeOrigin(page)
		if err != nil || !slices.Contains(allowed, here) {
			return auth.RP{}, "Les passkeys ne fonctionnent qu'aux adresses configurées (" + strings.Join(allowed, ", ") +
				"). Ouvrez l'interface par l'une d'elles, pas par " + page + ", ou ajoutez-la dans Paramètres > Sécurité."
		}
		if c.Host != id && !strings.HasSuffix(c.Host, "."+id) {
			return auth.RP{}, "Le domaine des passkeys (" + id + ") ne correspond pas au nom utilisé dans le navigateur (" + c.Host + ")."
		}
		return auth.RP{ID: id, Origins: allowed}, ""
	}
	if publicURL := s.cfg.Public(); publicURL != "" {
		pub := ""
		if u, err := url.Parse(publicURL); err == nil {
			pub = hostOnly(u.Host)
		}
		if c.Host != pub {
			return auth.RP{}, "Les passkeys ne fonctionnent qu'à l'adresse configurée (" + publicURL +
				"). Ouvrez l'interface par cette adresse, pas par " + c.Host + "."
		}
		// Same name, other port (the interface opened beside nginx): the
		// browser signs the address it shows, which is not the public one.
		if want, _, err := auth.NormalizeOrigin(publicURL); err == nil {
			if here, _, err := auth.NormalizeOrigin(page); err != nil || here != want {
				return auth.RP{}, "Les passkeys ne fonctionnent qu'à l'adresse configurée (" + publicURL +
					"). Ouvrez l'interface par cette adresse, pas par " + page + "."
			}
		}
		if id == "" {
			id = pub
		}
		if pub != id && !strings.HasSuffix(pub, "."+id) {
			return auth.RP{}, "Le RP ID configuré (" + id + ") ne correspond pas à l'adresse de l'interface (" + pub + ")."
		}
		return auth.RP{ID: id, Origins: []string{publicURL}}, ""
	}
	if id == "" {
		id = c.Host
	}
	if c.Host != id {
		if strings.HasSuffix(c.Host, "."+id) {
			return auth.RP{}, "Le RP ID configuré (" + id + ") est un domaine parent du nom utilisé dans le navigateur (" + c.Host +
				") : indiquez l'adresse exacte de l'interface dans Paramètres > Général > Adresse publique (ex : https://" + c.Host + ") pour utiliser les passkeys."
		}
		return auth.RP{}, "Le RP ID configuré (" + id + ") ne correspond pas au nom utilisé dans le navigateur (" + c.Host + ")."
	}
	return auth.RP{ID: id, Origins: []string{c.Origin}}, ""
}

// PageHeader carries the address shown by the browser on GET requests, where it
// sends no Origin.
const PageHeader = "X-Leazone-Page"

// pageOrigin returns the address of the interface as the browser shows it, which
// is the one a passkey answer carries. A proxy may drop or change the port of
// Host: what the browser says is preferred when it has the same name. It only
// serves to refuse early, with the reason: the accepted origins never come from it.
func pageOrigin(r *http.Request) string {
	c := client(r)
	for _, h := range []string{"Origin", PageHeader} {
		if o, host, err := auth.NormalizeOrigin(r.Header.Get(h)); err == nil && host == c.Host {
			return o
		}
	}
	return c.Origin
}

func (s *Server) rpOrFail(w http.ResponseWriter, r *http.Request) (auth.RP, bool) {
	rp, reason := s.rp(r)
	if reason != "" {
		problem(w, http.StatusBadRequest, TBadRequest, reason)
		return rp, false
	}
	return rp, true
}

// ---- login ----

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	if p == nil || p.Session == nil {
		// First start: no account yet.
		st, err := s.setupState(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if st == "" {
			st = "anonymous"
		}
		writeJSON(w, http.StatusOK, sessionState{State: st})
		return
	}
	s.writeState(w, r, p.User, p.Session)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	ip := client(r).IP.String()
	u, err := s.auth.Authenticate(r.Context(), in.Username, in.Password, ip)
	if err != nil {
		s.recordLoginFailure(r, in.Username, err)
		s.fail(w, r, err)
		return
	}
	m, err := s.auth.MFA(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	level := s.auth.LoginLevel(u, m)
	if level == auth.LevelMFASetup {
		if err := s.ssoSecondFactor(r.Context(), u, ""); err != nil {
			if errors.As(err, new(clientError)) {
				s.recordAs(r, u.Username, "auth.login.failure", u.Username, audit.Failure, map[string]any{"method": "password", "reason": "sso_required"})
			}
			s.fail(w, r, err)
			return
		}
	}
	s.startSession(w, r, u, level, "password")
}

// rateLimitedAuditWindow: refused logins of a locked client are written
// once per client and window, with the number of skipped attempts.
const rateLimitedAuditWindow = 5 * time.Minute

// recordLoginFailure audits a refused password login without letting an
// anonymous client fill the disk: impossible names are not stored, and
// attempts refused by the lockout are aggregated per client.
func (s *Server) recordLoginFailure(r *http.Request, rawName string, err error) {
	if errors.Is(err, auth.ErrBusy) || errors.Is(err, r.Context().Err()) {
		return // not an authentication failure
	}
	name, valid := auth.LoginName(rawName)
	details := map[string]any{"method": "password", "reason": "bad_credentials"}
	if !valid {
		name = ""
		details["reason"] = "invalid_username"
	}
	e := audit.Entry{Actor: name, IP: client(r).IP.String(), Action: "auth.login.failure", Target: name,
		Result: audit.Failure, Details: details}
	var rl *auth.RateLimitError
	if errors.As(err, &rl) {
		details["reason"] = "rate_limited"
		s.audit.RecordThrottled(r.Context(), "login:"+auth.NetKey(e.IP), rateLimitedAuditWindow, e)
		return
	}
	s.audit.RecordAnonymous(r.Context(), e)
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *auth.User, level auth.Level, method string) {
	// Replace any previous session of this browser.
	if p := current(r); p != nil && p.Session != nil {
		_ = s.auth.RevokeSession(r.Context(), p.Session)
	}
	token, se, err := s.auth.CreateLoginSession(r.Context(), u, level, client(r).IP.String(), r.UserAgent())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if level == auth.LevelFull {
		if err := s.auth.UpgradeSession(r.Context(), se); err != nil {
			s.fail(w, r, err)
			return
		}
		_ = s.auth.TouchLogin(r.Context(), u.ID)
		s.recordAs(r, u.Username, "auth.login.success", u.Username, audit.Success, map[string]any{"method": method})
	} else {
		s.recordAs(r, u.Username, "auth.login.password_ok", u.Username, audit.Success, map[string]any{"next": levelState[level]})
	}
	setSessionCookie(w, token)
	s.writeState(w, r, u, se)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	if p.Session != nil {
		_ = s.auth.RevokeSession(r.Context(), p.Session)
		s.record(r, "auth.logout", p.User.Username, audit.Success, nil)
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

type beginResp struct {
	CeremonyID string `json:"ceremonyId"`
	Options    any    `json:"options"`
}

type finishReq struct {
	CeremonyID string          `json:"ceremonyId"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"`
}

func readFinish(r *http.Request) (finishReq, error) {
	var in finishReq
	if err := decode(r, &in); err != nil {
		return in, err
	}
	if in.CeremonyID == "" || len(in.Credential) == 0 {
		return in, errBadRequest
	}
	return in, nil
}

func (s *Server) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	rp, ok := s.rpOrFail(w, r)
	if !ok {
		return
	}
	if err := s.auth.GuardCheck(r.Context(), auth.IPKey(client(r).IP.String())); err != nil {
		s.fail(w, r, err)
		return
	}
	id, opts, err := s.auth.BeginPasskeyLogin(r.Context(), rp, nil, auth.CeremonyLogin, client(r).IP.String())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, beginResp{id, opts})
}

func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	rp, ok := s.rpOrFail(w, r)
	if !ok {
		return
	}
	in, err := readFinish(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ipk := auth.IPKey(client(r).IP.String())
	release, err := s.auth.GuardEnter(r.Context(), ipk)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer release()
	u, err := s.auth.FinishPasskeyLogin(r.Context(), rp, nil, auth.CeremonyLogin, in.CeremonyID, in.Credential)
	// An unknown or expired challenge guesses nothing, and other clients can
	// push one out: not counted.
	if err != nil && !errors.Is(err, auth.ErrCeremony) {
		if gerr := s.auth.GuardFail(r.Context(), ipk); gerr != nil {
			s.fail(w, r, gerr)
			return
		}
		s.audit.RecordAnonymous(r.Context(), audit.Entry{IP: client(r).IP.String(), Action: "auth.login.failure", Result: audit.Failure,
			Details: map[string]any{"method": "passkey"}})
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// A passkey with user verification is already multi-factor.
	s.startSession(w, r, u, auth.LevelFull, "passkey")
}

// ---- second factor ----

func (s *Server) mfaPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	s.passkeyBegin(w, r, auth.CeremonySecondFactor)
}

func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request, kind string) {
	rp, ok := s.rpOrFail(w, r)
	if !ok {
		return
	}
	id, opts, err := s.auth.BeginPasskeyLogin(r.Context(), rp, current(r).User, kind, client(r).IP.String())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, beginResp{id, opts})
}

func (s *Server) mfaPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	s.verifyPasskey(w, r, auth.CeremonySecondFactor, func(p *principal) error {
		return s.completeMFA(w, r, p, "passkey")
	})
}

func (s *Server) verifyPasskey(w http.ResponseWriter, r *http.Request, kind string, then func(*principal) error) {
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
	keys := []string{auth.IPKey(client(r).IP.String()), auth.MFAKey(p.User.Username)}
	if !s.guardedAttempt(w, r, failureAction(kind), map[string]any{"method": "passkey"}, keys, func() error {
		_, err := s.auth.FinishPasskeyLogin(r.Context(), rp, p.User, kind, in.CeremonyID, in.Credential)
		return err
	}) {
		return
	}
	_ = s.auth.GuardReset(r.Context(), keys[1])
	if err := then(p); err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeState(w, r, p.User, p.Session)
}

// guardedAttempt runs a passkey verification of a signed-in user with the
// protection of the login: the attempt goes through the failure counters
// of keys (GuardEnter / GuardFail), and the attempts refused while a key
// is locked are audited once per client and window (RecordThrottled), so a
// flood of bad answers cannot fill the replicated audit log.
func (s *Server) guardedAttempt(w http.ResponseWriter, r *http.Request, action string, details map[string]any,
	keys []string, check func() error) bool {
	p := current(r)
	release, err := s.auth.GuardEnter(r.Context(), keys...)
	if err != nil {
		var rl *auth.RateLimitError
		if errors.As(err, &rl) {
			d := map[string]any{"reason": "rate_limited"}
			for k, v := range details {
				d[k] = v
			}
			s.audit.RecordThrottled(r.Context(), action+":"+keys[0], rateLimitedAuditWindow, audit.Entry{Actor: p.actor(),
				IP: client(r).IP.String(), Action: action, Target: p.User.Username, Result: audit.Failure, Details: d})
		}
		s.fail(w, r, err)
		return false
	}
	defer release()
	if err := check(); err != nil {
		// An unknown or expired challenge guesses nothing: not counted.
		if errors.Is(err, auth.ErrPasskeyRefused) {
			if gerr := s.auth.GuardFail(r.Context(), keys...); gerr != nil {
				s.fail(w, r, gerr)
				return false
			}
			s.record(r, action, p.User.Username, audit.Failure, details)
		}
		s.fail(w, r, err)
		return false
	}
	return true
}

func failureAction(kind string) string {
	if kind == auth.CeremonyStepUp {
		return "auth.stepup.failure"
	}
	return "auth.mfa.failure"
}

// completeMFA ends the login: the pending session is replaced by a new full
// session (new cookie, new CSRF token, returned by the next writeState).
func (s *Server) completeMFA(w http.ResponseWriter, r *http.Request, p *principal, method string) error {
	token, se, err := s.auth.PromoteSession(r.Context(), p.Session, client(r).IP.String(), r.UserAgent())
	if err != nil {
		return err
	}
	s.loggedIn(w, r, p, token, se, method)
	return nil
}

// loggedIn sets the cookie of the promoted session se and records the login.
func (s *Server) loggedIn(w http.ResponseWriter, r *http.Request, p *principal, token string, se *auth.Session, method string) {
	setSessionCookie(w, token)
	p.Session = se
	_ = s.auth.GuardReset(r.Context(), auth.MFAKey(p.User.Username))
	_ = s.auth.TouchLogin(r.Context(), p.User.ID)
	first := "password"
	if se.Via != "" {
		first = "sso"
	}
	s.record(r, "auth.login.success", p.User.Username, audit.Success, map[string]any{"method": first + "+" + method})
}

// codeCheck runs a code verification with brute-force protection: the per-IP
// counter of the password login and a per-account counter of second factor
// codes, which a good password does not clear.
func (s *Server) codeCheck(w http.ResponseWriter, r *http.Request, action string, check func(code string) error) bool {
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return false
	}
	p := current(r)
	keys := []string{auth.IPKey(client(r).IP.String()), auth.MFAKey(p.User.Username)}
	release, err := s.auth.GuardEnter(r.Context(), keys...)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	defer release()
	if err := check(in.Code); err != nil {
		if errors.Is(err, auth.ErrBadCode) {
			if gerr := s.auth.GuardFail(r.Context(), keys...); gerr != nil {
				s.fail(w, r, gerr)
				return false
			}
			s.record(r, action, p.User.Username, audit.Failure, nil)
		}
		s.fail(w, r, err)
		return false
	}
	_ = s.auth.GuardReset(r.Context(), keys[1])
	return true
}

func (s *Server) mfaTOTP(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	if !s.codeCheck(w, r, "auth.mfa.failure", func(c string) error { return s.auth.VerifyTOTP(r.Context(), p.User.ID, c) }) {
		return
	}
	if err := s.completeMFA(w, r, p, "totp"); err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeState(w, r, p.User, p.Session)
}

func (s *Server) mfaRecovery(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	// A recovery code replaces a factor the policy accepts, never one it
	// no longer accepts (that account goes through the forced setup).
	m, err := s.auth.MFA(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.auth.Security().FactorUsable(m) {
		_ = s.auth.RevokeSession(r.Context(), p.Session)
		clearSessionCookie(w)
		problem(w, http.StatusUnauthorized, TUnauthenticated, "La politique de sécurité a changé : reconnectez-vous.")
		return
	}
	// The code is spent only if the session is promoted (same transaction).
	var token string
	var se *auth.Session
	if !s.codeCheck(w, r, "auth.mfa.failure", func(c string) (err error) {
		token, se, err = s.auth.PromoteSessionWithRecovery(r.Context(), p.Session, c, client(r).IP.String(), r.UserAgent())
		return err
	}) {
		return
	}
	s.record(r, "auth.recovery_code.used", p.User.Username, audit.Success, nil)
	s.loggedIn(w, r, p, token, se, "recovery")
	s.writeState(w, r, p.User, p.Session)
}

// ---- step-up ----

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) bool {
	if current(r).Session == nil {
		problem(w, http.StatusForbidden, TForbidden, "Action impossible avec un jeton d'API.")
		return false
	}
	return true
}

func (s *Server) stepUpPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if s.requireSession(w, r) {
		s.passkeyBegin(w, r, auth.CeremonyStepUp)
	}
}

func (s *Server) stepUpPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	s.verifyPasskey(w, r, auth.CeremonyStepUp, func(p *principal) error {
		s.record(r, "auth.stepup.success", p.User.Username, audit.Success, map[string]any{"method": "passkey"})
		return s.auth.Elevate(r.Context(), p.Session)
	})
}

func (s *Server) stepUpTOTP(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	p := current(r)
	m, err := s.auth.MFA(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	verify := s.auth.VerifyTOTP
	if p.Session.Level == auth.LevelMFASetup || !s.auth.CanStepUp(m) {
		// Passkey-only policy and no passkey: the TOTP no longer logs in,
		// but proves the identity (rather than the password) before a
		// passkey replaces it. In the forced setup the elevation only opens
		// the passkey enrollment (other step-up routes need a full session).
		verify = s.auth.VerifyTOTPProof
	}
	if !s.codeCheck(w, r, "auth.stepup.failure", func(c string) error { return verify(r.Context(), p.User.ID, c) }) {
		return
	}
	if err := s.auth.Elevate(r.Context(), p.Session); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "auth.stepup.success", p.User.Username, audit.Success, map[string]any{"method": "totp"})
	s.writeState(w, r, p.User, p.Session)
}

// stepUpPassword re-verifies an account that has no second factor with its
// password (before it adds a factor or a token from a session that is no
// longer fresh). Accounts with a factor must use it, even a TOTP that the
// policy no longer accepts (proof before a passkey replaces it).
func (s *Server) stepUpPassword(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	p := current(r)
	m, err := s.auth.MFA(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.auth.CanStepUp(m) {
		problem(w, http.StatusForbidden, TForbidden, "Confirmez votre identité avec votre passkey ou un code TOTP.")
		return
	}
	if m.Enabled() {
		problem(w, http.StatusForbidden, TForbidden, "Confirmez votre identité avec un code de votre application TOTP.")
		return
	}
	if password, _, err := s.auth.StepUpMethods(r.Context(), p.User, m); err != nil {
		s.fail(w, r, err)
		return
	} else if !password {
		problem(w, http.StatusForbidden, TForbidden, "Confirmez votre identité en vous reconnectant chez votre fournisseur d'identité.")
		return
	}
	if _, err := s.auth.Authenticate(r.Context(), p.User.Username, in.Password, client(r).IP.String()); err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			s.record(r, "auth.stepup.failure", p.User.Username, audit.Failure, map[string]any{"method": "password"})
			// Not a 401: the session itself is fine.
			s.fail(w, r, auth.ErrValidation{"password": "mot de passe incorrect"})
			return
		}
		s.fail(w, r, err)
		return
	}
	if err := s.auth.Elevate(r.Context(), p.Session); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "auth.stepup.success", p.User.Username, audit.Success, map[string]any{"method": "password"})
	s.writeState(w, r, p.User, p.Session)
}
