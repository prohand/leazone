package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/store"
)

/*
Single sign-on (OpenID Connect). The interface asks for the address of the
provider (POST, protected like every other request) and opens it; the
provider sends the browser back to GET /auth/sso/callback, which answers with
a redirect to a page of the interface: the requested page, or the login page
with ?sso=<error code>.

That last request comes from another site: the SameSite=Strict session cookie
is not sent. The short-lived cookie below (SameSite=Lax) ties it to the
browser that started the login, and nothing else is trusted.
*/

// SSOCookie binds a login under way to the browser that started it.
const SSOCookie = "__Host-leazone_sso"

const ssoCallbackPath = "/auth/sso/callback"

func setSSOCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: SSOCookie, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func (s *Server) registerSSORoutes() {
	self, adm := auth.PermSelf, auth.PermAdmin
	s.handle("POST /auth/sso/begin", pub, s.ssoBegin)
	s.handle("GET "+ssoCallbackPath, pub, s.ssoCallback)
	s.handle("POST /auth/step-up/sso", need(self), s.ssoStepUpBegin)
	s.handle("POST /me/sso", needStepUp(self), s.ssoLinkBegin)
	s.handle("DELETE /me/sso", needStepUp(self), s.ssoUnlinkOwn)
	s.handle("DELETE /users/{id}/sso", needStepUp(adm), s.ssoUnlinkUser)
	s.handle("GET /settings/sso", need(adm), s.getSSO)
	s.handle("PUT /settings/sso", needStepUp(adm), s.putSSO)
	s.handle("DELETE /settings/sso/refused/{id}", needStepUp(adm), s.deleteSSORefusal)
	s.handle("POST /settings/sso/test", needStepUp(adm), s.testSSO)
}

// authPages are the pages of the login: never a page to come back to.
var authPages = []string{"/login", "/login/mfa", "/setup-mfa", "/setup", "/sso-done"}

// safeNext only allows internal pages as redirect targets, with the rules of
// web/src/lib/safe-next.ts (keep both in step).
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || len(next) > 2000 ||
		strings.ContainsFunc(next, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	p := path.Clean(u.Path)
	if slices.Contains(authPages, p) || strings.HasPrefix(p, "//") || p == "/api" || strings.HasPrefix(p, "/api/") {
		return "/"
	}
	return next
}

// ssoRedirectURI is the address registered at the provider ("" without a
// public address).
func (s *Server) ssoRedirectURI() string {
	if pub := s.cfg.Public(); strings.HasPrefix(pub, "https://") {
		return pub + "/api/v1" + ssoCallbackPath
	}
	return ""
}

// ssoReason tells why a login at the provider cannot start from this address
// ("" = it can). The provider only sends back to the public address, where
// the cookie set here must be sent.
func (s *Server) ssoReason(r *http.Request) string {
	pub := s.cfg.Public()
	if s.ssoRedirectURI() == "" {
		return "L'adresse publique de l'interface n'est pas configurée."
	}
	if u, err := url.Parse(pub); err != nil || hostOnly(u.Host) != client(r).Host {
		return "Ouvrez l'interface à son adresse publique : " + pub
	}
	return ""
}

type ssoBeginResp struct {
	URL string `json:"url"`
}

// startSSO answers with the address of the provider and sets the cookie.
func (s *Server) startSSO(w http.ResponseWriter, r *http.Request, p auth.SSOPending) {
	if reason := s.ssoReason(r); reason != "" {
		problem(w, http.StatusConflict, TConflict, reason)
		return
	}
	ip := client(r).IP.String()
	if err := s.auth.GuardCheck(r.Context(), auth.IPKey(ip)); err != nil {
		s.fail(w, r, err)
		return
	}
	p.RedirectURI = s.ssoRedirectURI()
	if c := current(r); c != nil && c.Session != nil {
		p.SessionHash = c.Session.IDHash
	}
	addr, browser, err := s.auth.BeginSSO(r.Context(), p, ip)
	var serr *auth.SSOError
	if errors.As(err, &serr) {
		s.log.Warn("sso: login not started", "code", serr.Code, "err", serr.Detail)
		if serr.Code == auth.SSOOff {
			problem(w, http.StatusConflict, TConflict, "La connexion par le fournisseur d'identité est désactivée.")
		} else {
			problem(w, http.StatusBadGateway, TUpstream, "Le fournisseur d'identité ne répond pas correctement. Réessayez, ou utilisez votre mot de passe.")
		}
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setSSOCookie(w, browser, int(auth.SSOTimeout.Seconds()))
	writeJSON(w, http.StatusOK, ssoBeginResp{URL: addr})
}

func (s *Server) ssoBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Next string `json:"next"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	s.startSSO(w, r, auth.SSOPending{Purpose: auth.SSOLogin, Next: safeNext(in.Next)})
}

// ssoStepUpBegin starts a new login at the provider, for an account without
// a usable local factor (the others use it).
func (s *Server) ssoStepUpBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	var in struct {
		Next string `json:"next"` // "" = opened in its own window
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
	_, sso, err := s.auth.StepUpMethods(r.Context(), p.User, m)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !sso {
		problem(w, http.StatusForbidden, TForbidden, "Confirmez votre identité avec votre passkey, un code TOTP ou votre mot de passe.")
		return
	}
	next := ""
	if in.Next != "" {
		next = safeNext(in.Next)
	}
	s.startSSO(w, r, auth.SSOPending{Purpose: auth.SSOStepUp, UserID: p.User.ID, Next: next})
}

func (s *Server) ssoLinkBegin(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	l, err := s.auth.SSOLink(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if l != nil {
		problem(w, http.StatusConflict, TConflict, auth.ErrSSOAlreadyLinked.Error())
		return
	}
	s.startSSO(w, r, auth.SSOPending{Purpose: auth.SSOLinkup, UserID: p.User.ID})
}

func (s *Server) ssoUnlinkOwn(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	s.ssoUnlink(w, r, p.User, true, p.Session.PublicID)
}

func (s *Server) ssoUnlinkUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.auth.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// An admin who names their own account gets the same protection.
	p := current(r)
	own, except := u.ID == p.User.ID, ""
	if own {
		except = p.Session.PublicID
	}
	s.ssoUnlink(w, r, u, own, except)
}

func (s *Server) ssoUnlink(w http.ResponseWriter, r *http.Request, u *auth.User, own bool, except string) {
	err := s.auth.UnlinkSSO(r.Context(), u.ID, own, except)
	if errors.Is(err, auth.ErrSSOLastAccess) || errors.Is(err, auth.ErrSSOLastFactor) {
		problem(w, http.StatusConflict, TConflict, err.Error())
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "sso.unlink", u.Username, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- answer of the provider ----

// ssoCallback finishes a login, a link or a step-up.
func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Only the provider's redirect of a whole page: not an image or a frame
	// of another site, which could otherwise lock the visitor out.
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" && m != "navigate" {
		problem(w, http.StatusForbidden, TForbidden, "")
		return
	}
	q := r.URL.Query()
	ip := client(r).IP.String()
	browser := ""
	if c, err := r.Cookie(SSOCookie); err == nil {
		browser = c.Value
	}
	setSSOCookie(w, "", -1)

	release, err := s.auth.GuardEnter(r.Context(), auth.IPKey(ip))
	if err != nil {
		s.ssoFailed(w, r, nil, "", browser, err)
		return
	}
	defer release()
	p, serr := s.auth.TakeSSO(q.Get("state"), browser)
	if serr != nil {
		s.ssoFailed(w, r, nil, "", browser, serr)
		return
	}
	if e := q.Get("error"); e != "" {
		serr := &auth.SSOError{Code: auth.SSOProvider, Detail: auth.SanitizeName(strings.ToValidUTF8(e, ""), 60)}
		if e == "access_denied" {
			serr.Code = auth.SSOCancelled
		}
		s.ssoFailed(w, r, p, "", browser, serr)
		return
	}
	id, err := s.auth.FinishSSO(r.Context(), p, q.Get("code"), q.Get("iss"))
	if err != nil {
		s.ssoFailed(w, r, p, "", browser, err)
		return
	}
	name := id.Label
	switch p.Purpose {
	case auth.SSOLogin:
		name, err = s.ssoLogin(w, r, p, id)
	case auth.SSOLinkup:
		name, err = s.ssoLink(r, p, id)
	case auth.SSOStepUp:
		name, err = s.ssoStepUp(r, p, id)
	}
	if err != nil {
		s.ssoFailed(w, r, p, name, browser, err)
		return
	}
	http.Redirect(w, r, ssoTarget(p, "ok"), http.StatusSeeOther)
}

// ssoTarget is the page that shows the outcome.
func ssoTarget(p *auth.SSOPending, code string) string {
	q := url.Values{"sso": {code}}
	switch {
	case p == nil || p.Purpose == auth.SSOLogin:
		if p != nil && code == "ok" {
			return p.Next
		}
		if p != nil && p.Next != "/" {
			q.Set("next", p.Next)
		}
		return "/login?" + q.Encode()
	case p.Purpose == auth.SSOLinkup:
		return "/account?" + q.Encode()
	}
	if p.Next != "" {
		q.Set("next", p.Next)
	}
	return "/sso-done?" + q.Encode()
}

// ssoFailed records a refused attempt and shows its page. name is the local
// account when known, else what the provider calls the user.
func (s *Server) ssoFailed(w http.ResponseWriter, r *http.Request, p *auth.SSOPending, name, browser string, err error) {
	var serr *auth.SSOError
	var rl *auth.RateLimitError
	var np cluster.NotPrimaryError
	var frozen cluster.FrozenError
	switch {
	case errors.As(err, &serr):
	case errors.As(err, &rl):
		serr = &auth.SSOError{Code: auth.SSORateLimited}
	case errors.As(err, &np), errors.As(err, &frozen):
		serr = &auth.SSOError{Code: auth.SSONotPrimary}
	case errors.Is(err, auth.ErrSSOLinkedElsewhere):
		serr = &auth.SSOError{Code: auth.SSOLinkedElsewhere}
	case errors.Is(err, auth.ErrSSOAlreadyLinked):
		serr = &auth.SSOError{Code: auth.SSOAlreadyLinked}
	default:
		s.log.Error("sso: login failed", "err", err)
		serr = &auth.SSOError{Code: auth.SSOInternal}
	}
	e := audit.Entry{Actor: name, IP: client(r).IP.String(), Action: "auth.login.failure", Target: name, Result: audit.Failure,
		Details: map[string]any{"method": "sso", "reason": serr.Code}}
	if serr.Detail != "" {
		e.Details["detail"] = serr.Detail
	}
	if p != nil {
		switch p.Purpose {
		case auth.SSOLinkup:
			e.Action = "sso.link"
		case auth.SSOStepUp:
			e.Action = "auth.stepup.failure"
		}
	}
	if p == nil || (p.Purpose == auth.SSOLogin && name == "") {
		// Anybody can send this request, or start a login and give it up:
		// written once per client and window.
		s.audit.RecordThrottled(r.Context(), "sso:"+serr.Code+":"+auth.NetKey(e.IP), rateLimitedAuditWindow, e)
	} else {
		s.audit.Record(r.Context(), e)
	}
	// Without its cookie the request may have been sent by a page of another
	// site: not counted, or that page could lock its visitor out. Neither are
	// a login given up, one that expired (it guesses nothing) and a failure of
	// ours or of the provider.
	switch serr.Code {
	case auth.SSOCancelled, auth.SSOExpired, auth.SSORateLimited, auth.SSOUnreachable, auth.SSOOff, auth.SSONotPrimary, auth.SSOInternal:
	default:
		if browser != "" {
			_ = s.auth.GuardFail(r.Context(), auth.IPKey(e.IP))
		}
	}
	http.Redirect(w, r, ssoTarget(p, serr.Public()), http.StatusSeeOther)
}

// configWrite runs a config change made while answering a GET (clusterWrite
// does it for the other requests): on the primary only.
func (s *Server) configWrite(ctx context.Context, fn func() error) error {
	if s.cluster == nil {
		return fn()
	}
	done, err := s.cluster.BeginWrite()
	if err != nil {
		return err
	}
	err = func() error { defer done(); return fn() }()
	if err == nil {
		s.cluster.AfterWrite(context.WithoutCancel(ctx))
	}
	return err
}

// ssoLogin opens the session of the account linked to the identity, created
// first when the settings allow it.
func (s *Server) ssoLogin(w http.ResponseWriter, r *http.Request, p *auth.SSOPending, id *auth.SSOIdentity) (string, error) {
	ctx := r.Context()
	st, err := s.auth.SSO(ctx)
	if err != nil {
		return id.Label, err
	}
	role := st.RoleFor(id.Groups)
	u, err := s.auth.UserBySSO(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if !st.AutoCreate {
			return id.Label, &auth.SSOError{Code: auth.SSONotLinked}
		}
		if id.Overage {
			return id.Label, &auth.SSOError{Code: auth.SSOGroupsOverage}
		}
		if role == "" {
			return id.Label, &auth.SSOError{Code: auth.SSONoAccess}
		}
		// Each creation counts as a failure of the identity. A refusal is
		// saved too: a config change.
		key := auth.SSOIdentityKey(id)
		release, err := s.auth.GuardEnter(ctx, key)
		if err != nil {
			return id.Label, err
		}
		defer release()
		if err := s.auth.GuardFail(ctx, key); err != nil {
			return id.Label, err
		}
		var refused *auth.SSOError
		if err := s.configWrite(ctx, func() (err error) {
			if u, err = s.auth.CreateSSOUser(ctx, id, role); errors.As(err, &refused) {
				return nil
			}
			return err
		}); err != nil {
			return id.Label, err
		}
		if refused != nil {
			return id.Label, refused
		}
		s.recordAs(r, u.Username, "user.create", u.Username, audit.Success, map[string]any{"role": u.Role, "method": "sso", "identity": id.Label})
	case err != nil:
		return id.Label, err
	case u.Disabled:
		return u.Username, &auth.SSOError{Code: auth.SSODisabled}
	case st.SyncRole:
		if u, err = s.ssoRole(r, u, id, role); err != nil {
			return u.Username, err
		}
	}
	m, err := s.auth.MFA(ctx, u.ID)
	if err != nil {
		return u.Username, err
	}
	level := s.auth.SSOLoginLevel(u, m, id)
	token, se, err := s.auth.CreateSSOSession(ctx, u.ID, level, id, client(r).IP.String(), r.UserAgent())
	if err != nil {
		return u.Username, err
	}
	if p.SessionHash != "" { // the session this browser had before
		_ = s.auth.RevokeSession(ctx, &auth.Session{IDHash: p.SessionHash})
	}
	if level == auth.LevelFull {
		_ = s.auth.TouchLogin(ctx, u.ID)
		s.recordAs(r, u.Username, "auth.login.success", u.Username, audit.Success, map[string]any{"method": se.Via, "identity": id.Label})
	} else {
		s.recordAs(r, u.Username, "auth.login.sso_ok", u.Username, audit.Success, map[string]any{"next": levelState[level], "identity": id.Label})
	}
	setSessionCookie(w, token)
	return u.Username, nil
}

// ssoRole gives the account the role of its groups. The last administrator
// keeps theirs. u is returned in every case.
func (s *Server) ssoRole(r *http.Request, u *auth.User, id *auth.SSOIdentity, role auth.Role) (*auth.User, error) {
	if id.Overage {
		return u, &auth.SSOError{Code: auth.SSOGroupsOverage}
	}
	if role == "" {
		// The role stays as it is; an account that only has the provider to
		// log in loses its open sessions too.
		if !u.HasPassword() {
			_ = s.auth.RevokeUserSessions(r.Context(), u.ID, "")
		}
		return u, &auth.SSOError{Code: auth.SSONoAccess}
	}
	if role == u.Role {
		return u, nil
	}
	var nu *auth.User
	err := s.configWrite(r.Context(), func() (err error) {
		nu, err = s.auth.UpdateUser(r.Context(), u.ID, &role, nil)
		return err
	})
	if errors.Is(err, auth.ErrLastAdmin) {
		s.recordAs(r, u.Username, "user.update", u.Username, audit.Failure, map[string]any{"role": role, "method": "sso", "reason": "last_admin"})
		return u, nil
	}
	if err != nil {
		return u, err
	}
	s.recordAs(r, u.Username, "user.update", u.Username, audit.Success, map[string]any{"role": role, "before": u.Role, "method": "sso"})
	return nu, nil
}

// ssoCaller returns the signed-in user who started a link or a step-up. The
// cookie of the session is not sent here: its hash was remembered.
func (s *Server) ssoCaller(ctx context.Context, p *auth.SSOPending) (*auth.User, *auth.Session, error) {
	se, err := s.auth.SessionByHash(ctx, p.SessionHash)
	if errors.Is(err, auth.ErrNoSession) || (err == nil && se.UserID != p.UserID) {
		return nil, nil, &auth.SSOError{Code: auth.SSOSessionEnded}
	}
	if err != nil {
		return nil, nil, err
	}
	u, err := s.auth.GetUser(ctx, p.UserID)
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled {
		return nil, nil, &auth.SSOError{Code: auth.SSODisabled}
	}
	return u, se, nil
}

func (s *Server) ssoLink(r *http.Request, p *auth.SSOPending, id *auth.SSOIdentity) (string, error) {
	u, _, err := s.ssoCaller(r.Context(), p)
	if err != nil {
		return id.Label, err
	}
	if err := s.configWrite(r.Context(), func() error { return s.auth.LinkSSO(r.Context(), u.ID, id) }); err != nil {
		return u.Username, err
	}
	s.recordAs(r, u.Username, "sso.link", u.Username, audit.Success, map[string]any{"identity": id.Label})
	return u.Username, nil
}

// ssoStepUp marks the session as re-verified: the same identity, which has
// just logged in again, with the second factor when the policy requires it.
func (s *Server) ssoStepUp(r *http.Request, p *auth.SSOPending, id *auth.SSOIdentity) (string, error) {
	u, se, err := s.ssoCaller(r.Context(), p)
	if err != nil {
		return id.Label, err
	}
	l, err := s.auth.SSOLink(r.Context(), u.ID)
	if err != nil {
		return u.Username, err
	}
	m, err := s.auth.MFA(r.Context(), u.ID)
	if err != nil {
		return u.Username, err
	}
	switch _, sso, err := s.auth.StepUpMethods(r.Context(), u, m); {
	case err != nil:
		return u.Username, err
	case l == nil || l.Issuer != id.Issuer || l.Subject != id.Subject:
		return u.Username, &auth.SSOError{Code: auth.SSOWrongAccount, Detail: id.Label}
	case !sso: // a factor was added meanwhile, or the provider is no longer trusted
		return u.Username, &auth.SSOError{Code: auth.SSOOff}
	case !id.Fresh:
		return u.Username, &auth.SSOError{Code: auth.SSONotFresh}
	case s.auth.Security().MFARequired(u.Role) && !id.MFA:
		return u.Username, &auth.SSOError{Code: auth.SSONoMFA}
	}
	if err := s.auth.Elevate(r.Context(), se); err != nil {
		return u.Username, err
	}
	s.recordAs(r, u.Username, "auth.stepup.success", u.Username, audit.Success, map[string]any{"method": "sso"})
	return u.Username, nil
}

// ---- settings ----

type ssoView struct {
	auth.SSOSettings
	// Secret hides the sealed secret of SSOSettings.
	Secret       *struct{} `json:"secretSealed,omitempty"`
	SecretSaved  bool      `json:"secretSaved"`
	RedirectURI  string    `json:"redirectUri"` // "" without a public address
	LinkedUsers  int       `json:"linkedUsers"`
	PublicClient bool      `json:"publicClient"`
	// Refused: identities that get no account by themselves.
	Refused []auth.SSORefusal `json:"refused"`
}

func (s *Server) ssoView(r *http.Request) (ssoView, error) {
	st, err := s.auth.SSO(r.Context())
	if err != nil {
		return ssoView{}, err
	}
	links, err := s.auth.SSOLinks(r.Context())
	if err != nil {
		return ssoView{}, err
	}
	refused, err := s.auth.SSORefusals(r.Context())
	if err != nil {
		return ssoView{}, err
	}
	return ssoView{Refused: refused, SSOSettings: st, SecretSaved: st.Secret != "", RedirectURI: s.ssoRedirectURI(), LinkedUsers: len(links),
		PublicClient: st.Issuer != "" && st.Secret == ""}, nil
}

func (s *Server) getSSO(w http.ResponseWriter, r *http.Request) {
	v, err := s.ssoView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// deleteSSORefusal lets an identity ask for an account again.
func (s *Server) deleteSSORefusal(w http.ResponseWriter, r *http.Request) {
	ref, err := s.auth.DeleteSSORefusal(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "sso.allow", ref.Label, audit.Success, map[string]any{"reason": ref.Reason, "username": ref.Username})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) putSSO(w http.ResponseWriter, r *http.Request) {
	var in auth.SSOInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	before, after, err := s.auth.SetSSO(r.Context(), in, s.cfg.Public(), current(r).Session.PublicID)
	saved := errors.As(err, new(auth.SavedError))
	if err != nil && !saved {
		s.fail(w, r, err)
		return
	}
	// Never the secret, even sealed: only whether it changed. The same for the
	// certificates, which are long.
	details := map[string]any{"secretChanged": before.Secret != after.Secret, "caChanged": before.CAPEM != after.CAPEM}
	for k, st := range map[string]auth.SSOSettings{"before": before, "after": after} {
		st.Secret, st.CAPEM = "", ""
		details[k] = st
	}
	if saved {
		details["error"] = err.Error()
		s.record(r, "settings.update", "sso", audit.Failure, details)
		s.fail(w, r, err)
		return
	}
	s.record(r, "settings.update", "sso", audit.Success, details)
	v, err := s.ssoView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) testSSO(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Issuer string `json:"issuer"`
		CAPEM  string `json:"caPem"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	t, err := s.auth.TestSSO(r.Context(), in.Issuer, in.CAPEM)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}
