package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/store"
)

// SessionCookie is the session cookie name. The __Host- prefix forces
// Secure, Path=/ and no Domain attribute in the browser.
const SessionCookie = "__Host-leazone_session"

// principal is the authenticated caller.
type principal struct {
	User    *auth.User
	Session *auth.Session  // nil for API tokens
	Token   *auth.APIToken // nil for browser sessions
}

func (p *principal) scope() string {
	if p.Token != nil {
		return p.Token.Scope
	}
	return ""
}

func (p *principal) actor() string {
	if p == nil || p.User == nil {
		return ""
	}
	if p.Token != nil {
		return p.User.Username + " (jeton " + p.Token.Name + ")"
	}
	return p.User.Username
}

func current(r *http.Request) *principal {
	p, _ := r.Context().Value(keyPrincipal).(*principal)
	return p
}

// access describes who may call a route.
type access struct {
	public bool            // no authentication at all
	levels []auth.Level    // accepted session levels (default: full only)
	perm   auth.Permission // required permission (ignored when public)
	stepUp bool            // requires a recent passkey/TOTP re-verification
	// stepUpMFA requires a recent re-verification to add a factor or a
	// token: a stolen session must not become lasting access (see
	// enrollStepUp for the method asked).
	stepUpMFA bool
	local     bool // set by handle(): does not change replicated config
	// zone tells how a token limited to some DNS zones may use the route
	// (zoneNone: refused).
	zone zoneRule
}

// zoneRule is the use of a route by a token limited to some DNS zones.
type zoneRule int

const (
	zoneNone  zoneRule = iota // refused to such a token
	zoneParam                 // the zone is the {id} of the path: it must be one of the token's
	zoneList                  // a list the handler filters (see allowedZones)
)

// inZone marks a route usable by a zone-limited token.
func (a access) inZone(z zoneRule) access {
	a.zone = z
	return a
}

var (
	pub       = access{public: true}
	anyLevel  = access{levels: []auth.Level{auth.LevelMFAPending, auth.LevelMFASetup, auth.LevelFull}, perm: auth.PermSelf}
	mfaStep   = access{levels: []auth.Level{auth.LevelMFAPending}, perm: auth.PermSelf}
	enrolling = access{levels: []auth.Level{auth.LevelMFASetup, auth.LevelFull}, perm: auth.PermSelf}
	// enrollingStepUp starts the enrollment of a new second factor.
	enrollingStepUp = access{levels: enrolling.levels, perm: auth.PermSelf, stepUpMFA: true}
)

func need(p auth.Permission) access       { return access{perm: p} }
func needStepUp(p auth.Permission) access { return access{perm: p, stepUp: true} }

// handle registers an API route ("POST /auth/login") with its access rule.
func (s *Server) handle(pattern string, a access, h http.HandlerFunc) {
	method, path, _ := strings.Cut(pattern, " ")
	s.routes = append(s.routes, Route{Method: method, Path: path})
	a.local = localRoute(method, path)
	s.mux.Handle(method+" /api/v1"+path, s.guard(a, h))
}

// localRoute lists the state-changing routes that do not change the
// replicated configuration: they work on every node of a cluster (login,
// MFA checks, tests, cache, lease release, Wake-on-LAN, cluster operations).
func localRoute(method, path string) bool {
	switch {
	case method == http.MethodGet || method == http.MethodHead:
		return true
	case strings.HasPrefix(path, "/auth/"):
		return true
	case path == "/dns/lookup", path == "/dns/forwarders/test", path == "/dns/forwarders/{id}/test", path == "/dns/cache/flush",
		path == "/dns/secondary-zones/{id}/refresh",
		path == "/blocking/refresh", path == "/blocking/check", path == "/logs/purge", path == "/backup",
		path == "/settings/notifications/test", path == "/settings/sso/test", path == "/backup/destinations/test",
		path == "/dhcp/wake", path == "/system/update/check":
		return true
	case method == http.MethodDelete && (path == "/me/sessions/{id}" || path == "/access/sessions/{id}" || path == "/dhcp/leases/{scope}/{ip}" ||
		path == "/dhcp/v6/leases/{scope}/{ip}"):
		return true
	case strings.HasPrefix(path, "/cluster/") && path != "/cluster/settings":
		return true
	case strings.HasPrefix(path, "/setup/"), path == "/settings/node", path == "/system/restart":
		// First start (no account yet), settings and restart of this node only.
		return true
	}
	return false
}

// guard authenticates the caller and enforces level, permission, CSRF and step-up.
func (s *Server) guard(a access, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unsafe := r.Method != http.MethodGet && r.Method != http.MethodHead
		if unsafe && !s.originOK(r) {
			originRefused(w)
			return
		}
		p, err := s.authenticate(r)
		if err != nil && !errors.Is(err, auth.ErrNoSession) {
			s.fail(w, r, err)
			return
		}
		if p != nil {
			r = r.WithContext(context.WithValue(auth.WithSession(r.Context(), p.Session), keyPrincipal, p))
		}
		if a.public {
			h(w, r)
			return
		}
		if p == nil {
			problem(w, http.StatusUnauthorized, TUnauthenticated, "Connectez-vous.")
			return
		}
		if p.Session != nil {
			if unsafe && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(p.Session.CSRF)) != 1 {
				problem(w, http.StatusForbidden, TCSRF, "Jeton CSRF manquant ou invalide. Rechargez la page.")
				return
			}
			levels := a.levels
			if levels == nil {
				levels = []auth.Level{auth.LevelFull}
			}
			if !containsLevel(levels, p.Session.Level) {
				problem(w, http.StatusForbidden, TMFARequired, "Terminez la connexion (second facteur).")
				return
			}
		} else if a.levels != nil && !containsLevel(a.levels, auth.LevelFull) {
			problem(w, http.StatusForbidden, TForbidden, "Action impossible avec un jeton d'API.")
			return
		}
		if !auth.Allowed(p.User.Role, p.scope(), a.perm, unsafe) {
			problem(w, http.StatusForbidden, TForbidden, "Votre rôle ne permet pas cette action.")
			return
		}
		if !zoneAllowed(a, p, r) {
			problem(w, http.StatusForbidden, TForbidden, "Ce jeton est limité aux enregistrements de certaines zones DNS.")
			return
		}
		if a.stepUp && !s.elevated(w, p) {
			return
		}
		if a.stepUpMFA && p.Session != nil && !s.auth.Elevated(p.Session) {
			detail, err := s.enrollStepUp(r, p)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			if detail != "" {
				problem(w, http.StatusForbidden, TStepUp, detail)
				return
			}
		}
		if unsafe && s.tooFast(w, r, a, p) {
			return
		}
		run := h
		if unsafe {
			run = s.tracked(h)
		}
		if unsafe && !a.local && s.cluster != nil {
			s.clusterWrite(w, r, run)
			return
		}
		run(w, r)
	})
}

// enrollStepUp tells which re-verification adding a factor or a token needs
// from a session that is not elevated ("" = none). A stolen session must
// not be turned into lasting access:
//   - full session, user with a usable factor: passkey or TOTP;
//   - full session, user whose only factor is a TOTP that the policy no
//     longer accepts: a TOTP code (proof of the factor, not the password);
//   - full session, user without any factor: the password (the session is
//     no longer fresh: a login elevates it for StepUpWindow), or a new
//     login at the SSO provider (see auth.StepUpMethods);
//   - forced setup (a password typed less than 10 minutes ago): nothing,
//     unless the user has a TOTP that the policy no longer accepts. The
//     password alone must not replace it by a passkey: a TOTP code first.
//
// A forced setup is refused (forbidden) once the account has a usable
// factor (enrolled from another session) and, after a password, when the
// SSO provider already stands for the second factor of the account.
func (s *Server) enrollStepUp(r *http.Request, p *principal) (string, error) {
	m, err := s.auth.MFA(r.Context(), p.User.ID)
	if err != nil {
		return "", err
	}
	switch {
	case p.Session.Level == auth.LevelMFASetup:
		if s.auth.CanStepUp(m) {
			return "", forbidden("Ce compte a maintenant un second facteur : reconnectez-vous.")
		}
		if err := s.ssoSecondFactor(r.Context(), p.User, p.Session.Via); err != nil {
			return "", err
		}
		if m.TOTPEnabled {
			return "Confirmez votre identité avec un code de votre application TOTP avant d'ajouter une passkey.", nil
		}
		return "", nil
	case s.auth.CanStepUp(m):
		return "Confirmez votre identité avec une passkey ou un code TOTP.", nil
	case m.TOTPEnabled:
		return "Confirmez votre identité avec un code de votre application TOTP.", nil
	}
	if password, _, err := s.auth.StepUpMethods(r.Context(), p.User, m); err != nil || password {
		return "Confirmez votre identité avec votre mot de passe.", err
	}
	return "Confirmez votre identité en vous reconnectant chez votre fournisseur d'identité.", nil
}

// Changes of one user: each one is kept in the audit log for months, and
// copied to the other node. The routes open to every role (own account) are
// limited more: nothing there needs a script.
const (
	userRate, userBurst = 10, 500
	selfRate, selfBurst = 0.2, 100
	// A day of changes of one user: far more than any import record by record,
	// but at the rate above a script would push the older entries out of the
	// audit log in a day.
	dayBurst = 50_000
	dayRate  = float64(dayBurst) / 86400
)

// tooFast refuses a change over the limits of its user.
func (s *Server) tooFast(w http.ResponseWriter, r *http.Request, a access, p *principal) bool {
	l := s.perUser
	if a.perm == auth.PermSelf {
		l = s.selfUser
	}
	if strings.HasSuffix(r.URL.Path, "/auth/logout") || l.Allow(p.User.ID) && s.dayUser.Allow(p.User.ID) {
		return false
	}
	writeProblem(w, Problem{Type: TRateLimited, Status: http.StatusTooManyRequests,
		Detail: "Trop de modifications à la suite, réessayez dans quelques secondes.", RetryAfter: 5})
	return true
}

func forbidden(msg string) error { return clientError{http.StatusForbidden, TForbidden, msg} }

// ssoSecondFactor refuses a forced setup opened with the password alone (via
// "") on an account whose second factor is the SSO provider: whoever knows
// the password would get in with a factor of their own.
func (s *Server) ssoSecondFactor(ctx context.Context, u *auth.User, via string) error {
	if via != "" {
		return nil
	}
	trusted, err := s.auth.SSOTrusted(ctx, u.ID)
	if err == nil && trusted {
		err = forbidden("Le fournisseur d'identité assure la double authentification de ce compte : connectez-vous avec lui. " +
			"S'il est en panne, réinitialisez la MFA du compte (docker exec -it leazone /leazone admin reset-mfa " + u.Username + ").")
	}
	return err
}

// zoneAllowed enforces the zone limit of an API token: only the routes
// marked inZone, and for the records of one zone, only the token's zones.
// Every other caller passes.
func zoneAllowed(a access, p *principal, r *http.Request) bool {
	if p.Token == nil || p.Token.Zones == nil {
		return true
	}
	switch a.zone {
	case zoneParam:
		return slices.Contains(p.Token.Zones, r.PathValue("id"))
	case zoneList:
		return true
	}
	return false
}

// allowedZones returns the zones the caller is limited to (ok = false: not
// limited). Handlers of zoneList routes filter their answer with it.
func allowedZones(r *http.Request) (map[string]bool, bool) {
	p := current(r)
	if p == nil || p.Token == nil || p.Token.Zones == nil {
		return nil, false
	}
	m := make(map[string]bool, len(p.Token.Zones))
	for _, id := range p.Token.Zones {
		m[id] = true
	}
	return m, true
}

// recordAllowed enforces the limit of an API token to some records.
func recordAllowed(r *http.Request, name, typ string) error {
	if p := current(r); p != nil && p.Token != nil && !p.Token.AllowsRecord(name, typ) {
		return forbidden("Ce jeton ne permet pas de modifier un enregistrement de ce nom ou de ce type.")
	}
	return nil
}

func containsLevel(ls []auth.Level, l auth.Level) bool {
	for _, x := range ls {
		if x == l {
			return true
		}
	}
	return false
}

// authenticate resolves a bearer token or the session cookie. Another
// authorization scheme (Basic credentials of a reverse proxy) is not ours:
// it is ignored. The scheme name is case-insensitive (RFC 9110).
func (s *Server) authenticate(r *http.Request) (*principal, error) {
	if scheme, tok, _ := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " "); strings.EqualFold(scheme, "Bearer") {
		u, t, err := s.auth.AuthenticateToken(r.Context(), strings.TrimSpace(tok))
		if err != nil {
			return nil, err
		}
		if ip := client(r).IP; !t.AllowsIP(ip) {
			// Said in the audit log only: whoever has it must not learn that it is a good one.
			s.audit.RecordThrottled(r.Context(), "token.network:"+t.ID, rateLimitedAuditWindow, audit.Entry{Actor: u.Username, IP: ip.String(),
				Action: "token.refused", Target: t.Name, Result: audit.Failure, Details: map[string]any{"reason": "adresse non autorisée pour ce jeton"}})
			return nil, auth.ErrBadToken
		}
		return &principal{User: u, Token: t}, nil
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return nil, auth.ErrNoSession
	}
	lookup := s.auth.LookupSession
	if background(r) {
		lookup = s.auth.PeekSession
	}
	se, err := lookup(r.Context(), c.Value)
	if err != nil {
		return nil, err
	}
	u, err := s.auth.GetUser(r.Context(), se.UserID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err // database error: the session is still valid
	}
	if err != nil || u.Disabled {
		_ = s.auth.RevokeSession(r.Context(), se)
		return nil, auth.ErrNoSession
	}
	return &principal{User: u, Session: se}, nil
}

// BackgroundHeader marks a request the UI sent on its own (automatic
// refresh, not a user action): it does not count as activity for the
// session idle timeout.
const BackgroundHeader = "X-Leazone-Background"

// background reports whether the request must not refresh the session's
// last activity: flagged by the UI, or the event stream (EventSource cannot
// set headers, and an open dashboard must not keep an idle session alive).
func background(r *http.Request) bool {
	return r.Header.Get(BackgroundHeader) == "1" || r.URL.Path == "/api/v1/events"
}

// originRefused answers a cross-site state-changing request. The "reason"
// member tells the UI that this is not a lost session (unlike a missing or
// stale CSRF token): reloading or logging in again will not help.
func originRefused(w http.ResponseWriter) {
	problemJSON(w, http.StatusForbidden, struct {
		Problem
		Reason string `json:"reason"`
	}{Problem{Type: TCSRF, Title: titles[TCSRF], Status: http.StatusForbidden, Detail: "Origine de la requête refusée."}, "origin"})
}

// originOK blocks cross-site state-changing requests. Browsers always send
// Origin on POST/PUT/PATCH/DELETE; scripts using tokens usually do not.
func (s *Server) originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		// No Origin: accept only if the browser says it is same-origin, or
		// if it is not a browser (no Sec-Fetch-Site at all).
		sfs := r.Header.Get("Sec-Fetch-Site")
		return sfs == "" || sfs == "same-origin" || sfs == "none"
	}
	// The address of the request itself is accepted next to the public URL:
	// the interface may also be open on another port of the same name (e.g.
	// :8443 directly, before or beside nginx). A cross-site page cannot
	// choose the Host its request is sent to.
	c := client(r)
	return strings.EqualFold(o, c.Origin) || strings.EqualFold(o, strings.TrimSuffix(c.Direct, ":443"))
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// elevated applies the step-up rule (a session re-verified recently; never
// an API token) and answers the refusal itself. Handlers call it when only
// some requests of a route are sensitive.
func (s *Server) elevated(w http.ResponseWriter, p *principal) bool {
	if p.Session == nil {
		problem(w, http.StatusForbidden, TForbidden, "Action sensible : impossible avec un jeton d'API.")
		return false
	}
	if !s.auth.Elevated(p.Session) {
		problem(w, http.StatusForbidden, TStepUp, "Confirmez votre identité (passkey, code TOTP, mot de passe ou fournisseur d'identité).")
		return false
	}
	return true
}
