package api

import (
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/keyex"
	"github.com/prohand/leazone/internal/notify"
	"github.com/prohand/leazone/internal/tlsmgr"
)

// ---- users ----

type userResp struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	Role         auth.Role  `json:"role"`
	Disabled     bool       `json:"disabled"`
	MFAEnabled   bool       `json:"mfaEnabled"`
	PasskeyCount int        `json:"passkeyCount"`
	TOTPEnabled  bool       `json:"totpEnabled"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastLoginAt  *time.Time `json:"lastLoginAt"`
	HasPassword  bool       `json:"hasPassword"`
	// SSOLabel is the linked account of the SSO provider (nil: none).
	SSOLabel *string `json:"ssoLabel"`
}

func (s *Server) userResp(r *http.Request, u *auth.User) (userResp, error) {
	l, err := s.auth.SSOLink(r.Context(), u.ID)
	if err != nil {
		return userResp{}, err
	}
	return s.linkedUserResp(r, u, l)
}

// linkedUserResp is userResp with the link to the SSO provider (nil: none).
func (s *Server) linkedUserResp(r *http.Request, u *auth.User, l *auth.SSOLink) (userResp, error) {
	m, err := s.auth.MFA(r.Context(), u.ID)
	if err != nil {
		return userResp{}, err
	}
	var label *string
	if l != nil {
		label = &l.Label
	}
	return userResp{u.ID, u.Username, u.Role, u.Disabled, m.Enabled(), m.PasskeyCount, m.TOTPEnabled, u.CreatedAt, u.LastLoginAt,
		u.HasPassword(), label}, nil
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.auth.ListUsers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	links, err := s.auth.SSOLinks(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]userResp, 0, len(users))
	for _, u := range users {
		ur, err := s.linkedUserResp(r, u, links[u.ID])
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out = append(out, ur)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string    `json:"username"`
		Role     auth.Role `json:"role"`
		Password string    `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var temp *string
	if in.Password == "" {
		pw := ids.Password(20)
		in.Password, temp = pw, &pw
	}
	u, err := s.auth.CreateUser(r.Context(), in.Username, in.Role, in.Password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "user.create", u.Username, audit.Success, map[string]any{"role": u.Role})
	ur, err := s.userResp(r, u)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"item": ur, "temporaryPassword": temp})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Role     *auth.Role `json:"role"`
		Disabled *bool      `json:"disabled"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	u, err := s.auth.UpdateUser(r.Context(), r.PathValue("id"), in.Role, in.Disabled)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	details := map[string]any{}
	if in.Role != nil {
		details["role"] = *in.Role
	}
	if in.Disabled != nil {
		details["disabled"] = *in.Disabled
	}
	s.record(r, "user.update", u.Username, audit.Success, details)
	ur, err := s.userResp(r, u)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ur)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.auth.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.auth.DeleteUser(r.Context(), u.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "user.delete", u.Username, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resetUserMFA(w http.ResponseWriter, r *http.Request) {
	u, err := s.auth.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Existing sessions keep no value once the factors are gone: they end
	// in the same transaction (an error leaves everything as it was).
	except := ""
	if u.ID == current(r).User.ID {
		except = current(r).Session.PublicID
	}
	if err := s.auth.ResetMFAExcept(r.Context(), u.ID, except); err != nil {
		s.record(r, "user.mfa_reset", u.Username, audit.Failure, nil)
		s.fail(w, r, err)
		return
	}
	s.record(r, "user.mfa_reset", u.Username, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	u, err := s.auth.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pw := ids.Password(20)
	except := ""
	if u.ID == current(r).User.ID {
		except = current(r).Session.PublicID
	}
	if err := s.auth.ResetPassword(r.Context(), u.ID, pw, except); err != nil {
		s.fail(w, r, err)
		return
	}
	// The new password must work at once, even on a locked account.
	_ = s.auth.UnlockUser(r.Context(), u.Username)
	s.record(r, "user.password_reset", u.Username, audit.Success, nil)
	writeJSON(w, http.StatusOK, map[string]string{"temporaryPassword": pw})
}

// ---- settings ----

func (s *Server) getSecurity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.auth.Security())
}

func (s *Server) putSecurity(w http.ResponseWriter, r *http.Request) {
	var in auth.SecuritySettings
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	// A copy: Validate also cleans up, and drops the networks it refuses.
	check := in
	if errs := check.Validate(); len(errs) > 0 {
		s.fail(w, r, auth.ErrValidation(errs))
		return
	}
	// Do not let an admin lock themselves out with the allow-list.
	if nets := in.AllowedNetworks(); len(in.UIAllowedNetworks) > 0 && !inPrefixes(client(r).IP, nets) {
		s.fail(w, r, auth.ErrValidation{"uiAllowedNetworks": "votre adresse actuelle (" + client(r).IP.String() + ") ne serait plus autorisée"})
		return
	}
	before := s.auth.Security()
	if before.TOTPAllowed() && !in.TOTPAllowed() {
		msg, err := s.passkeyOnlyLockOut(r, in)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if msg != "" {
			s.fail(w, r, auth.ErrValidation{"mfaMethods": msg})
			return
		}
	}
	out, err := s.auth.SetSecurity(r.Context(), in)
	if err != nil {
		if errors.As(err, new(auth.SavedError)) {
			s.record(r, "settings.update", "security", audit.Failure, map[string]any{"before": before, "after": out, "error": err.Error()})
		}
		s.fail(w, r, err)
		return
	}
	s.record(r, "settings.update", "security", audit.Success, map[string]any{"before": before, "after": out})
	writeJSON(w, http.StatusOK, out)
}

// passkeyOnlyLockOut tells why "passkeys only" would leave no admin able to log
// in ("" when it does not). A passkey registered at this address is the only
// proof that they work here: the browser also wants a name and a certificate it
// trusts, which the server cannot check.
func (s *Server) passkeyOnlyLockOut(r *http.Request, in auth.SecuritySettings) (string, error) {
	if len(in.Validate()) > 0 {
		return "", nil // refused with its own messages
	}
	rp, reason := s.rpWith(r, in)
	if reason != "" {
		return "vous ne pourriez plus vous connecter à cette adresse. " + reason, nil
	}
	if p := current(r); p.Session != nil && p.Session.Via == auth.ViaSSOMFA {
		return "", nil // the second factor of the provider is still accepted
	}
	old, _ := s.rp(r)
	all, usable, err := s.auth.AdminPasskeys(r.Context(), rp.ID, old.ID == rp.ID)
	if err != nil {
		return "", err
	}
	if all == 0 {
		return "aucun administrateur actif n'a de passkey : ajoutez-en une d'abord dans Mon compte", nil
	}
	switch {
	case usable > 0:
	case old.ID == rp.ID:
		return "les passkeys existantes ont été créées pour un autre nom de ce serveur et ne marchent pas avec " + rp.ID +
			" : recréez votre passkey à cette adresse, puis choisissez « passkey seulement »", nil
	default:
		return "les passkeys existantes ne marcheront plus avec ce nouveau domaine (RP ID) : enregistrez d'abord le domaine, " +
			"recréez votre passkey, puis choisissez « passkey seulement »", nil
	}
	return "", nil
}

func (s *Server) getTLS(w http.ResponseWriter, r *http.Request) {
	// The connection of the browser: behind a trusted proxy, the one that
	// counts ends at the proxy and nothing is known of it here.
	conn := tlsConnection{ViaProxy: client(r).ViaProxy}
	if !conn.ViaProxy {
		conn.KeyExchange = keyex.Of(r.TLS)
	}
	writeJSON(w, http.StatusOK, struct {
		tlsmgr.Info
		Connection tlsConnection `json:"connection"`
	}{s.tls.Info(), conn})
}

type tlsConnection struct {
	ViaProxy    bool        `json:"viaProxy"`
	KeyExchange *keyex.Info `json:"keyExchange"`
}

func (s *Server) importTLS(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CertPEM string `json:"certPem"`
		KeyPEM  string `json:"keyPem"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	info, err := s.tls.Import(r.Context(), in.CertPEM, in.KeyPEM)
	if err != nil {
		s.record(r, "tls.import", "https", audit.Failure, map[string]any{"error": err.Error()})
		s.fail(w, r, auth.ErrValidation{"certPem": err.Error()})
		return
	}
	s.record(r, "tls.import", "https", audit.Success, map[string]any{"subject": info.Subject, "notAfter": info.NotAfter,
		"fingerprint": info.Fingerprint})
	writeJSON(w, http.StatusOK, info)
}

// ---- Let's Encrypt ----

type acmeView struct {
	Settings    tlsmgr.ACMESettings   `json:"settings"`
	Status      tlsmgr.ACMEStatus     `json:"status"`
	Providers   []tlsmgr.ProviderInfo `json:"providers"`
	Production  string                `json:"production"`
	Staging     string                `json:"staging"`
	FileManaged bool                  `json:"fileManaged"`
}

func (s *Server) acmeView(r *http.Request) (acmeView, error) {
	set, err := s.tls.ACMESettings(r.Context())
	if err != nil {
		return acmeView{}, err
	}
	return acmeView{Settings: set, Status: s.tls.ACMEStatus(r.Context()), Providers: tlsmgr.Providers,
		Production: tlsmgr.LetsEncrypt, Staging: tlsmgr.LetsEncryptStaging,
		FileManaged: s.tls.Info().Source == tlsmgr.SourceFile}, nil
}

func (s *Server) getACME(w http.ResponseWriter, r *http.Request) {
	v, err := s.acmeView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) putACME(w http.ResponseWriter, r *http.Request) {
	var in tlsmgr.ACMEInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	set, err := s.tls.SaveACME(r.Context(), in)
	var verr tlsmgr.ACMEError
	if errors.As(err, &verr) {
		s.fail(w, r, auth.ErrValidation{verr.Field: verr.Msg})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Never any secret in the audit log.
	s.record(r, "tls.acme.settings", "https", audit.Success, map[string]any{"provider": set.Provider, "zone": set.Zone,
		"names": set.Names, "directory": set.Directory})
	v, err := s.acmeView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) issueACME(w http.ResponseWriter, r *http.Request) {
	if err := s.tls.StartACME(r.Context()); err != nil {
		// Already running, settings missing, certificate given as a file.
		problem(w, http.StatusConflict, TConflict, err.Error())
		return
	}
	s.record(r, "tls.acme.request", "https", audit.Success, nil)
	v, err := s.acmeView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, v)
}

// ---- audit ----

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	query := audit.Query{Limit: limit, Cursor: q.Get("cursor"), Q: q.Get("q"), Action: q.Get("action"), Node: q.Get("node"), Result: q.Get("result")}
	errs := auth.ErrValidation{}
	for name, at := range map[string]*time.Time{"from": &query.From, "to": &query.To} {
		if v := q.Get(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				errs[name] = "date invalide (format attendu : 2026-01-31T00:00:00Z)"
			}
			*at = t
		}
	}
	if v := query.Result; v != "" && v != audit.Success && v != audit.Failure {
		errs["result"] = "valeur attendue : success ou failure"
	}
	if len(errs) > 0 {
		s.fail(w, r, errs)
		return
	}
	items, next, err := s.audit.List(r.Context(), query)
	if errors.Is(err, audit.ErrBadCursor) {
		err = auth.ErrValidation{"cursor": err.Error()}
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if items == nil {
		items = []audit.Entry{}
	}
	for _, e := range items {
		if e.Action == "settings.update" && e.Target == "notifications" {
			notify.MaskJSON(e.Details) // written in full before version 1.8
		}
	}
	var nc *string
	if next != "" {
		nc = &next
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "nextCursor": nc})
}

// ---- single-page application ----

// spa serves web/dist with a fallback to index.html for client-side routes.
// Hashed assets are cached for a year, index.html never.
func (s *Server) spa() http.Handler {
	files := http.FileServer(http.FS(s.ui))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p != "" && p != "index.html" {
			if st, err := fs.Stat(s.ui, p); err == nil && !st.IsDir() {
				if strings.HasPrefix(p, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					if s.serveGzip(w, r, p) {
						return
					}
				}
				files.ServeHTTP(w, r)
				return
			}
			// A missing file, not a client route: the files are at the root and
			// in assets/, deeper paths may hold a dot (/clients/10.0.0.5).
			if strings.HasPrefix(p, "assets/") || !strings.Contains(p, "/") && path.Ext(p) != "" {
				http.NotFound(w, r)
				return
			}
		}
		index, err := fs.ReadFile(s.ui, "index.html")
		if err != nil {
			http.Error(w, "Interface web non construite (web/dist vide). Lancez : cd web && npm ci && npm run build", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}
