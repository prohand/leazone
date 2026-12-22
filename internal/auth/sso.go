package auth

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

/*
Single sign-on: settings, and links between local accounts and accounts of
the provider. The protocol itself (OpenID Connect) is in oidc.go.

An identity is the pair issuer + subject. Nothing is ever matched by e-mail
address or user name: whoever can choose one at the provider would take the
local account over.
*/

// SSOKey is the settings table key of SSOSettings.
const SSOKey = "sso"

// Session.Via values.
const (
	ViaSSO    = "sso"     // opened by the provider
	ViaSSOMFA = "sso_mfa" // the provider also vouched for the second factor
)

// GroupRole gives a role to the members of a group of the provider.
type GroupRole struct {
	Group string `json:"group"`
	Role  Role   `json:"role"`
}

// SSOSettings are the single sign-on settings (replicated).
type SSOSettings struct {
	Enabled  bool     `json:"enabled"`
	Name     string   `json:"name"` // shown on the login button
	Issuer   string   `json:"issuer"`
	ClientID string   `json:"clientId"`
	Scopes   []string `json:"scopes"`
	// CAPEM: certificate authorities trusted for the provider, next to
	// those of the system.
	CAPEM string `json:"caPem"`
	// AutoCreate creates an account at the first login of an unknown identity.
	AutoCreate bool `json:"autoCreate"`
	// GroupsClaim is the claim that lists the groups ("a.b": b inside a).
	GroupsClaim string      `json:"groupsClaim"`
	Groups      []GroupRole `json:"groups"`
	// DefaultRole is given without any matching group: "" (no access) or
	// readonly.
	DefaultRole Role `json:"defaultRole"`
	// SyncRole applies the mapping at each login, not only at the creation.
	SyncRole bool `json:"syncRole"`
	// TrustMFA: the provider already checks a second factor, do not ask for
	// the local one. ACRValues, when set, must then appear in the token.
	TrustMFA  bool     `json:"trustMfa"`
	ACRValues []string `json:"acrValues"`
	// Secret is sealed with the data key, bound to the issuer ("" = public
	// client).
	Secret string `json:"secretSealed,omitempty"`
}

// DefaultSSO is used until an admin saves the settings.
func DefaultSSO() SSOSettings {
	return SSOSettings{Scopes: []string{"openid", "profile", "email"}, GroupsClaim: "groups", Groups: []GroupRole{},
		ACRValues: []string{}}
}

// SSOInput is a change of the settings. The secret is write-only.
type SSOInput struct {
	Enabled      bool        `json:"enabled"`
	Name         string      `json:"name"`
	Issuer       string      `json:"issuer"`
	ClientID     string      `json:"clientId"`
	ClientSecret string      `json:"clientSecret"` // "" keeps the saved one
	PublicClient bool        `json:"publicClient"` // no secret at all
	Scopes       []string    `json:"scopes"`
	CAPEM        string      `json:"caPem"`
	AutoCreate   bool        `json:"autoCreate"`
	GroupsClaim  string      `json:"groupsClaim"`
	Groups       []GroupRole `json:"groups"`
	DefaultRole  Role        `json:"defaultRole"`
	SyncRole     bool        `json:"syncRole"`
	TrustMFA     bool        `json:"trustMfa"`
	ACRValues    []string    `json:"acrValues"`
}

func ssoSecretAAD(issuer string) string { return "settings:sso-secret:" + issuer }

// SSO returns the saved settings. They are read at each use: a change
// replicated from the primary needs no reload.
func (s *Service) SSO(ctx context.Context) (SSOSettings, error) {
	st := DefaultSSO()
	_, err := s.db.GetSetting(ctx, SSOKey, &st)
	return st, err
}

var (
	scopeRe = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,128}$`)
	claimRe = regexp.MustCompile(`^[\x21-\x7E]{1,200}$`)
)

// CheckIssuer validates an issuer URL. It is kept as typed: a final slash
// matters, tokens carry the exact value.
func CheckIssuer(v string) error {
	u, err := url.Parse(v)
	switch {
	case v == "":
		return errors.New("indiquez l'adresse du fournisseur")
	case len(v) > 512 || err != nil || u.Host == "" || strings.ContainsAny(v, " \t\r\n\\"):
		return errors.New("adresse invalide (ex. : https://auth.mondomaine.lan/application/o/leazone/)")
	case u.Scheme != "https":
		return errors.New("l'adresse doit commencer par https://")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return errors.New("adresse seule, sans identifiant ni paramètres")
	case strings.HasSuffix(v, "/.well-known/openid-configuration"):
		return errors.New("retirez /.well-known/openid-configuration : seul l'émetteur (issuer) est attendu")
	}
	return nil
}

// CheckCA validates the PEM certificates of an internal authority.
func CheckCA(v string) (*x509.CertPool, error) {
	if v == "" {
		return nil, nil
	}
	if len(v) > 64<<10 {
		return nil, errors.New("64 Ko au maximum")
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	rest := []byte(v)
	n := 0
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, errors.New("collez seulement des certificats, jamais une clé privée")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("certificat illisible")
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("certificat PEM attendu (-----BEGIN CERTIFICATE-----)")
	}
	return pool, nil
}

// cleanList trims the values, drops the empty ones and the duplicates.
func cleanList(in []string) []string {
	out := []string{}
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// SetSSO validates and saves the settings. publicURL is the address of the
// interface ("" = none): the redirect URI is built from it. It returns the
// settings before and after.
func (s *Service) SetSSO(ctx context.Context, in SSOInput, publicURL, exceptSession string) (before, after SSOSettings, err error) {
	s.sso.mu.Lock()
	defer s.sso.mu.Unlock()
	if before, err = s.SSO(ctx); err != nil {
		return before, before, err
	}
	errs := map[string]string{}
	st := SSOSettings{Enabled: in.Enabled, Name: strings.TrimSpace(in.Name), Issuer: strings.TrimSpace(in.Issuer),
		ClientID: strings.TrimSpace(in.ClientID), CAPEM: strings.TrimSpace(in.CAPEM), AutoCreate: in.AutoCreate,
		GroupsClaim: strings.TrimSpace(in.GroupsClaim), Groups: []GroupRole{}, DefaultRole: in.DefaultRole,
		SyncRole: in.SyncRole, TrustMFA: in.TrustMFA, ACRValues: cleanList(in.ACRValues)}
	if st.Name == "" || utf8.RuneCountInString(st.Name) > 40 || strings.ContainsFunc(st.Name, isControl) {
		errs["name"] = "1 à 40 caractères (ex. : Authentik)"
	}
	if err := CheckIssuer(st.Issuer); err != nil {
		errs["issuer"] = err.Error()
	}
	if st.ClientID == "" || len(st.ClientID) > 256 || strings.ContainsFunc(st.ClientID, isControl) {
		errs["clientId"] = "indiquez l'identifiant client donné par le fournisseur"
	}
	st.Scopes = cleanList(append([]string{"openid"}, in.Scopes...))
	if len(st.Scopes) > 20 || slices.ContainsFunc(st.Scopes, func(v string) bool { return !scopeRe.MatchString(v) }) {
		errs["scopes"] = "20 noms au maximum, sans espace dans un nom"
	}
	if _, err := CheckCA(st.CAPEM); err != nil {
		errs["caPem"] = err.Error()
	}
	if st.GroupsClaim == "" {
		st.GroupsClaim = "groups"
	}
	if !claimRe.MatchString(st.GroupsClaim) {
		errs["groupsClaim"] = "nom invalide (ex. : groups)"
	}
	seen := map[string]bool{}
	for _, g := range in.Groups {
		g.Group = strings.TrimSpace(g.Group)
		switch {
		case g.Group == "" || len(g.Group) > 256:
			errs["groups"] = "indiquez le nom de chaque groupe (256 caractères au maximum)"
		case !g.Role.Valid():
			errs["groups"] = "rôle inconnu pour le groupe " + g.Group
		case seen[g.Group]:
			errs["groups"] = "groupe en double : " + g.Group
		}
		seen[g.Group] = true
		st.Groups = append(st.Groups, g)
	}
	if len(st.Groups) > 50 {
		errs["groups"] = "50 groupes au maximum"
	}
	if st.DefaultRole != "" && st.DefaultRole != RoleReadonly {
		errs["defaultRole"] = "valeur attendue : aucun accès ou lecture seule"
	}
	if st.SyncRole && len(st.Groups) == 0 {
		errs["groups"] = "ajoutez au moins un groupe pour mettre à jour les rôles"
	} else if st.AutoCreate && len(st.Groups) == 0 && st.DefaultRole == "" {
		errs["groups"] = "ajoutez un groupe, ou donnez la lecture seule par défaut : sinon aucun compte ne peut être créé"
	}
	if len(st.ACRValues) > 10 || slices.ContainsFunc(st.ACRValues, func(v string) bool { return !claimRe.MatchString(v) }) {
		errs["acrValues"] = "10 valeurs au maximum, sans espace"
	}
	switch {
	case in.PublicClient:
		if in.ClientSecret != "" {
			errs["clientSecret"] = "un client public n'a pas de secret"
		}
	case in.ClientSecret != "":
		if len(in.ClientSecret) > 1024 || strings.ContainsFunc(in.ClientSecret, isControl) {
			errs["clientSecret"] = "secret invalide"
		}
		st.Secret = s.box.Seal([]byte(in.ClientSecret), ssoSecretAAD(st.Issuer))
	case before.Secret == "":
		errs["clientSecret"] = "indiquez le secret, ou choisissez un client public"
	case before.Issuer != st.Issuer:
		// The saved secret never goes to another server.
		errs["clientSecret"] = "l'adresse du fournisseur a changé : saisissez à nouveau le secret"
	default:
		st.Secret = before.Secret
	}
	if st.Enabled && !strings.HasPrefix(publicURL, "https://") {
		errs["enabled"] = "indiquez d'abord l'adresse publique en https:// de l'interface (Paramètres > Général)"
	}
	if len(errs) > 0 {
		return before, before, ErrValidation(errs)
	}
	if err := s.db.PutSetting(ctx, SSOKey, st); err != nil {
		return before, before, err
	}
	// Saved: the sessions it no longer accepts must end even when the client
	// of this request is gone.
	ctx = context.WithoutCancel(ctx)
	now := s.Now().UnixMilli()
	switch {
	case before.Enabled && (!st.Enabled || st.Issuer != before.Issuer):
		// The provider is no longer trusted at all: neither are the sessions
		// it opened nor the API tokens created from them.
		if err := s.db.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE login_via != '' AND public_id != ? AND revoked_at IS NULL`,
				now, exceptSession); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE created_via != '' AND revoked_at IS NULL`, now)
			return err
		}); err != nil {
			return before, st, SavedError{err}
		}
	case before.mfaTrust() != "" && before.mfaTrust() != st.mfaTrust():
		// The provider is no longer trusted for the second factor, or not in
		// the same way: the sessions that skipped the local one end.
		if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE login_via = ? AND public_id != ? AND revoked_at IS NULL`,
			now, ViaSSOMFA, exceptSession); err != nil {
			return before, st, SavedError{err}
		}
	}
	if err := s.revokeUnprotectedSessions(ctx, s.Security()); err != nil {
		return before, st, SavedError{err}
	}
	return before, st, nil
}

// mfaTrust identifies the way the provider is trusted for the second factor
// ("" = it is not).
func (st SSOSettings) mfaTrust() string {
	if !st.Enabled || !st.TrustMFA {
		return ""
	}
	acr := slices.Clone(st.ACRValues)
	slices.Sort(acr)
	return "mfa " + strings.Join(slices.Compact(acr), " ")
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// roleRank orders the roles from the least to the most powerful.
var roleRank = map[Role]int{RoleReadonly: 1, RoleOperator: 2, RoleAdmin: 3}

// RoleFor returns the most powerful role given by the groups, else the
// default role ("" = no access).
func (st SSOSettings) RoleFor(groups []string) Role {
	var best Role
	for _, g := range st.Groups {
		if roleRank[g.Role] > roleRank[best] && slices.Contains(groups, g.Group) {
			best = g.Role
		}
	}
	if best == "" {
		return st.DefaultRole
	}
	return best
}

// strongAMR are the "amr" values that show a second factor or a passkey
// (RFC 8176, and the ones of Entra ID and authentik).
var strongAMR = []string{"mfa", "mca", "otp", "hwk", "swk", "sc", "sms", "tel", "pop", "fido", "ngcmfa", "webauthn"}

// providerMFA tells whether the local second factor may be skipped. What
// the token says wins over the word of the administrator.
func (st SSOSettings) providerMFA(acr string, amr []string) bool {
	switch {
	case !st.TrustMFA:
		return false
	case len(st.ACRValues) > 0:
		return slices.Contains(st.ACRValues, acr)
	case acr == "0": // OpenID Connect: no level of assurance (e.g. an old session)
		return false
	case len(amr) > 0:
		return slices.ContainsFunc(amr, func(v string) bool { return slices.Contains(strongAMR, v) })
	}
	return true
}

// SSOLoginLevel is LoginLevel after a login at the provider.
func (s *Service) SSOLoginLevel(u *User, m MFAStatus, id *SSOIdentity) Level {
	if id.MFA {
		return LevelFull
	}
	return s.LoginLevel(u, m)
}

// currentSSO checks that the settings a verified identity was accepted with
// still hold: the provider may answer long after an administrator turned it
// off. The caller holds s.sso.mu, so that SetSSO closes what was opened
// before it.
func (s *Service) currentSSO(ctx context.Context, id *SSOIdentity) error {
	st, err := s.SSO(ctx)
	if err != nil {
		return err
	}
	if !st.Enabled || st.Issuer != id.Issuer || (id.MFA && st.mfaTrust() != id.trust) {
		return ssoErr(SSOOff, "réglages modifiés pendant la connexion")
	}
	return nil
}

// CreateSSOSession starts the session of a login at the provider.
func (s *Service) CreateSSOSession(ctx context.Context, userID string, level Level, id *SSOIdentity, ip, ua string) (string, *Session, error) {
	via := ViaSSO
	if id.MFA {
		via = ViaSSOMFA
	}
	s.sso.mu.Lock()
	defer s.sso.mu.Unlock()
	if err := s.currentSSO(ctx, id); err != nil {
		return "", nil, err
	}
	token, se, err := s.createSession(ctx, userID, level, via, ip, ua, func(tx *sql.Tx) error {
		var linked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sso_links l JOIN users u ON u.id = l.user_id
			WHERE l.user_id = ? AND l.issuer = ? AND l.subject = ? AND u.disabled = 0)`, userID, id.Issuer, id.Subject).Scan(&linked); err != nil {
			return err
		}
		if !linked {
			return ssoErr(SSONotLinked, "liaison supprimée pendant la connexion")
		}
		return nil
	})
	if err == nil && level == LevelFull && id.Fresh {
		// As after a password: a login just made counts as a step-up. Not
		// when the provider only reused its own session.
		err = s.Elevate(ctx, se)
	}
	return token, se, err
}

// SessionByHash returns a live, complete session by the hash of its cookie
// value (the provider's answer comes without the SameSite=Strict cookie).
func (s *Service) SessionByHash(ctx context.Context, hash string) (*Session, error) {
	se, err := scanSession(s.db.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE id_hash = ? AND revoked_at IS NULL`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	now, sec := s.Now(), s.Security()
	s.capExpiry(se, sec)
	if se.Level != LevelFull || now.After(se.ExpiresAt) || now.Sub(se.LastSeenAt) > time.Duration(sec.SessionIdleMinutes)*time.Minute {
		return nil, ErrNoSession
	}
	return se, nil
}

// ---- links ----

// SSOLink is the identity linked to an account.
type SSOLink struct {
	UserID    string
	Issuer    string
	Subject   string
	Label     string
	CreatedAt time.Time
}

// Errors of the links.
var (
	ErrSSOLinkedElsewhere = errors.New("ce compte du fournisseur est déjà lié à un autre utilisateur")
	ErrSSOAlreadyLinked   = errors.New("un compte du fournisseur est déjà lié : dissociez-le d'abord")
	ErrSSOLastAccess      = errors.New("impossible : sans cette liaison vous ne pourriez plus vous connecter. " +
		"Ajoutez d'abord une passkey, ou demandez à un administrateur de vous donner un mot de passe")
	ErrSSOLastFactor = errors.New("impossible : la double authentification est obligatoire et seul le fournisseur l'assure. " +
		"Ajoutez d'abord une passkey ou une application TOTP")
)

// SSOLinks returns the links to the current provider, by user id.
func (s *Service) SSOLinks(ctx context.Context) (map[string]*SSOLink, error) {
	st, err := s.SSO(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, issuer, subject, label, created_at FROM sso_links WHERE issuer = ?`, st.Issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*SSOLink{}
	for rows.Next() {
		var l SSOLink
		var at int64
		if err := rows.Scan(&l.UserID, &l.Issuer, &l.Subject, &l.Label, &at); err != nil {
			return nil, err
		}
		l.CreatedAt = time.UnixMilli(at)
		out[l.UserID] = &l
	}
	return out, rows.Err()
}

// SSOLink returns the identity of a user at the current provider (nil: none).
func (s *Service) SSOLink(ctx context.Context, userID string) (*SSOLink, error) {
	st, err := s.SSO(ctx)
	if err != nil {
		return nil, err
	}
	l := SSOLink{UserID: userID, Issuer: st.Issuer}
	var at int64
	err = s.db.QueryRowContext(ctx, `SELECT subject, label, created_at FROM sso_links WHERE user_id = ? AND issuer = ?`, userID, st.Issuer).
		Scan(&l.Subject, &l.Label, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	l.CreatedAt = time.UnixMilli(at)
	return &l, nil
}

// SSOTrusted is ssoTrusted for the login: the password alone must then not
// enroll a factor of its own.
func (s *Service) SSOTrusted(ctx context.Context, userID string) (bool, error) {
	return s.ssoTrusted(ctx, userID)
}

// ssoTrusted tells whether the provider stands for the second factor of the
// user: it is on, trusted for it, and linked to the account.
func (s *Service) ssoTrusted(ctx context.Context, userID string) (bool, error) {
	st, err := s.SSO(ctx)
	if err != nil || !st.Enabled || !st.TrustMFA {
		return false, err
	}
	l, err := s.SSOLink(ctx, userID)
	return l != nil, err
}

// UserBySSO returns the account linked to an identity (store.ErrNotFound).
func (s *Service) UserBySSO(ctx context.Context, id *SSOIdentity) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id =
		(SELECT user_id FROM sso_links WHERE issuer = ? AND subject = ?)`, id.Issuer, id.Subject))
}

func insertLink(ctx context.Context, tx *sql.Tx, userID string, id *SSOIdentity, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO sso_links(id, user_id, issuer, subject, label, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		ids.New(), userID, id.Issuer, id.Subject, id.Label, now.UnixMilli())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		if strings.Contains(err.Error(), "sso_links.user_id") {
			return ErrSSOAlreadyLinked
		}
		return ErrSSOLinkedElsewhere
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM sso_refusals WHERE issuer = ? AND subject = ?`, id.Issuer, id.Subject)
	return err
}

// dropLink removes the link of an account. Its identity gets no other account
// by itself (see SSORefusal).
func dropLink(ctx context.Context, tx *sql.Tx, userID string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO sso_refusals(id, issuer, subject, label, username, reason, created_at)
		SELECT lower(hex(randomblob(16))), l.issuer, l.subject, l.label, u.username, ?, ? FROM sso_links l JOIN users u ON u.id = l.user_id
		WHERE l.user_id = ?
		ON CONFLICT(issuer, subject) DO UPDATE SET label = excluded.label, username = excluded.username, reason = excluded.reason, created_at = excluded.created_at`,
		RefusedUnlinked, now.UnixMilli(), userID); err != nil {
		return err
	}
	if err := trimRefusals(ctx, tx); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM sso_links WHERE user_id = ?`, userID)
	return err
}

// Reasons of SSORefusal.
const (
	RefusedName     = "name"     // the user name it asked for was taken
	RefusedUnlinked = "unlinked" // it was unlinked from an account
)

// maxRefusals bounds the refused identities kept.
const maxRefusals = 1000

// SSORefusal is an identity of the provider that gets no account by itself
// until an administrator removes the refusal or it is linked to an account. A
// refused user name tells that the account exists: an identity asks for one
// name only, else its owner could change it at the provider to try others.
type SSORefusal struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Username  string    `json:"username"` // name asked, or account it was linked to
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"createdAt"`
}

// trimRefusals drops the oldest refusals over the limit.
func trimRefusals(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM sso_refusals WHERE id IN
		(SELECT id FROM sso_refusals ORDER BY reason = 'unlinked' DESC, created_at DESC, id LIMIT -1 OFFSET ?)`, maxRefusals)
	return err
}

// SSORefusals returns the refused identities of the current provider, the
// latest first.
func (s *Service) SSORefusals(ctx context.Context) ([]SSORefusal, error) {
	st, err := s.SSO(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, label, username, reason, created_at FROM sso_refusals WHERE issuer = ?
		ORDER BY created_at DESC, id`, st.Issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SSORefusal{}
	for rows.Next() {
		var r SSORefusal
		var at int64
		if err := rows.Scan(&r.ID, &r.Label, &r.Username, &r.Reason, &at); err != nil {
			return nil, err
		}
		r.CreatedAt = time.UnixMilli(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteSSORefusal lets a refused identity ask for an account again.
func (s *Service) DeleteSSORefusal(ctx context.Context, id string) (*SSORefusal, error) {
	r := SSORefusal{ID: id}
	err := s.db.QueryRowContext(ctx, `DELETE FROM sso_refusals WHERE id = ? RETURNING label, username, reason`, id).Scan(&r.Label, &r.Username, &r.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return &r, err
}

// checkRefusal tells whether an identity may get an account named name
// ("" = its user name is not usable). A taken name is remembered.
func (s *Service) checkRefusal(ctx context.Context, tx *sql.Tx, id *SSOIdentity, name string) (*SSOError, error) {
	var asked, reason string
	err := tx.QueryRowContext(ctx, `SELECT username, reason FROM sso_refusals WHERE issuer = ? AND subject = ?`, id.Issuer, id.Subject).Scan(&asked, &reason)
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return nil, err
	case err == nil && reason == RefusedUnlinked:
		return ssoErr(SSOUnlinked, "identité dissociée du compte « %s »", asked), nil
	case err == nil && name != asked:
		return ssoErr(SSOOtherName, "nom « %s » demandé après un refus pour « %s »", id.Name, asked), nil
	case name == "":
		return ssoErr(SSOBadUsername, "%s", id.Name), nil
	}
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = ?)`, name).Scan(&taken); err != nil || !taken {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sso_refusals(id, issuer, subject, label, username, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(issuer, subject) DO NOTHING`, ids.New(), id.Issuer, id.Subject, id.Label, name, RefusedName, s.Now().UnixMilli()); err != nil {
		return nil, err
	}
	return ssoErr(SSOUsernameTaken, "%s", name), trimRefusals(ctx, tx)
}

// LinkSSO links an identity to an account. A link to a former provider is
// replaced, a link to the current one is not.
func (s *Service) LinkSSO(ctx context.Context, userID string, id *SSOIdentity) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sso_links WHERE user_id = ? AND issuer != ?`, userID, id.Issuer); err != nil {
			return err
		}
		return insertLink(ctx, tx, userID, id, s.Now())
	})
}

// UnlinkSSO removes the link of an account, ends the sessions opened by the
// provider (except one public id) and revokes the API tokens created from
// them. With own, the user does it: refused
// when it would lock them out.
func (s *Service) UnlinkSSO(ctx context.Context, userID string, own bool, exceptPublicID string) error {
	if own {
		u, err := s.GetUser(ctx, userID)
		if err != nil {
			return err
		}
		m, err := s.MFA(ctx, userID)
		if err != nil {
			return err
		}
		if !u.HasPassword() && m.PasskeyCount == 0 {
			return ErrSSOLastAccess
		}
		if sec := s.Security(); sec.MFARequired(u.Role) && !sec.FactorUsable(m) {
			return ErrSSOLastFactor
		}
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		var linked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sso_links WHERE user_id = ?)`, userID).Scan(&linked); err != nil {
			return err
		}
		if !linked {
			return store.ErrNotFound
		}
		if err := dropLink(ctx, tx, userID, s.Now()); err != nil {
			return err
		}
		var err error
		now := s.Now().UnixMilli()
		if _, err = tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND created_via != '' AND revoked_at IS NULL`,
			now, userID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND login_via != '' AND public_id != ?
			AND revoked_at IS NULL`, now, userID, exceptPublicID)
		return err
	})
}

// SSOIdentityKey is the counter of the accounts asked by one identity.
func SSOIdentityKey(id *SSOIdentity) string { return "sso:" + hashToken(id.Issuer+" "+id.Subject) }

// CreateSSOUser creates the account of an identity seen for the first time,
// without password. An existing user name is refused, never taken over, and
// the identity cannot ask for another (*SSOError, see SSORefusal).
func (s *Service) CreateSSOUser(ctx context.Context, id *SSOIdentity, role Role) (*User, error) {
	if !role.Valid() {
		return nil, ErrValidation{"role": "rôle inconnu"}
	}
	name, ok := id.username()
	if !ok {
		name = ""
	}
	now := s.Now()
	u := &User{ID: ids.New(), Username: name, Role: role, Handle: randomBytes(32), CreatedAt: now, UpdatedAt: now, PasswordChangedAt: now}
	var refused *SSOError
	err := s.db.Tx(ctx, func(tx *sql.Tx) (err error) {
		if refused, err = s.checkRefusal(ctx, tx, id, name); err != nil || refused != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO users(`+userInsertCols+`) VALUES (?, ?, ?, '', ?, 0, ?, ?, ?)`,
			u.ID, u.Username, u.Role, u.Handle, now.UnixMilli(), now.UnixMilli(), now.UnixMilli()); err != nil {
			return err
		}
		return insertLink(ctx, tx, u.ID, id, now)
	})
	if err != nil {
		return nil, err
	}
	if refused != nil {
		return nil, refused
	}
	return u, nil
}

// ---- step-up ----

// StepUpMethods tells how an account without a usable local factor confirms
// its identity: with its password, or by logging in again at the provider.
// The password alone is not enough when the session relies on the provider
// for the second factor that the policy requires.
func (s *Service) StepUpMethods(ctx context.Context, u *User, m MFAStatus) (password, sso bool, err error) {
	if m.Enabled() {
		return false, false, nil
	}
	st, err := s.SSO(ctx)
	if err != nil {
		return false, false, err
	}
	required := s.Security().MFARequired(u.Role)
	if st.Enabled && (st.TrustMFA || !required) {
		l, err := s.SSOLink(ctx, u.ID)
		if err != nil {
			return false, false, err
		}
		sso = l != nil
	}
	return u.HasPassword() && !(sso && required), sso, nil
}
