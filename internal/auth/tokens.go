package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// APIToken is a script credential. The secret is shown once and only its
// hash is stored. Format: lz_<prefix>_<secret>.
type APIToken struct {
	ID     string
	UserID string
	Name   string
	Prefix string
	Scope  string
	// Zones limits the token to the records of these DNS zones (ids);
	// nil = not limited.
	Zones      []string
	Limits     *TokenLimits // nil: none
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
}

// maxTokens is the number of usable tokens of one user, and maxOldTokens the
// number of revoked or expired ones kept (nothing shows them).
const (
	maxTokens    = 50
	maxOldTokens = 50
)

// ErrBadToken is returned for any unusable token.
var ErrBadToken = errors.New("jeton invalide, expiré ou révoqué")

// CreateToken issues a new token and returns its plain value once.
func (s *Service) CreateToken(ctx context.Context, userID, name, scope string, expires *time.Time) (string, *APIToken, error) {
	return s.CreateLimitedToken(ctx, userID, name, scope, expires, nil, nil)
}

// CreateZoneToken is CreateToken for a token limited to the records of some
// DNS zones (zones = their ids, nil = not limited). The caller checks that
// the zones exist. With a session in ctx (WithSession), the token remembers
// whether the SSO provider opened it.
func (s *Service) CreateZoneToken(ctx context.Context, userID, name, scope string, expires *time.Time, zones []string) (string, *APIToken, error) {
	return s.CreateLimitedToken(ctx, userID, name, scope, expires, zones, nil)
}

// CreateLimitedToken is CreateZoneToken with more limits (nil: none).
func (s *Service) CreateLimitedToken(ctx context.Context, userID, name, scope string, expires *time.Time, zones []string, limits *TokenLimits) (string, *APIToken, error) {
	name = strings.TrimSpace(name)
	errs := map[string]string{}
	if name == "" || utf8.RuneCountInString(name) > 64 {
		errs["name"] = "nom obligatoire (64 caractères max)"
	}
	if scope != "read" && scope != "write" {
		errs["scope"] = "valeur attendue : read ou write"
	}
	if expires != nil && !expires.After(s.Now()) {
		errs["expiresAt"] = "la date d'expiration doit être dans le futur"
	}
	// An empty list would be read as "not limited" by nobody but would
	// look so in the interface: at least one zone.
	if zones != nil && len(zones) == 0 {
		errs["zones"] = "choisissez au moins une zone"
	}
	if len(zones) > 100 {
		errs["zones"] = "100 zones maximum"
	}
	limits.check(zones, errs)
	if len(errs) > 0 {
		return "", nil, ErrValidation(errs)
	}
	var lim sql.NullString
	if limits.empty() {
		limits = nil
	} else {
		b, _ := json.Marshal(limits)
		lim = sql.NullString{String: string(b), Valid: true}
	}
	prefix := ids.Random(5) // 8 chars
	secret := ids.Random(20)
	t := &APIToken{ID: ids.New(), UserID: userID, Name: name, Prefix: prefix, Scope: scope, Zones: zones, Limits: limits, CreatedAt: s.Now(), ExpiresAt: expires}
	var exp, zj any
	if expires != nil {
		exp = expires.UnixMilli()
	}
	if zones != nil {
		b, _ := json.Marshal(zones)
		zj = string(b)
	}
	via := ""
	if se, _ := ctx.Value(boundSession{}).(*Session); se != nil {
		via = se.Via
	}
	now := t.CreatedAt.UnixMilli()
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.bindCredential(ctx, tx, userID); err != nil {
			return err
		}
		var usable int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at > ?)`, userID, now).Scan(&usable); err != nil {
			return err
		}
		if usable >= maxTokens {
			return ErrValidation{"name": fmt.Sprintf("%d jetons au maximum : révoquez ceux qui ne servent plus", maxTokens)}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE id IN (SELECT id FROM api_tokens WHERE user_id = ?
			AND (revoked_at IS NOT NULL OR expires_at <= ?) ORDER BY created_at DESC, id LIMIT -1 OFFSET ?)`,
			userID, now, maxOldTokens); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO api_tokens(id, user_id, name, prefix, secret_hash, scope, created_at, expires_at, zones, created_via, limits)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, t.ID, userID, name, prefix, tokenHash(secret, lim), scope, now, exp, zj, via, lim)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return "lz_" + prefix + "_" + secret, t, nil
}

// AuthenticateToken resolves a bearer token to its user.
func (s *Service) AuthenticateToken(ctx context.Context, plain string) (*User, *APIToken, error) {
	parts := strings.Split(plain, "_")
	if len(parts) != 3 || parts[0] != "lz" {
		return nil, nil, ErrBadToken
	}
	var t APIToken
	var hash string
	var created int64
	var exp, used sql.NullInt64
	var zones, limits sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id, user_id, name, prefix, secret_hash, scope, created_at, expires_at, last_used_at, zones, limits
		FROM api_tokens WHERE prefix = ? AND revoked_at IS NULL`, parts[1]).
		Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &hash, &t.Scope, &created, &exp, &used, &zones, &limits)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrBadToken
	}
	if err != nil {
		return nil, nil, err
	}
	if subtle.ConstantTimeCompare([]byte(tokenHash(parts[2], limits)), []byte(hash)) != 1 {
		return nil, nil, ErrBadToken
	}
	if t.Zones, err = tokenZones(zones); err != nil {
		return nil, nil, ErrBadToken // unreadable limit: refused, never widened
	}
	if t.Limits, err = tokenLimits(limits); err != nil {
		return nil, nil, ErrBadToken
	}
	now := s.Now()
	if exp.Valid && now.After(time.UnixMilli(exp.Int64)) {
		return nil, nil, ErrBadToken
	}
	u, err := s.GetUser(ctx, t.UserID)
	if err != nil || u.Disabled {
		return nil, nil, ErrBadToken
	}
	// A token never outlives the MFA protection of its owner: when the
	// policy requires a second factor that the owner does not have (or no
	// longer has), the token is refused.
	if sec := s.Security(); sec.MFARequired(u.Role) {
		m, err := s.MFA(ctx, u.ID)
		if err != nil {
			return nil, nil, err
		}
		if !sec.FactorUsable(m) {
			trusted, err := s.ssoTrusted(ctx, u.ID)
			if err != nil {
				return nil, nil, err
			}
			if !trusted {
				return nil, nil, ErrBadToken
			}
		}
	}
	if !used.Valid || now.Sub(time.UnixMilli(used.Int64)) > time.Minute {
		_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, now.UnixMilli(), t.ID)
	}
	t.CreatedAt = time.UnixMilli(created)
	return u, &t, nil
}

// ListTokens lists the non-revoked tokens of a user.
func (s *Service) ListTokens(ctx context.Context, userID string) ([]*APIToken, error) {
	return s.tokens(ctx, `user_id = ?`, userID)
}

// AllTokens lists the non-revoked tokens of every account.
func (s *Service) AllTokens(ctx context.Context) ([]*APIToken, error) { return s.tokens(ctx, `1 = 1`) }

func (s *Service) tokens(ctx context.Context, where string, args ...any) ([]*APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, name, prefix, scope, created_at, expires_at, last_used_at, zones, limits
		FROM api_tokens WHERE `+where+` AND revoked_at IS NULL ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*APIToken
	for rows.Next() {
		var t APIToken
		var created int64
		var exp, used sql.NullInt64
		var zones, limits sql.NullString
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Scope, &created, &exp, &used, &zones, &limits); err != nil {
			return nil, err
		}
		if t.Zones, err = tokenZones(zones); err != nil {
			return nil, err
		}
		if t.Limits, err = tokenLimits(limits); err != nil {
			return nil, err
		}
		t.CreatedAt = time.UnixMilli(created)
		t.ExpiresAt = optTime(exp)
		t.LastUsedAt = optTime(used)
		out = append(out, &t)
	}
	return out, rows.Err()
}

// RevokeToken revokes one of userID's tokens.
func (s *Service) RevokeToken(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
		s.Now().UnixMilli(), id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func optTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64)
	return &t
}

// tokenZones reads the zone limit of a token (nil = not limited). A limit
// that is present always reads as a non-nil list.
func tokenZones(v sql.NullString) ([]string, error) {
	if !v.Valid {
		return nil, nil
	}
	out := []string{}
	if err := json.Unmarshal([]byte(v.String), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}
