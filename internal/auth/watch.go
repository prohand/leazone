package auth

import (
	"context"
	"strings"
	"time"
)

// What the alerts look at (package notify).

// LockedLogin is a counter of failures that refuses attempts now.
type LockedLogin struct {
	Username string // "" when an address tries several accounts
	IP       string // "" when the attempts come from several addresses
	MFA      bool   // wrong codes: the password was right
}

// maxLocked bounds LockedLogins: strangers choose the addresses and names.
const maxLocked = 20

// LockedLogins lists what is locked now. The names tried that are not accounts
// are left out: one may be a password typed in the wrong field.
func (s *Service) LockedLogins(ctx context.Context) ([]LockedLogin, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT g.key, COALESCE(u.username, '') FROM login_guard g LEFT JOIN users u ON
		g.key = 'mfa:' || lower(u.username) OR g.key = 'user:' || lower(u.username) OR
		substr(g.key, 1, length(u.username) + 6) = 'user:' || lower(u.username) || '|'
		WHERE g.locked_until > ? ORDER BY g.key LIKE 'mfa:%' DESC, u.username IS NULL, g.updated_at DESC LIMIT ?`,
		s.Now().UnixMilli(), maxLocked)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LockedLogin
	for rows.Next() {
		var key, name string
		if err := rows.Scan(&key, &name); err != nil {
			return nil, err
		}
		l := LockedLogin{Username: name, MFA: strings.HasPrefix(key, "mfa:")}
		if ip, ok := strings.CutPrefix(key, "ip:"); ok {
			l.IP = ip
		} else if name == "" {
			continue
		} else if _, ip, ok := strings.Cut(key, "|"); ok {
			l.IP = ip
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// AdminNames returns the names of the active administrators, by account id.
func (s *Service) AdminNames(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username FROM users WHERE role = ? AND disabled = 0`, RoleAdmin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// ExpiringToken is a token that still works and soon will not.
type ExpiringToken struct {
	ID, Name, Username string
	ExpiresAt          time.Time
}

// ExpiringTokens lists the usable tokens that expire within d. One made for
// less than twice that time is left out: its end was expected.
func (s *Service) ExpiringTokens(ctx context.Context, d time.Duration) ([]ExpiringToken, error) {
	now := s.Now()
	rows, err := s.db.QueryContext(ctx, `SELECT t.id, t.name, u.username, t.expires_at FROM api_tokens t JOIN users u ON u.id = t.user_id
		WHERE t.revoked_at IS NULL AND u.disabled = 0 AND t.expires_at > ? AND t.expires_at <= ? AND t.expires_at - t.created_at >= ?
		ORDER BY t.expires_at, t.id LIMIT 200`, now.UnixMilli(), now.Add(d).UnixMilli(), (2 * d).Milliseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExpiringToken
	for rows.Next() {
		var t ExpiringToken
		var exp int64
		if err := rows.Scan(&t.ID, &t.Name, &t.Username, &exp); err != nil {
			return nil, err
		}
		t.ExpiresAt = time.UnixMilli(exp)
		out = append(out, t)
	}
	return out, rows.Err()
}
