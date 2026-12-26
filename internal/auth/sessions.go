package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// Level is how far a session got in the login flow.
type Level string

// Session levels.
const (
	LevelMFAPending Level = "mfa_pending" // password OK, second factor needed
	LevelMFASetup   Level = "mfa_setup"   // password OK, user must enroll MFA first
	LevelFull       Level = "full"        // fully authenticated
)

// Session is a browser session. The cookie value is never stored: only its
// SHA-256 hash, so a database leak does not leak usable sessions.
type Session struct {
	IDHash        string
	PublicID      string
	UserID        string
	Level         Level
	CSRF          string
	CreatedAt     time.Time
	LastSeenAt    time.Time
	ExpiresAt     time.Time
	ElevatedUntil *time.Time
	IP            string
	UserAgent     string
	Via           string // how it was opened: "", ViaSSO or ViaSSOMFA
}

// ErrNoSession means the cookie is missing, unknown, expired or revoked.
var ErrNoSession = errors.New("session invalide ou expirée")

// pendingTTL limits how long a half-authenticated session lives.
const pendingTTL = 10 * time.Minute

// touchEvery limits last_seen writes.
const touchEvery = time.Minute

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// liveSession is the condition of a session that is not over: not revoked, and
// opened since the last reset of its account or spared by it (endSessions).
// The second part ends those a reset could not see: opened on the other node
// while the nodes were cut from each other.
const liveSession = `revoked_at IS NULL AND EXISTS (SELECT 1 FROM users u WHERE u.id = sessions.user_id
	AND (u.sessions_gen = sessions.user_gen OR (u.sessions_kept <> '' AND u.sessions_kept = sessions.public_id)))`

// endSessions ends every session of an account except one public id ("" for
// none), those of a node cut off included (see liveSession). It writes the
// account: on the primary only.
func (s *Service) endSessions(ctx context.Context, tx *sql.Tx, userID, exceptPublicID string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE users SET sessions_gen = ?, sessions_kept = ? WHERE id = ?`,
		ids.New(), exceptPublicID, userID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND public_id != ? AND revoked_at IS NULL`,
		s.Now().UnixMilli(), userID, exceptPublicID)
	return err
}

type boundSession struct{}

// WithSession binds the credentials added with the returned context (API
// token, passkey, TOTP) to the session that asks for them: the client
// chooses when the body of its request ends, and a password or MFA reset may
// have closed the session meanwhile.
func WithSession(ctx context.Context, se *Session) context.Context {
	return context.WithValue(ctx, boundSession{}, se)
}

// bindCredential refuses (ErrNoSession) a credential of userID whose session
// is over (see WithSession). A credential added in the forced setup ends the
// other unfinished logins of the account: they were opened without it. It
// runs in the transaction that stores the credential.
func (s *Service) bindCredential(ctx context.Context, tx *sql.Tx, userID string) error {
	se, _ := ctx.Value(boundSession{}).(*Session)
	if se == nil {
		return nil
	}
	var live bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE id_hash = ? AND user_id = ? AND `+liveSession+`)`,
		se.IDHash, userID).Scan(&live); err != nil {
		return err
	}
	if !live {
		return ErrNoSession
	}
	if se.Level != LevelMFASetup {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id_hash != ? AND auth_level != ? AND revoked_at IS NULL`,
		s.Now().UnixMilli(), userID, se.IDHash, LevelFull)
	return err
}

// CreateSession starts a session and returns the cookie value.
func (s *Service) CreateSession(ctx context.Context, userID string, level Level, ip, ua string) (string, *Session, error) {
	return s.createSession(ctx, userID, level, "", ip, ua, nil)
}

// CreateLoginSession is CreateSession after a login as u: refused
// (ErrInvalidCredentials) when the account was disabled or its password
// changed since u was read.
func (s *Service) CreateLoginSession(ctx context.Context, u *User, level Level, ip, ua string) (string, *Session, error) {
	return s.createSession(ctx, u.ID, level, "", ip, ua, func(tx *sql.Tx) error {
		var same bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = ? AND disabled = 0 AND password_hash = ?)`,
			u.ID, u.PasswordHash).Scan(&same); err != nil {
			return err
		}
		if !same {
			return ErrInvalidCredentials
		}
		return nil
	})
}

// createSession stores a new session, unless check (nil = none), run in the
// same transaction, refuses it.
func (s *Service) createSession(ctx context.Context, userID string, level Level, via, ip, ua string, check func(*sql.Tx) error) (string, *Session, error) {
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	now := s.Now()
	exp := now.Add(time.Duration(s.Security().SessionMaxHours) * time.Hour)
	if level != LevelFull {
		exp = now.Add(pendingTTL)
	}
	if len(ua) > 256 {
		ua = ua[:256]
	}
	sess := &Session{IDHash: hashToken(token), PublicID: ids.New(), UserID: userID, Level: level,
		CSRF: base64.RawURLEncoding.EncodeToString(randomBytes(24)), CreatedAt: now, LastSeenAt: now,
		ExpiresAt: exp, IP: ip, UserAgent: ua, Via: via}
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions(id_hash, public_id, user_id, auth_level, csrf_token, created_at,
			last_seen_at, expires_at, ip, user_agent, login_via, user_gen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT sessions_gen FROM users WHERE id = ?), ''))`,
			sess.IDHash, sess.PublicID, userID, level, sess.CSRF, now.UnixMilli(), now.UnixMilli(), exp.UnixMilli(), ip, ua, via, userID)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return token, sess, nil
}

const sessionCols = `id_hash, public_id, user_id, auth_level, csrf_token, created_at, last_seen_at, expires_at, elevated_until, ip, user_agent, login_via`

func scanSession(row interface{ Scan(...any) error }) (*Session, error) {
	var se Session
	var created, seen, exp int64
	var elev sql.NullInt64
	if err := row.Scan(&se.IDHash, &se.PublicID, &se.UserID, &se.Level, &se.CSRF, &created, &seen, &exp, &elev, &se.IP, &se.UserAgent, &se.Via); err != nil {
		return nil, err
	}
	se.CreatedAt, se.LastSeenAt, se.ExpiresAt = time.UnixMilli(created), time.UnixMilli(seen), time.UnixMilli(exp)
	if elev.Valid {
		t := time.UnixMilli(elev.Int64)
		se.ElevatedUntil = &t
	}
	return &se, nil
}

// LookupSession validates a cookie value: unknown, revoked, expired or idle
// sessions return ErrNoSession. last_seen is refreshed at most once a minute.
func (s *Service) LookupSession(ctx context.Context, token string) (*Session, error) {
	return s.lookupSession(ctx, token, true)
}

// PeekSession validates a cookie value like LookupSession but never
// refreshes last_seen. It serves background requests (automatic polling,
// event streams) that must not keep an idle session alive: the idle timeout
// counts from the user's last real action.
func (s *Service) PeekSession(ctx context.Context, token string) (*Session, error) {
	return s.lookupSession(ctx, token, false)
}

func (s *Service) lookupSession(ctx context.Context, token string, touch bool) (*Session, error) {
	if token == "" {
		return nil, ErrNoSession
	}
	se, err := scanSession(s.db.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM sessions
		WHERE id_hash = ? AND `+liveSession, hashToken(token)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	now := s.Now()
	sec := s.Security()
	s.capExpiry(se, sec)
	idle := time.Duration(sec.SessionIdleMinutes) * time.Minute
	if now.After(se.ExpiresAt) || now.Sub(se.LastSeenAt) > idle {
		_ = s.revokeHash(ctx, se.IDHash)
		return nil, ErrNoSession
	}
	if touch && now.Sub(se.LastSeenAt) > touchEvery {
		se.LastSeenAt = now
		if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?`, now.UnixMilli(), se.IDHash); err != nil {
			return nil, err
		}
	}
	return se, nil
}

// capExpiry shortens the expiry of se to the current maximum lifetime: a
// lower sessionMaxHours also applies to the sessions already open.
func (s *Service) capExpiry(se *Session, sec SecuritySettings) {
	if max := se.CreatedAt.Add(time.Duration(sec.SessionMaxHours) * time.Hour); max.Before(se.ExpiresAt) {
		se.ExpiresAt = max
	}
}

// UpgradeSession sets the session to full and gives it the full lifetime.
func (s *Service) UpgradeSession(ctx context.Context, se *Session) error {
	now := s.Now()
	se.Level = LevelFull
	se.ExpiresAt = now.Add(time.Duration(s.Security().SessionMaxHours) * time.Hour)
	// A fresh MFA proof also counts as a step-up.
	elev := now.Add(StepUpWindow)
	se.ElevatedUntil = &elev
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET auth_level = ?, expires_at = ?, elevated_until = ? WHERE id_hash = ?`,
		LevelFull, se.ExpiresAt.UnixMilli(), elev.UnixMilli(), se.IDHash)
	return err
}

// PromoteSession finishes a login: the half-authenticated session se is
// revoked and a new full session (new cookie value, new CSRF token) starts
// for the same user. A session token known before the second factor (a
// fixed or stolen pending cookie) is worthless afterwards. The fresh MFA
// proof also counts as a step-up.
func (s *Service) PromoteSession(ctx context.Context, se *Session, ip, ua string) (string, *Session, error) {
	return s.promoteSession(ctx, se, ip, ua, nil)
}

// PromoteSessionWithRecovery is PromoteSession after a recovery code check:
// the code is spent in the same transaction, so it stays usable when the
// promotion fails (session already promoted or revoked).
func (s *Service) PromoteSessionWithRecovery(ctx context.Context, se *Session, code, ip, ua string) (string, *Session, error) {
	return s.promoteSession(ctx, se, ip, ua, func(tx *sql.Tx) error { return s.useRecoveryCode(ctx, tx, se.UserID, code) })
}

func (s *Service) promoteSession(ctx context.Context, se *Session, ip, ua string, before func(*sql.Tx) error) (string, *Session, error) {
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	now := s.Now()
	elev := now.Add(StepUpWindow)
	if len(ua) > 256 {
		ua = ua[:256]
	}
	ns := &Session{IDHash: hashToken(token), PublicID: ids.New(), UserID: se.UserID, Level: LevelFull,
		CSRF: base64.RawURLEncoding.EncodeToString(randomBytes(24)), CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Duration(s.Security().SessionMaxHours) * time.Hour), ElevatedUntil: &elev, IP: ip, UserAgent: ua, Via: se.Via}
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		if before != nil {
			if err := before(tx); err != nil {
				return err
			}
		}
		// Revoked rather than deleted: in a cluster, a late copy of the old
		// row from the other node cannot bring it back (revoked_at is kept).
		res, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id_hash = ? AND `+liveSession, now.UnixMilli(), se.IDHash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoSession // already promoted or revoked
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO sessions(id_hash, public_id, user_id, auth_level, csrf_token, created_at,
			last_seen_at, expires_at, elevated_until, ip, user_agent, login_via, user_gen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT sessions_gen FROM users WHERE id = ?3), ''))`,
			ns.IDHash, ns.PublicID, ns.UserID, ns.Level, ns.CSRF, now.UnixMilli(), now.UnixMilli(), ns.ExpiresAt.UnixMilli(),
			elev.UnixMilli(), ip, ua, ns.Via)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return token, ns, nil
}

// StepUpWindow is how long a re-verification unlocks sensitive actions.
const StepUpWindow = 5 * time.Minute

// Elevate marks the session as recently re-verified.
func (s *Service) Elevate(ctx context.Context, se *Session) error {
	t := s.Now().Add(StepUpWindow)
	se.ElevatedUntil = &t
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET elevated_until = ? WHERE id_hash = ?`, t.UnixMilli(), se.IDHash)
	return err
}

// Elevated reports whether a sensitive action is allowed without re-verifying.
func (s *Service) Elevated(se *Session) bool {
	return se.ElevatedUntil != nil && s.Now().Before(*se.ElevatedUntil)
}

func (s *Service) revokeHash(ctx context.Context, h string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id_hash = ? AND revoked_at IS NULL`, s.Now().UnixMilli(), h)
	return err
}

// RevokeSession revokes the session with this cookie hash.
func (s *Service) RevokeSession(ctx context.Context, se *Session) error {
	return s.revokeHash(ctx, se.IDHash)
}

// RevokeSessionByPublicID revokes one of userID's sessions.
func (s *Service) RevokeSessionByPublicID(ctx context.Context, userID, publicID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE public_id = ? AND user_id = ? AND revoked_at IS NULL`,
		s.Now().UnixMilli(), publicID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// RevokeUserSessions revokes all sessions of a user except one public id.
func (s *Service) RevokeUserSessions(ctx context.Context, userID, exceptPublicID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND public_id != ? AND revoked_at IS NULL`,
		s.Now().UnixMilli(), userID, exceptPublicID)
	return err
}

// ListSessions returns the live sessions of a user, newest first.
func (s *Service) ListSessions(ctx context.Context, userID string) ([]*Session, error) {
	return s.sessions(ctx, `user_id = ?`, userID)
}

// AllSessions lists the live sessions of every account, the last used first.
func (s *Service) AllSessions(ctx context.Context) ([]*Session, error) {
	return s.sessions(ctx, `1 = 1`)
}

// EndOtherSessions ends the sessions of an account except one, those of a node
// cut off included.
func (s *Service) EndOtherSessions(ctx context.Context, userID, keepPublicID string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error { return s.endSessions(ctx, tx, userID, keepPublicID) })
}

func (s *Service) sessions(ctx context.Context, where string, args ...any) ([]*Session, error) {
	now := s.Now()
	sec := s.Security()
	idle := time.Duration(sec.SessionIdleMinutes) * time.Minute
	maxAge := time.Duration(sec.SessionMaxHours) * time.Hour
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE `+where+` AND `+liveSession+`
		AND expires_at > ? AND last_seen_at > ? AND created_at > ? ORDER BY last_seen_at DESC`,
		append(args, now.UnixMilli(), now.Add(-idle).UnixMilli(), now.Add(-maxAge).UnixMilli())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		se, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		s.capExpiry(se, sec)
		out = append(out, se)
	}
	return out, rows.Err()
}

// PurgeSessions deletes sessions expired for more than a day. A revoked one is
// kept until then: a node cut off meanwhile still has it, not revoked.
func (s *Service) PurgeSessions(ctx context.Context) error {
	cut := s.Now().Add(-24 * time.Hour).UnixMilli()
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, cut)
	return err
}
