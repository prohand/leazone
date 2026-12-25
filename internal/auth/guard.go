package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Brute-force protection: after N failures a key is locked for 1 minute,
// then the lock doubles at each new failure, up to 1 hour. Counters are
// forgotten after 24 hours without failure.
//
// The counter of an address is not cleared by a success (one good account would
// give endless guesses on the others), so it fades instead: its threshold is
// given back over 24 hours, 1 failure every 72 minutes for an address. A few
// typing mistakes a day behind a shared address never add up to a lock. Whole
// steps only, and the time of the last failure starts again at each one: a
// client that guesses once an hour, as fast as the longest lock allows, never
// gets a step. The most one address can try stays 48 the first day, then about
// 25 a day.
//
// A password is counted per account and client network (5 failures) and per
// account from everywhere (25): a stranger who knows an account name can no
// longer lock its owner out from a single address, while guessing from many
// addresses still hits the account counter.
//
// Two counters are shared by several clients: the one of an account from
// everywhere, and the one of an IPv6 /64 (a host may use every address of
// its /64, but on a LAN the /64 is also everybody). They do not hold back an
// address that was logged in lately (see knownClient): one host must not
// lock the others out.
const (
	userThreshold    = 25
	userNetThreshold = 5
	ipThreshold      = 20
	netThreshold     = 100 // all the addresses of an IPv6 /64
	baseLock         = time.Minute
	maxLock          = time.Hour
	maxNetLock       = time.Minute // enough to slow a host that changes address
	guardMemory      = 24 * time.Hour
	// ipInFlight is the number of attempts of one client verified at once.
	ipInFlight = 4
	// guardTimeout bounds the write of an outcome (see detached).
	guardTimeout = 5 * time.Second
)

// RateLimitError tells the client how long to wait.
type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("trop de tentatives, réessayez dans %d s", int(e.RetryAfter.Seconds())+1)
}

// remaining is what is left now of a counter of failures last raised at updated.
func remaining(key string, failures int, updated, now time.Time) int {
	age := now.Sub(updated)
	if age > guardMemory {
		return 0
	}
	if strings.HasPrefix(key, "ip:") && age > 0 {
		failures -= int(age * time.Duration(threshold(key)) / guardMemory)
	}
	return max(failures, 0)
}

func threshold(key string) int {
	switch {
	case isNetKey(key):
		return netThreshold
	case strings.HasPrefix(key, "ip:"):
		return ipThreshold
	case strings.HasPrefix(key, "user:") && strings.Contains(key, "|"):
		return userNetThreshold
	case strings.HasPrefix(key, "user:"):
		return userThreshold
	}
	return userNetThreshold // second factor codes (mfa:) and others
}

// isNetKey reports whether key counts a whole IPv6 /64 (see netKey).
func isNetKey(key string) bool { return strings.HasPrefix(key, "ip:") && strings.HasSuffix(key, "/64") }

// withNets adds to keys the /64 counter of their IPv6 addresses.
func withNets(keys []string) []string {
	out := slices.Clone(keys)
	for _, k := range keys {
		if ip, ok := strings.CutPrefix(k, "ip:"); ok {
			if n := netKey(ip); n != k {
				out = append(out, n)
			}
		}
	}
	return out
}

// knownClient reports whether one of the keys is an address with a full
// session of the last day (of the account of the "user:" key, if any): it
// is not held back by the counters it shares with strangers. Its own
// counters still apply.
func (s *Service) knownClient(ctx context.Context, keys []string) (bool, error) {
	ip, name := "", ""
	for _, k := range keys {
		if v, ok := strings.CutPrefix(k, "ip:"); ok && !isNetKey(k) {
			ip = v
		}
		if v, ok := strings.CutPrefix(k, "user:"); ok && !strings.Contains(k, "|") {
			name = v
		}
	}
	if ip == "" {
		return false, nil
	}
	var known bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.ip = ? AND s.auth_level = ? AND s.last_seen_at > ? AND (? = '' OR u.username = ?))`,
		ip, LevelFull, s.Now().Add(-guardMemory).UnixMilli(), name, name).Scan(&known)
	return known, err
}

// sharedKey reports whether strangers count on the same key (see knownClient).
func sharedKey(k string) bool {
	return isNetKey(k) || (strings.HasPrefix(k, "user:") && !strings.Contains(k, "|"))
}

// detached returns a context to write the outcome of an attempt: a client
// that hangs up during the check must not escape the counters.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), guardTimeout)
}

// GuardCheck returns a *RateLimitError if any key is locked.
func (s *Service) GuardCheck(ctx context.Context, keys ...string) error {
	keys = withNets(keys)
	now := s.Now()
	var worst, shared time.Duration
	for _, k := range keys {
		var until int64
		err := s.db.QueryRowContext(ctx, `SELECT locked_until FROM login_guard WHERE key = ?`, k).Scan(&until)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if d := time.UnixMilli(until).Sub(now); sharedKey(k) {
			shared = max(shared, d)
		} else {
			worst = max(worst, d)
		}
	}
	worst, err := s.worstLock(ctx, keys, worst, shared)
	if err != nil {
		return err
	}
	if worst > 0 {
		return &RateLimitError{RetryAfter: worst}
	}
	return nil
}

// worstLock is the longer of the lock of the client's own counters and of
// the shared ones, which a known client does not wait for.
func (s *Service) worstLock(ctx context.Context, keys []string, own, shared time.Duration) (time.Duration, error) {
	if shared > own {
		if known, err := s.knownClient(ctx, keys); err != nil || known {
			return own, err
		}
	}
	return max(own, shared), nil
}

// GuardEnter is GuardCheck for an attempt that is about to be verified. The
// check and the reservation of the attempt are atomic: concurrent attempts
// count as already failed until they end, so a parallel burst cannot run
// more attempts than the threshold allows. The caller records the outcome
// (GuardFail / GuardReset) and then calls release.
func (s *Service) GuardEnter(ctx context.Context, keys ...string) (release func(), err error) {
	keys = withNets(keys)
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	now := s.Now()
	var own, shared time.Duration
	for _, k := range keys {
		var failures int
		var until, updated int64
		err := s.db.QueryRowContext(ctx, `SELECT failures, locked_until, updated_at FROM login_guard WHERE key = ?`, k).
			Scan(&failures, &until, &updated)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		failures = remaining(k, failures, time.UnixMilli(updated), now)
		worst := &own
		if sharedKey(k) {
			worst = &shared
		}
		*worst = max(*worst, time.UnixMilli(until).Sub(now))
		// Attempts in flight may all still fail: refuse one that could go
		// over the threshold until they end.
		if n := s.inflight[k]; n > 0 && failures+n >= threshold(k) {
			*worst = max(*worst, time.Second)
		}
		// Each attempt may cost an Argon2 computation: one client cannot
		// run many at once even below its failure threshold.
		if strings.HasPrefix(k, "ip:") && s.inflight[k] >= ipInFlight {
			*worst = max(*worst, time.Second)
		}
	}
	worst, err := s.worstLock(ctx, keys, own, shared)
	if err != nil {
		return nil, err
	}
	if worst > 0 {
		return nil, &RateLimitError{RetryAfter: worst}
	}
	if s.inflight == nil {
		s.inflight = map[string]int{}
	}
	for _, k := range keys {
		s.inflight[k]++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.guardMu.Lock()
			defer s.guardMu.Unlock()
			for _, k := range keys {
				if s.inflight[k]--; s.inflight[k] <= 0 {
					delete(s.inflight, k)
				}
			}
		})
	}, nil
}

// GuardFail records one failure for each key and locks keys over threshold.
// The caller refuses the attempt with the error, if any: one that cannot be
// counted must not tell whether the guess was wrong.
func (s *Service) GuardFail(ctx context.Context, keys ...string) error {
	keys = withNets(keys)
	ctx, cancel := detached(ctx)
	defer cancel()
	now := s.Now()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, k := range keys {
			var before int
			var updated int64
			err := tx.QueryRowContext(ctx, `SELECT failures, updated_at FROM login_guard WHERE key = ?`, k).Scan(&before, &updated)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			failures := remaining(k, before, time.UnixMilli(updated), now) + 1
			if failures < before {
				// The other node keeps the larger counter of the two rows: it
				// takes a lower one only after a deletion.
				if _, err := tx.ExecContext(ctx, `DELETE FROM login_guard WHERE key = ?`, k); err != nil {
					return err
				}
			}
			var locked int64
			if over := failures - threshold(k); over >= 0 {
				d := min(baseLock<<min(over, 10), maxLock)
				if isNetKey(k) {
					d = min(d, maxNetLock)
				}
				locked = now.Add(d).UnixMilli()
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO login_guard(key, failures, locked_until, updated_at) VALUES (?, ?, ?, ?)
				ON CONFLICT(key) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until,
				updated_at = excluded.updated_at`, k, failures, locked, now.UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
}

// GuardReset clears the counters of the given keys (after a success).
func (s *Service) GuardReset(ctx context.Context, keys ...string) error {
	ctx, cancel := detached(ctx)
	defer cancel()
	for _, k := range withNets(keys) {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM login_guard WHERE key = ?`, k); err != nil {
			return err
		}
	}
	return nil
}

// PurgeGuard deletes the counters forgotten by now (guardMemory without
// failure): names and addresses are chosen by strangers, the table must not
// grow with every one ever tried.
func (s *Service) PurgeGuard(ctx context.Context) error {
	now := s.Now()
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_guard WHERE updated_at < ? AND locked_until < ?`,
		now.Add(-guardMemory).UnixMilli(), now.UnixMilli())
	return err
}

// UnlockUser clears the password counters of an account (all networks).
func (s *Service) UnlockUser(ctx context.Context, name string) error {
	k := userKey(name)
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_guard WHERE key = ? OR substr(key, 1, ?) = ?`, k, len(k)+1, k+"|")
	return err
}

func randRead(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}
