package repl

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

func authOn(t *testing.T, db *store.DB, skew time.Duration) *auth.Service {
	t.Helper()
	box, _ := secrets.NewBox(make([]byte, 32))
	s, err := auth.NewService(context.Background(), db, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.Argon = auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1, KeyLen: 32}
	s.Now = func() time.Time { return time.Now().Add(skew) }
	return s
}

// follow applies on b the changes of a it does not have.
func follow(t *testing.T, a, b *Store) {
	t.Helper()
	ctx := context.Background()
	_, seq, _ := b.Position(ctx)
	ch, err := a.ChangesAfter(ctx, seq, 1000)
	if err == nil {
		err = b.Apply(ctx, ch)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// Whatever the clocks of the nodes say, a session opened on a node cut off
// ends with the reset made on the primary: before or after the reset, before
// or after the reset reaches the node, and even when that node becomes primary
// at once. The session that asked for the reset, and those opened knowing it,
// go on.
func TestResetEndsSessionsOfACutNodeWhateverTheClocks(t *testing.T) {
	ctx := context.Background()
	const pw, newPW = "bob password 123", "another password 456"
	readonly, off, on := auth.RoleReadonly, true, false
	resets := map[string]func(s *auth.Service, u *auth.User, keep string) error{
		"password": func(s *auth.Service, u *auth.User, keep string) error { return s.SetPassword(ctx, u.ID, newPW, keep) },
		"factors":  func(s *auth.Service, u *auth.User, keep string) error { return s.ResetMFAExcept(ctx, u.ID, keep) },
		"role": func(s *auth.Service, u *auth.User, _ string) error {
			_, err := s.UpdateUser(ctx, u.ID, &readonly, nil)
			return err
		},
		"disabled": func(s *auth.Service, u *auth.User, _ string) error {
			if _, err := s.UpdateUser(ctx, u.ID, nil, &off); err != nil {
				return err
			}
			_, err := s.UpdateUser(ctx, u.ID, nil, &on)
			return err
		},
	}
	for name, reset := range resets {
		for _, skew := range []time.Duration{0, 5 * time.Minute, -5 * time.Minute} {
			adb, a := node(t)
			bdb, b := node(t)
			sa, sb := authOn(t, adb, 0), authOn(t, bdb, skew)
			u, err := sa.CreateUser(ctx, "bob", auth.RoleOperator, pw)
			if err != nil {
				t.Fatal(err)
			}
			b.SetRecording(ctx, false, 0)
			follow(t, a, b)
			open := func(s *auth.Service) (string, string) {
				token, se, err := s.CreateSession(ctx, u.ID, auth.LevelFull, "", "")
				if err != nil {
					t.Fatal(err)
				}
				return token, se.PublicID
			}
			kept, keptID := open(sa)
			ship(t, a, b)

			// The link is down.
			before, _ := open(sb)
			if err := reset(sa, u, keptID); err != nil {
				t.Fatal(err)
			}
			late, _ := open(sb)
			live := func(s *auth.Service, token string) bool {
				_, err := s.PeekSession(ctx, token)
				return err == nil
			}
			if !live(sb, before) || !live(sb, late) {
				t.Fatalf("%s %s: the node cut off cannot know the reset", name, skew)
			}
			// The account reaches B first: its sessions are over there, even
			// if A dies now.
			follow(t, a, b)
			if live(sb, before) || live(sb, late) {
				t.Errorf("%s %s: session alive on the node that received the reset", name, skew)
			}
			after, _ := open(sb)
			ship(t, b, a)
			ship(t, a, b)
			wantKept := name == "password" || name == "factors"
			for node, s := range map[string]*auth.Service{"primary": sa, "secondary": sb} {
				for what, c := range map[string]struct {
					token string
					want  bool
				}{"before": {before, false}, "late": {late, false}, "after": {after, true}, "kept": {kept, wantKept}} {
					if live(s, c.token) != c.want {
						t.Errorf("%s %s: session %q on the %s: %v, want %v", name, skew, what, node, !c.want, c.want)
					}
				}
			}
			if n := count(adb, `SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL`); int(n) != 1+b2i(wantKept) {
				t.Errorf("%s %s: %d sessions open on the primary", name, skew, n)
			}
		}
	}
}

// A node of an older version does not send the number of a session: it does not
// erase the one known here, and one of its own is judged as unnumbered.
func TestSessionsOfAnOlderNode(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	b.SetRecording(ctx, false, 0)
	for _, db := range []*store.DB{adb, bdb} {
		user(t, db, "u", "admin", "h", 1, 0)
	}
	exec(t, adb, `UPDATE users SET sessions_gen = 'g1', updated_at = 200`)
	session(t, adb, "numbered", "u", 300, 300)
	exec(t, adb, `UPDATE sessions SET user_gen = 'g1'`)
	a.ClearOutbox(ctx)
	session(t, bdb, "numbered", "u", 300, 400)
	session(t, bdb, "own", "u", 300, 300) // its version never got the reset
	exec(t, bdb, `UPDATE state_outbox SET row = json_remove(row, '$.user_gen')`)
	ship(t, b, a)
	if got := count(adb, `SELECT COUNT(*) FROM sessions WHERE id_hash = 'numbered' AND user_gen = 'g1' AND last_seen_at = 400 AND revoked_at IS NULL`); got != 1 {
		t.Error("number of a session lost")
	}
	if active(adb, "own") != 0 {
		t.Error("session opened without the reset accepted")
	}
}

// A lost change of an account applied again ends its sessions when it changes
// what opens them, not otherwise.
func TestReappliedAccountEndsItsSessions(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		row  string
		live int
	}{
		{`{"id":"u","webauthn_handle":"01","created_at":1,"username":"renamed","role":"admin","password_hash":"h","password_changed_at":1,"disabled":0,"updated_at":2,"sessions_gen":"g1"}`, 1},
		{`{"id":"u","webauthn_handle":"01","created_at":1,"username":"u","role":"admin","password_hash":"new","password_changed_at":9,"disabled":0,"updated_at":9,"sessions_gen":"g2"}`, 0},
		{`{"id":"u","webauthn_handle":"01","created_at":1,"username":"u","role":"admin","password_hash":"new","password_changed_at":9,"disabled":0,"updated_at":9}`, 0},
		{`{"id":"u","webauthn_handle":"01","created_at":1,"username":"u","role":"admin","password_hash":"h","password_changed_at":1,"disabled":0,"updated_at":9,"sessions_gen":"g2"}`, 0},
	} {
		db, s := node(t)
		user(t, db, "u", "admin", "h", 1, 0)
		exec(t, db, `UPDATE users SET sessions_gen = 'g1', sessions_kept = 's'`)
		session(t, db, "s", "u", 10, 10)
		if err := s.ApplyLocal(ctx, lostUser(c.row)); err != nil {
			t.Fatal(err)
		}
		got := count(db, `SELECT COUNT(*) FROM users WHERE sessions_gen = 'g1' AND sessions_kept = 's'`)
		if int(got) != c.live {
			t.Errorf("%s: session alive: %d, want %d", c.row, got, c.live)
		}
	}
}

func lostUser(row string) proto.Change {
	return proto.Change{Table: "users", PK: "u", Op: "upsert", Row: row}
}

// Back to an older version, which does not compare the numbers: the sessions
// they end are revoked first.
func TestDowngradeRevokesEndedSessions(t *testing.T) {
	ctx := context.Background()
	db, _ := node(t)
	user(t, db, "u", "admin", "h", 1, 0)
	session(t, db, "ended", "u", 10, 10)
	exec(t, db, `UPDATE users SET sessions_gen = 'g1', sessions_kept = 'kept'`)
	session(t, db, "kept", "u", 10, 10)
	if err := db.MigrateDown(ctx, 17, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	if active(db, "ended") != 0 || active(db, "kept") != 1 {
		t.Fatalf("active: ended %d, kept %d", active(db, "ended"), active(db, "kept"))
	}
}
