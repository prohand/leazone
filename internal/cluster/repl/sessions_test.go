package repl

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

func session(t *testing.T, db *store.DB, id, userID string, created, seen int) {
	t.Helper()
	exec(t, db, `INSERT INTO sessions(id_hash, public_id, user_id, auth_level, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent)
		VALUES (?, ?, ?, 'full', 'c', ?, ?, 999999999999999, '', '')`, id, id, userID, created, seen)
}

// ship sends the outbox of a to b, as the nodes do.
func ship(t *testing.T, a, b *Store) {
	t.Helper()
	ctx := context.Background()
	idsOut, rows, err := a.Outbox(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return
	}
	if err := b.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := a.AckOutbox(ctx, idsOut[len(idsOut)-1]); err != nil {
		t.Fatal(err)
	}
}

func active(db *store.DB, id string) int {
	return int(count(db, `SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND id_hash = '`+id+`'`))
}

// A session deleted on one node stays so, however much it is used on a node
// cut off, by the shipments as by the full exchange.
func TestDeletedSessionStaysDeleted(t *testing.T) {
	ctx := context.Background()
	for _, full := range []bool{false, true} {
		adb, a := node(t)
		bdb, b := node(t)
		b.SetRecording(ctx, false, 0)
		for _, db := range []*store.DB{adb, bdb} {
			user(t, db, "u", "admin", "h", 1, 0)
			session(t, db, "s", "u", 10, 10)
		}
		a.ClearOutbox(ctx)
		b.ClearOutbox(ctx)
		exec(t, adb, `DELETE FROM sessions WHERE id_hash = 's'`)
		exec(t, bdb, `UPDATE sessions SET last_seen_at = 99999999999999 WHERE id_hash = 's'`) // long after
		if full {
			fa, err := a.FullState(ctx)
			if err != nil {
				t.Fatal(err)
			}
			fb, _ := b.FullState(ctx)
			if err := a.ApplyFullState(ctx, fb); err != nil {
				t.Fatal(err)
			}
			if err := b.ApplyFullState(ctx, fa); err != nil {
				t.Fatal(err)
			}
		} else {
			ship(t, b, a)
			ship(t, a, b)
		}
		if active(adb, "s")+active(bdb, "s") != 0 {
			t.Fatalf("full=%v: deleted session active: %d %d", full, active(adb, "s"), active(bdb, "s"))
		}
	}
}

// A session opened on a node cut off, before a reset made on the primary,
// ends on both nodes when they meet again. One opened after goes on.
func TestSessionOpenedBeforeAReset(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	b.SetRecording(ctx, false, 0)
	for _, db := range []*store.DB{adb, bdb} {
		user(t, db, "u", "admin", "h", 1, 0)
		session(t, db, "known", "u", 10, 10)
	}
	a.ClearOutbox(ctx)
	b.ClearOutbox(ctx)
	session(t, bdb, "before", "u", 100, 100)
	session(t, bdb, "after", "u", 300, 300)
	exec(t, adb, `UPDATE users SET password_hash = 'new', password_changed_at = 200, updated_at = 200`) // keeps the session "known"
	ship(t, b, a)
	ship(t, a, b)
	for id, want := range map[string]int{"known": 1, "before": 0, "after": 1} {
		if active(adb, id) != want || active(bdb, id) != want {
			t.Errorf("session %s: active %d and %d, want %d", id, active(adb, id), active(bdb, id), want)
		}
	}
	// The other way, a secondary takes what the primary kept.
	session(t, adb, "kept", "u", 150, 150)
	exec(t, bdb, `UPDATE users SET password_changed_at = 200, updated_at = 200`)
	ship(t, a, b)
	if active(bdb, "kept") != 1 {
		t.Fatal("session kept by the primary refused by the secondary")
	}
}

// The mark of a spent recovery code or TOTP counter is never removed by the
// other node: the reset that removed it there may be lost.
func TestSpentCodesStaySpent(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	for _, db := range []*store.DB{adb, bdb} {
		exec(t, db, `INSERT INTO recovery_usage(code_id, used_at) VALUES ('c1', 1)`)
		exec(t, db, `INSERT INTO totp_usage(user_id, last_counter) VALUES ('u', 42)`)
	}
	b.ClearOutbox(ctx)
	exec(t, bdb, `DELETE FROM recovery_usage`)
	exec(t, bdb, `DELETE FROM totp_usage`)
	if n := count(bdb, `SELECT COUNT(*) FROM state_outbox`); n != 0 {
		t.Fatalf("%d deletions to send", n)
	}
	// As an older node still sends them.
	exec(t, bdb, `INSERT INTO state_outbox(tbl, op, row) VALUES ('recovery_usage', 'delete', '{"code_id":"c1"}'), ('totp_usage', 'delete', '{"user_id":"u"}')`)
	ship(t, b, a)
	if count(adb, `SELECT COUNT(*) FROM recovery_usage`) != 1 || count(adb, `SELECT COUNT(*) FROM totp_usage`) != 1 {
		t.Fatal("spent code usable again")
	}
}

// The failures of an address fade on both nodes: the other one, which keeps the
// larger of two counters, does not bring the old value back.
func TestFadedLoginCounterOnBothNodes(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	box, err := secrets.NewBox(secrets.NewDEK())
	if err != nil {
		t.Fatal(err)
	}
	svc, err := auth.NewService(ctx, adb, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	svc.Now = func() time.Time { return now }
	key := auth.IPKey("192.0.2.7")
	for range 10 {
		if err := svc.GuardFail(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	ship(t, a, b)
	now = now.Add(12 * time.Hour)
	if err := svc.GuardFail(ctx, key); err != nil {
		t.Fatal(err)
	}
	ship(t, a, b)
	ship(t, b, a)
	for name, db := range map[string]*store.DB{"a": adb, "b": bdb} {
		if n := count(db, `SELECT failures FROM login_guard WHERE key = 'ip:192.0.2.7'`); n != 1 {
			t.Errorf("node %s: %d failures, want 1", name, n)
		}
	}
}
