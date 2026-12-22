package repl

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/prohand/leazone/internal/cluster/proto"
)

// The pages of the state hold every row once, within the size asked, the
// audit log and the history last, and give the same result as the whole.
func TestStatePages(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	b.SetRecording(ctx, false, 0)
	for i := range 40 {
		auditRow(t, adb, fmt.Sprintf("e%02d", i))
		exec(t, adb, `INSERT INTO login_guard(key, failures, locked_until, updated_at) VALUES (?, 5, 9999, 100)`, fmt.Sprintf("ip:%d", i))
		exec(t, adb, `INSERT INTO webauthn_usage(credential_id, sign_count, last_used_at) VALUES (?, 3, 100)`, []byte{1, byte(i)})
		exec(t, adb, `INSERT INTO totp_usage(user_id, last_counter) VALUES (?, 42)`, fmt.Sprintf("u%d", i))
	}
	exec(t, bdb, `INSERT INTO login_guard(key, failures, locked_until, updated_at) VALUES ('ip:7', 5, 9999, 100)`)
	exec(t, adb, `DELETE FROM login_guard WHERE key IN ('ip:7', 'ip:8')`)
	all, err := a.FullState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const size = 2000
	apply, err := b.FullStateMerger(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []proto.StateRow
	pages, audit := 0, false
	for at := ""; ; pages++ {
		rows, next, err := a.StatePage(ctx, at, size)
		if err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(rows); len(raw) > size+2 {
			t.Fatalf("page of %d bytes", len(raw))
		}
		for _, r := range rows {
			if r.Table != "audit_log" && audit {
				t.Fatalf("%s after the audit log", r.Table)
			}
			audit = audit || r.Table == "audit_log"
		}
		if err := apply(ctx, rows); err != nil {
			t.Fatal(err)
		}
		got = append(got, rows...)
		if at = next; at == "" {
			break
		}
	}
	if pages < 5 || len(got) != len(all) || len(got) != 40*4 {
		t.Fatalf("%d rows in %d pages, %d at once", len(got), pages, len(all))
	}
	if count(bdb, `SELECT COUNT(*) FROM audit_log`) != 40 || count(bdb, `SELECT COUNT(*) FROM login_guard`) != 38 ||
		count(bdb, `SELECT COUNT(*) FROM webauthn_usage`) != 40 {
		t.Fatal("rows missing")
	}
	// A row larger than a page goes alone.
	if rows, next, err := a.StatePage(ctx, "", 1); err != nil || len(rows) != 1 || next == "" {
		t.Fatalf("%d rows, next %q, %v", len(rows), next, err)
	}
	for _, bad := range []string{"x", "users:1", "sessions:x"} {
		if _, _, err := a.StatePage(ctx, bad, size); err == nil {
			t.Fatalf("page %q accepted", bad)
		}
	}
}
