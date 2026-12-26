package repl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/store"
)

func user(t *testing.T, db *store.DB, id, role, hash string, changed int, disabled int) {
	t.Helper()
	exec(t, db, `INSERT INTO users(id, username, role, password_hash, webauthn_handle, disabled, created_at, updated_at, password_changed_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`, id, id, role, hash, []byte(id), disabled, changed, changed)
}

func userState(t *testing.T, db *store.DB, id string) string {
	t.Helper()
	var role, hash string
	var disabled int
	if err := db.QueryRow(`SELECT role, password_hash, disabled FROM users WHERE id = ?`, id).Scan(&role, &hash, &disabled); err != nil {
		return "none"
	}
	return fmt.Sprintf("%s %s %d", role, hash, disabled)
}

// lose saves the current rows of a former primary as conflicts of s.
func lose(t *testing.T, s *Store, db *store.DB, changes []proto.Change) {
	t.Helper()
	for i, c := range changes {
		exec(t, db, `INSERT INTO conflicts(id, epoch, seq, tbl, pk, op, row, detected_at) VALUES (?, 1, ?, ?, ?, ?, ?, 1)`,
			fmt.Sprintf("c%02d", i), i+1, c.Table, c.PK, c.Op, nullIfEmpty(c.Row))
	}
}

// A lost change re-applied does not give back an access removed since on the
// primary; the rest is applied. The three ways in follow the same rules.
func TestReapplyGivesNoAccessBack(t *testing.T) {
	ctx := context.Background()
	fdb, former := node(t)
	user(t, fdb, "root", "admin", "h", 1, 0)
	user(t, fdb, "demoted", "admin", "chosen", 5, 0)
	user(t, fdb, "deleted", "admin", "chosen", 5, 0)
	user(t, fdb, "changed", "operator", "newer on the former", 90, 0)
	exec(t, fdb, `INSERT INTO api_tokens(id, user_id, name, prefix, secret_hash, scope, created_at) VALUES ('t-new', 'root', 'n', 'p1', 's', 'write', 1)`)
	exec(t, fdb, `INSERT INTO api_tokens(id, user_id, name, prefix, secret_hash, scope, created_at, revoked_at) VALUES ('t-old', 'root', 'n', 'p2', 's', 'write', 1, 7)`)
	exec(t, fdb, `INSERT INTO totp(user_id, secret_enc, confirmed_at, created_at) VALUES ('demoted', 'x', 1, 1)`)
	exec(t, fdb, `INSERT INTO settings(key, value, updated_at) VALUES ('security', '{"mfaRequiredFor":"none"}', 1), ('dns', '{"cacheSize":7}', 1)`)
	exec(t, fdb, `INSERT INTO tsig_keys(id, name, algorithm, secret_enc, created_at, updated_at) VALUES ('k', 'k', 'hmac-sha256', 'x', 1, 1)`)
	exec(t, fdb, `INSERT INTO zones(id, name, kind, ttl, soa_primary_ns, soa_admin_email, soa_refresh, soa_retry, soa_expire, soa_minimum, serial, created_at, updated_at, transfer)
		VALUES ('z1', 'a.lan', 'primary', 77, 'ns', 'a', 1, 1, 1, 1, 1, 1, 1, '{"networks":["10.0.0.0/8"]}')`)
	lost, err := former.ChangesAfter(ctx, 0)
	if err != nil || len(lost) == 0 {
		t.Fatal(err)
	}

	for _, way := range []string{"all", "batch", "one by one"} {
		db, s := node(t)
		user(t, db, "root", "admin", "h", 1, 0)
		user(t, db, "demoted", "readonly", "reset", 50, 1)
		user(t, db, "changed", "admin", "older", 10, 0)
		exec(t, db, `INSERT INTO api_tokens(id, user_id, name, prefix, secret_hash, scope, created_at) VALUES ('t-old', 'root', 'n', 'p2', 's', 'write', 1)`)
		exec(t, db, `INSERT INTO settings(key, value, updated_at) VALUES ('security', '{"mfaRequiredFor":"all"}', 1)`)
		lose(t, s, db, lost)
		switch way {
		case "all":
			if n, err := s.ReapplyAll(ctx); err != nil || n != len(lost)-4 {
				t.Fatalf("%d of %d: %v", n, len(lost), err)
			}
			if n := count(db, `SELECT COUNT(*) FROM conflicts WHERE status = 'pending' AND tbl IN ('api_tokens', 'totp', 'settings', 'tsig_keys')`); n != 4 {
				t.Fatalf("%d access changes pending", n)
			}
		case "batch":
			if err := s.ApplyLocalBatch(ctx, lost); err != nil {
				t.Fatal(err)
			}
		default:
			refused := 0
			for i, c := range lost {
				err := s.Reapply(ctx, fmt.Sprintf("c%02d", i))
				if errors.Is(err, ErrAccessChange) {
					refused++
					err = s.ApplyLocal(ctx, c)
					if !errors.Is(err, ErrAccessChange) {
						t.Fatalf("ApplyLocal %+v: %v", c, err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			if refused != 4 {
				t.Fatalf("%d refused", refused)
			}
		}
		for id, want := range map[string]string{"demoted": "readonly reset 1", "deleted": "admin chosen 1", "changed": "operator newer on the former 0", "root": "admin h 0"} {
			if got := userState(t, db, id); got != want {
				t.Errorf("%s: %s: %q, want %q", way, id, got, want)
			}
		}
		for q, want := range map[string]int{
			`SELECT COUNT(*) FROM api_tokens WHERE id = 't-new'`:                          0,
			`SELECT revoked_at FROM api_tokens WHERE id = 't-old'`:                        7,
			`SELECT COUNT(*) FROM totp`:                                                   0,
			`SELECT COUNT(*) FROM tsig_keys`:                                              0,
			`SELECT COUNT(*) FROM settings WHERE key = 'security' AND value LIKE '%all%'`: 1,
			`SELECT COUNT(*) FROM settings WHERE key = 'dns' AND value LIKE '%7%'`:        1,
			`SELECT COUNT(*) FROM zones WHERE ttl = 77 AND transfer = ''`:                 1,
		} {
			if got := count(db, q); int(got) != want {
				t.Errorf("%s: %s: %d, want %d", way, q, got, want)
			}
		}
	}
}

// The conflicts shown carry no hash nor sealed value.
func TestConflictsRedacted(t *testing.T) {
	for _, c := range []struct{ table, row, gone, kept string }{
		{"users", `{"id":"u","password_hash":"$argon2id$x","role":"admin"}`, "argon2id", "admin"},
		{"totp", `{"user_id":"u","secret_enc":"v1:abc"}`, "v1:abc", `"u"`},
		{"settings", `{"key":"notify","value":"{\"channels\":[{\"name\":\"mail\",\"secretEnc\":\"v1:abc\"}]}"}`, "v1:abc", "mail"},
		{"settings", `{"key":"general","value":"{\"backupPasswordSealed\":\"v1:abc\",\"publicUrl\":\"https://x\"}"}`, "v1:abc", "https://x"},
	} {
		got := Conflict{Table: c.table, Row: c.row}.Redacted().Row
		if strings.Contains(got, c.gone) || !strings.Contains(got, c.kept) || !strings.Contains(got, redacted) || !json.Valid([]byte(got)) {
			t.Errorf("%s: %s", c.table, got)
		}
	}
	if got := (Conflict{Table: "users", Op: "delete"}).Redacted().Row; got != "" {
		t.Errorf("deletion: %q", got)
	}
}

// An identity refused on the primary stays refused: a lost change neither
// forgets it, nor fails because the former primary refused it too.
func TestReapplyKeepsSSORefusals(t *testing.T) {
	ctx := context.Background()
	const add = `INSERT INTO sso_refusals(id, issuer, subject, username, reason, created_at) VALUES (?, 'https://sso', ?, 'x', 'unlinked', 1)`
	fdb, former := node(t)
	exec(t, fdb, add, "r1", "same")
	exec(t, fdb, add, "r2", "new")
	exec(t, fdb, add, "r3", "forgotten")
	exec(t, fdb, `DELETE FROM sso_refusals WHERE id = 'r3'`)
	lost, err := former.ChangesAfter(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	db, s := node(t)
	exec(t, db, add, "p1", "same")
	exec(t, db, add, "r3", "forgotten")
	lose(t, s, db, lost)
	if _, err := s.ReapplyAll(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(db, `SELECT COUNT(DISTINCT subject) FROM sso_refusals`); n != 3 {
		t.Fatalf("%d identities refused", n)
	}
	if n := count(db, `SELECT COUNT(*) FROM sso_refusals`); n != 3 {
		t.Fatalf("%d rows", n)
	}
}
