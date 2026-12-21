package backup

import (
	"context"
	"strings"
	"testing"
)

// TSIG keys (secret still sealed) and the zone limit of API tokens are part
// of the backup and come back with a restore.
func TestBackupTSIGKeysAndZoneTokens(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "hash", 100, 0)
	addToken(t, s, "tk", "admin")
	if _, err := s.DB.Exec(`UPDATE api_tokens SET zones = '["z1"]' WHERE id = 'tk'`); err != nil {
		t.Fatal(err)
	}
	sealed := s.Box.Seal([]byte("secret"), "tsig:k1")
	if _, err := s.DB.Exec(`INSERT INTO tsig_keys(id, name, algorithm, secret_enc, zones, names, types, created_at, updated_at)
		VALUES ('k1', 'cert-manager', 'hmac-sha256', ?, '["z1"]', '[]', '["TXT"]', 1, 1)`, sealed); err != nil {
		t.Fatal(err)
	}
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	s = newService(t) // a new install: everything comes back
	if res, err := s.Restore(ctx, file, testPassword, false); err != nil || len(res.TSIGKeys) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	var enc, types, zones string
	if err := s.DB.QueryRow(`SELECT secret_enc, types FROM tsig_keys WHERE id = 'k1'`).Scan(&enc, &types); err != nil {
		t.Fatalf("key not restored: %v", err)
	}
	if pt, err := s.Box.Open(enc, "tsig:k1"); err != nil || string(pt) != "secret" || types != `["TXT"]` {
		t.Fatalf("key: %q %v %s", pt, err, types)
	}
	if err := s.DB.QueryRow(`SELECT zones FROM api_tokens WHERE id = 'tk'`).Scan(&zones); err != nil || zones != `["z1"]` {
		t.Fatalf("token zones: %q %v", zones, err)
	}
}

// On the same installation a TSIG key deleted since the backup does not come
// back; the dry run and the restore both name it.
func TestRestoreKeepsDeletedTSIGKeyDeleted(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "hash", 100, 0)
	if _, err := s.DB.Exec(`INSERT INTO tsig_keys(id, name, algorithm, secret_enc, zones, names, types, created_at, updated_at) VALUES
		('k1', 'kept', 'hmac-sha256', 'x', '[]', '[]', '[]', 1, 1), ('k2', 'leaked', 'hmac-sha256', 'x', '[]', '[]', '[]', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`DELETE FROM tsig_keys WHERE id = 'k2'`); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		res, err := s.Restore(ctx, file, testPassword, dry)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.TSIGKeys) != 1 || res.TSIGKeys[0] != "leaked" || !strings.Contains(res.Summary(), "leaked") || res.Tables["tsig_keys"] != 1 {
			t.Fatalf("dry=%v: %+v %q", dry, res, res.Summary())
		}
	}
	var got string
	if err := s.DB.QueryRow(`SELECT group_concat(name) FROM tsig_keys`).Scan(&got); err != nil || got != "kept" {
		t.Fatalf("keys: %q %v", got, err)
	}
}
