package backup

import (
	"context"
	"testing"
)

// Strings that yaml.v3 writes as literal blocks it cannot read back (PEM
// with a leading empty line, comment starting with a tab, lone newline)
// must survive a backup and a restore.
func TestBackupKeepsAwkwardStrings(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "hash", 100, 0)
	values := []string{
		"\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"\tindented\nsecond line",
		"\n",
		" leading space\nx",
		"trailing\n\n",
		"a\r\nb",
		"plain",
	}
	for i, v := range values {
		if _, err := s.DB.Exec(`INSERT INTO block_policies(id, target_kind, target, enabled, comment, created_at, updated_at)
			VALUES (?, 'network', ?, 1, ?, 1, 1)`, string(rune('a'+i)), string(rune('a'+i)), v); err != nil {
			t.Fatal(err)
		}
	}
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	s.DB.Exec(`UPDATE block_policies SET comment = 'changed'`)
	if _, err := s.Restore(ctx, file, testPassword, false); err != nil {
		t.Fatalf("restore: %v\n%s", err, file)
	}
	for i, v := range values {
		var got string
		if err := s.DB.QueryRow(`SELECT comment FROM block_policies WHERE id = ?`, string(rune('a'+i))).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != v {
			t.Errorf("comment %d: %q, want %q", i, got, v)
		}
	}
}
