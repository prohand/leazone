package backup

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// fileV1 is the document of the first format.
type fileV1 struct {
	Format    string                      `yaml:"format"`
	Version   string                      `yaml:"version"`
	Schema    int                         `yaml:"schema"`
	CreatedAt time.Time                   `yaml:"createdAt"`
	Node      string                      `yaml:"node"`
	KDF       KDF                         `yaml:"kdf"`
	Key       string                      `yaml:"key"`
	MAC       string                      `yaml:"mac"`
	Tables    map[string][]map[string]any `yaml:"tables"`
}

// createV1 is Service.Create of Leazone 1.7.1.
func createV1(t *testing.T, s *Service, password string) []byte {
	t.Helper()
	ctx := context.Background()
	tables, err := s.Repl.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.dropUsedCodes(ctx, tables); err != nil {
		t.Fatal(err)
	}
	tables = normalizeTables(tables)
	schema, _ := s.DB.SchemaVersion(ctx)
	kdf := KDF{Name: "argon2id", Time: 1, MemoryKiB: 64, Threads: 4, Salt: base64.StdEncoding.EncodeToString(make([]byte, 16))}
	key, err := deriveKey(password, kdf)
	if err != nil {
		t.Fatal(err)
	}
	dek := s.Box.Key()
	sealed, err := seal(key, dek, []byte(purposeV1))
	if err != nil {
		t.Fatal(err)
	}
	mac, err := tablesMAC(dek, tables)
	if err != nil {
		t.Fatal(err)
	}
	body, err := encodeV1(&fileV1{Format: formatV1, Version: "1.7.1", Schema: schema, CreatedAt: time.Unix(1700000000, 0).UTC(),
		Node: "old", KDF: kdf, Key: sealed, MAC: mac, Tables: tables})
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte("# Sauvegarde Leazone\n# Les secrets sont chiffrés.\n"), body...)
}

// encodeV1 writes f as Leazone 1.7.1 did. Strings with a line break, a tab or leading
// or trailing white space are written double-quoted: yaml.v3 writes some of
// them as literal blocks that it cannot read back (e.g. a PEM certificate
// starting with an empty line, or a comment starting with a tab). Node.Encode
// itself re-reads its output, so these strings are first replaced by unique
// placeholders, then put back in the node tree with the double-quoted style.
func encodeV1(f *fileV1) ([]byte, error) {
	tok := make([]byte, 12)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	prefix := "leazone-placeholder-" + base64.RawURLEncoding.EncodeToString(tok) + "-"
	awkward := map[string]string{}
	cp := *f
	cp.Tables = make(map[string][]map[string]any, len(f.Tables))
	for name, rows := range f.Tables {
		out := make([]map[string]any, len(rows))
		for i, r := range rows {
			m := make(map[string]any, len(r))
			for k, v := range r {
				if str, ok := v.(string); ok && needsQuotes(str) {
					ph := fmt.Sprintf("%s%d", prefix, len(awkward))
					awkward[ph] = str
					v = ph
				}
				m[k] = v
			}
			out[i] = m
		}
		cp.Tables[name] = out
	}
	var n yaml.Node
	if err := n.Encode(&cp); err != nil {
		return nil, err
	}
	var restore func(n *yaml.Node)
	restore = func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode {
			if str, ok := awkward[n.Value]; ok {
				n.Value, n.Tag, n.Style = str, "!!str", yaml.DoubleQuotedStyle
			}
		}
		for _, c := range n.Content {
			restore(c)
		}
	}
	restore(&n)
	return yaml.Marshal(&n)
}

func needsQuotes(s string) bool {
	return s != strings.TrimSpace(s) || strings.ContainsAny(s, "\n\r\t")
}

// A file of Leazone 1.7.1 restores only when it is accepted, awkward strings
// included, and is reported as such.
func TestRestoreV1(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "hash", 100, 0)
	pem := "\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	if _, err := s.DB.Exec(`INSERT INTO block_policies(id, target_kind, target, enabled, comment, created_at, updated_at)
		VALUES ('a', 'network', 'a', 1, ?, 1, 1)`, pem); err != nil {
		t.Fatal(err)
	}
	file := createV1(t, s, testPassword)
	for _, dst := range []*Service{s, newService(t)} {
		dst.DB.Exec(`UPDATE block_policies SET comment = 'changed'`)
		if _, err := dst.RestoreWith(ctx, file, "un autre mot de passe", RestoreOptions{DryRun: true, AcceptOldFormat: true}); !errors.Is(err, ErrPassword) {
			t.Fatalf("wrong password: %v", err)
		}
		if _, err := dst.RestoreWith(ctx, []byte(strings.Replace(string(file), "network", "natwork", 1)), testPassword, RestoreOptions{DryRun: true, AcceptOldFormat: true}); !errors.Is(err, ErrPassword) {
			t.Fatalf("changed table: %v", err)
		}
		for _, dry := range []bool{true, false} {
			if _, err := dst.Restore(ctx, file, testPassword, dry); !errors.Is(err, ErrOldFormat) {
				t.Fatalf("old format not accepted, dry=%v: %v", dry, err)
			}
		}
		if got := one(t, dst.DB, `SELECT COUNT(*) FROM block_policies WHERE comment <> 'changed'`); got != "0" {
			t.Fatal("a refused file was restored")
		}
		res, err := dst.RestoreWith(ctx, file, testPassword, RestoreOptions{AcceptOldFormat: true})
		if err != nil {
			t.Fatal(err)
		}
		if !res.OldFormat || res.Node != "old" || !strings.Contains(res.Summary(), "ancien format") {
			t.Fatalf("result: %+v", res)
		}
		var got string
		if err := dst.DB.QueryRow(`SELECT comment FROM block_policies`).Scan(&got); err != nil || got != pem {
			t.Fatalf("comment %q %v", got, err)
		}
	}
}

// The tables of an old file are read before they are authenticated: whoever
// stores the copies can put a crafted text behind a genuine header. What it
// may build in memory is bounded. The texts of its header, not protected,
// reach a terminal without control characters.
func TestV1Bounds(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "hash", 100, 0)
	file := string(createV1(t, s, testPassword))
	head, _, _ := strings.Cut(file, "\ntables:")
	for name, body := range map[string]string{
		"inline list": "x: [" + strings.Repeat("a,", 4<<20) + "a]\n",
		"lists":       "x:\n  - " + strings.Repeat("- ", 9000) + "a\n" + strings.Repeat("  - a\n", 2<<20),
		"rare breaks": "x:\n" + strings.Repeat("  - a\u2028", 2<<20),
	} {
		start := time.Now()
		if _, err := s.RestoreWith(ctx, []byte(head+"\ntables:\n  "+body), testPassword, RestoreOptions{DryRun: true, AcceptOldFormat: true}); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: refused after %v", name, d)
		}
	}
	res, err := s.RestoreWith(ctx, []byte(strings.Replace(file, "node: old", `node: "o\x1b]0;pwned\x07ld"`, 1)), testPassword,
		RestoreOptions{DryRun: true, AcceptOldFormat: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(res.Node, "\x1b\x07") {
		t.Fatalf("node %q", res.Node)
	}
	// A header alone, without a table, is not a backup.
	if _, err := s.Restore(ctx, []byte(head), testPassword, true); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
}
