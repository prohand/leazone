package backup

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Nothing of the configuration is readable without the password.
func TestBackupIsEncrypted(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "alice", "admin", "argon2-hash-of-alice", 100, 0)
	addZone(t, s, "z1", "interne.lan", "")
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"alice", "argon2-hash", "interne.lan", "users", base64.StdEncoding.EncodeToString(s.Box.Key())} {
		if strings.Contains(string(file), v) {
			t.Errorf("%q in clear in the file:\n%.600s", v, file)
		}
	}
	if !strings.Contains(string(file), "format: "+Format) {
		t.Fatalf("no format:\n%.600s", file)
	}
	// A download that changes the line ends does not break it.
	if _, err := s.Restore(ctx, []byte(strings.ReplaceAll(string(file), "\n", "\r\n")), testPassword, true); err != nil {
		t.Fatal(err)
	}
}

// Each field of the header is authenticated with the data.
func TestBackupHeaderIsAuthenticated(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "h", 100, 0)
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	head, body, _ := split(file, "data", maxHeader)
	for name, change := range map[string]func(h *header){
		"date":    func(h *header) { h.CreatedAt = h.CreatedAt.AddDate(0, 1, 0) },
		"node":    func(h *header) { h.Node = "other" },
		"version": func(h *header) { h.Version = "9.9.9" },
		"schema":  func(h *header) { h.Schema-- },
		"nothing": func(*header) {},
	} {
		var h header
		if err := yaml.Unmarshal(head, &h); err != nil {
			t.Fatal(err)
		}
		change(&h)
		b, _ := yaml.Marshal(h)
		_, err := s.Restore(ctx, append(b, body...), testPassword, true)
		if name == "nothing" && err != nil || name != "nothing" && !errors.Is(err, ErrPassword) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A format to come is not "not a backup".
	if _, err := s.Restore(ctx, []byte(strings.Replace(string(file), Format, "leazone-backup/3", 1)), testPassword, true); !errors.Is(err, ErrNewerSchema) {
		t.Fatal(err)
	}
}

// Whoever knows the data key (an old backup and its password) can neither
// read a new file nor pass a forged one off as made with the password.
func TestDataKeyDoesNotOpenBackups(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "h", 100, 0)
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	dek := s.Box.Key()
	head, body, _ := split(file, "data", maxHeader)
	var h header
	if err := yaml.Unmarshal(head, &h); err != nil {
		t.Fatal(err)
	}
	aad, _ := h.aad()
	_, data, _ := strings.Cut(string(body), "\n")
	if _, err := open(dek, strings.Join(strings.Fields(data), ""), aad); err == nil {
		t.Fatal("the data key opens the file")
	}
	// The key of an old file, made with the same password, in a new header.
	old := createV1(t, s, testPassword)
	oldHead, _, _ := split(old, "tables", maxHeaderV1)
	var o header
	if err := yaml.Unmarshal(oldHead, &o); err != nil {
		t.Fatal(err)
	}
	h.KDF, h.Key = o.KDF, o.Key
	aad, _ = h.aad()
	data, _ = seal(dek, []byte("forged"), aad)
	b, _ := yaml.Marshal(h)
	if _, err := s.Restore(ctx, append(b, "data: |\n  "+data+"\n"...), testPassword, true); !errors.Is(err, ErrPassword) {
		t.Fatal(err)
	}
}
