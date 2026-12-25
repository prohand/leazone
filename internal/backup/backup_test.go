package backup

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"testing"
	"time"
)

// KDF parameters come from the file: absurd costs are refused before any
// Argon2 computation (also for a dry run).
func TestKDFBounds(t *testing.T) {
	salt := base64.StdEncoding.EncodeToString(make([]byte, 16))
	ok := KDF{Name: "argon2id", Time: 1, MemoryKiB: 64, Threads: 1, Salt: salt}
	if _, err := deriveKey("password", ok); err != nil {
		t.Fatal(err)
	}
	for _, k := range []KDF{
		{Name: "argon2id", Time: 1, MemoryKiB: 4 << 20, Threads: 1, Salt: salt},
		{Name: "argon2id", Time: 1, MemoryKiB: 64, Threads: 255, Salt: salt},
		{Name: "argon2id", Time: 20, MemoryKiB: 64, Threads: 1, Salt: salt},
	} {
		if _, err := deriveKey("password", k); !errors.Is(err, ErrFormat) {
			t.Fatalf("%+v accepted", k)
		}
	}
}

// Backups of days to come (clock wrong for a while) do not push out the real
// ones.
func TestAutoKeepsRealDays(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "h", 100, 0)
	dir := t.TempDir()
	day := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return day }
	for range AutoKeep {
		if _, err := s.Auto(ctx, dir, testPassword); err != nil {
			t.Fatal(err)
		}
		day = day.AddDate(0, 0, 1)
	}
	day = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for i := range AutoKeep {
		path, err := s.Auto(ctx, dir, testPassword)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("day %d: %v", i, err)
		}
		day = day.AddDate(0, 0, 1)
	}
	list, err := ListAuto(dir)
	if err != nil || len(list) != AutoKeep || list[0].Name != "leazone-20260607.yaml" || list[AutoKeep-1].Name != "leazone-20260601.yaml" {
		t.Fatalf("%+v %v", list, err)
	}
}
