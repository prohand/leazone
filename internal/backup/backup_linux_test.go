package backup

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A daily backup that cannot be written in full leaves nothing behind, and
// what an earlier stop left is removed.
func TestAutoLeavesNoPartialFile(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "h", 100, 0)
	s.Now = func() time.Time { return time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC) }
	dir := t.TempDir()
	if err := os.MkdirAll(AutoDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(AutoDir(dir), "leazone-20260520.yaml.tmp"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A limit on the size of files stands for a full disk.
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	lim := old
	lim.Cur = 200
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Skip(err)
	}
	_, err := s.Auto(ctx, dir, testPassword)
	if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); rerr != nil {
		t.Fatal(rerr)
	}
	if err == nil {
		t.Fatal("the write should fail")
	}
	if l, _ := os.ReadDir(AutoDir(dir)); len(l) != 0 {
		t.Fatalf("left behind: %v", l)
	}
	if path, err := s.Auto(ctx, dir, testPassword); err != nil || path == "" {
		t.Fatalf("next try: %q %v", path, err)
	}
}
