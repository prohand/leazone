//go:build linux

package secrets

import (
	"bytes"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

// A full disk at the first start leaves no partial key: the next start works.
func TestMasterKeyWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "master.key")
	// Files limited to 10 bytes: the write of the key stops in the middle.
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Fatal(err)
	}
	small := lim
	small.Cur = 10
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &small); err != nil {
		t.Fatal(err)
	}
	_, err := LoadOrCreateMasterKey(path)
	if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); rerr != nil {
		t.Fatal(rerr)
	}
	if err == nil {
		t.Fatal("write failure not reported")
	}
	key, err := LoadOrCreateMasterKey(path)
	if err != nil || len(key) != 32 {
		t.Fatalf("next start: %d bytes, %v", len(key), err)
	}
	again, err := LoadOrCreateMasterKey(path)
	if err != nil || !bytes.Equal(key, again) {
		t.Fatalf("key changed (%v)", err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", st.Mode(), err)
	}
	if l, _ := os.ReadDir(filepath.Dir(path)); len(l) != 1 {
		t.Fatalf("files left: %v", l)
	}
}
