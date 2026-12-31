package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/control"
	"github.com/prohand/leazone/internal/witness"
)

func TestClusterKeyCommands(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"cluster", "gen-key"}, &out, &errOut); code != 0 {
		t.Fatalf("gen-key: %d %s", code, errOut.String())
	}
	key := strings.TrimSpace(out.String())
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(key, "lzk2-"))
	if err != nil || len(b) != 32 || pki.WeakKey(key) || !pki.IsP384(key) {
		t.Fatalf("generated key %q", key)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cluster_key")
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEAZONE_CONFIG_DIR", dir)
	t.Setenv("LEAZONE_CLUSTER_KEY_FILE", path)
	out.Reset()
	if code := run([]string{"cluster", "witness-key"}, &out, &errOut); code != 0 {
		t.Fatalf("witness-key: %d %s", code, errOut.String())
	}
	wk := strings.TrimSpace(out.String())
	// The witness started with this key matches what the nodes derive.
	got, legacy, err := witness.ResolveKey(wk, "")
	if err != nil || legacy || got != wk {
		t.Fatalf("witness key %q: %v", wk, err)
	}
	if strings.Contains(wk, key) {
		t.Fatal("witness key shows the cluster key")
	}
}

// The key of a cluster created in the interface is only known by the node:
// it is asked for.
func TestWitnessKeyFromTheNode(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "leazone.sock")
	t.Setenv("LEAZONE_CONFIG_DIR", dir)
	t.Setenv("LEAZONE_DATA_DIR", dir)
	t.Setenv("LEAZONE_CONTROL_SOCKET", sock)
	var out, errOut bytes.Buffer
	if code := run([]string{"cluster", "witness-key"}, &out, &errOut); code != 1 || out.Len() > 0 || !strings.Contains(errOut.String(), "doit tourner") {
		t.Fatalf("without a node: %d %q %q", code, out.String(), errOut.String())
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	answer := control.Response{OK: true, Message: "lzw1-key"}
	if err := control.Serve(ctx, sock, func(_ context.Context, r control.Request) control.Response {
		if r.Cmd != "witness-key" {
			return control.Response{Message: "unexpected " + r.Cmd}
		}
		return answer
	}, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"cluster", "witness-key"}, &out, &errOut); code != 0 || out.String() != "lzw1-key\n" {
		t.Fatalf("witness-key: %d %q %q", code, out.String(), errOut.String())
	}
	answer = control.Response{Message: "pas de cluster"}
	errOut.Reset()
	if code := run([]string{"cluster", "witness-key"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "pas de cluster") {
		t.Fatalf("no cluster: %d %q", code, errOut.String())
	}
}

func TestRestrictExec(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leazone")
	if err := os.WriteFile(path, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := restrictExec(path); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o750 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
}

// "--flag value" is a flag with its value, not a positional argument:
// "restore --password-file pw.txt backup.yaml" restores backup.yaml.
func TestSplitFlags(t *testing.T) {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "")
	pw := fs.String("password-file", "", "")
	for _, args := range [][]string{
		{"--password-file", "pw.txt", "backup.yaml"},
		{"backup.yaml", "--password-file", "pw.txt", "--dry-run"},
		{"--dry-run", "--password-file=pw.txt", "backup.yaml"},
		{"-password-file", "pw.txt", "--", "backup.yaml"},
	} {
		*pw, *dry = "", false
		flags, pos := splitFlags(fs, args)
		if err := fs.Parse(flags); err != nil {
			t.Fatal(err)
		}
		pos = append(pos, fs.Args()...)
		if len(pos) != 1 || pos[0] != "backup.yaml" || *pw != "pw.txt" {
			t.Fatalf("%v: positional %v, password file %q", args, pos, *pw)
		}
	}
}

func TestBackupRejectsPositional(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"backup", "out.yaml"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "out.yaml") {
		t.Fatalf("backup out.yaml: %d %s", code, errOut.String())
	}
}
