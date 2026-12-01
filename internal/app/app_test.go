package app

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/store"
)

// Before the cluster node sets its policy, a cluster node hands out no
// address and serves no client on its own initiative.
func TestHoldDHCPAllocatesNothing(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(t.TempDir(), "leazone.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	e, err := dhcpsrv.NewEngine(ctx, db, log)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Owns("s", 1) || !e.Serves(0) {
		t.Fatal("default policy changed: update this test")
	}
	holdDHCP(e)
	for b := 0; b < 256; b++ {
		if e.Serves(byte(b)) {
			t.Fatalf("bucket %d served", b)
		}
	}
	if e.Owns("s", 1) {
		t.Fatal("new addresses handed out before the cluster started")
	}
}
