package dnsmgr

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/store"
)

func TestRetryDelay(t *testing.T) {
	if retryDelay(1) != reloadRetryMin || retryDelay(2) != 2*reloadRetryMin || retryDelay(100) != reloadRetryMax {
		t.Fatalf("retry delays: %v %v %v", retryDelay(1), retryDelay(2), retryDelay(100))
	}
}

// The first look at the role after a promotion moves the limit of the update
// signatures to that moment, the next ones do not.
func TestNoteRole(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := New(nil, dnssrv.New(log, 0), noIfaces{}, log)
	if m.noteRole() {
		t.Fatal("no cluster")
	}
	err := errors.New("secondary")
	m.BeginWrite = func() (func(), error) { return func() {}, err }
	for i, c := range []struct {
		err  error
		told bool
	}{{nil, false}, {err, true}, {err, true}, {nil, true}, {nil, false}} {
		if err = c.err; m.noteRole() != c.told {
			t.Fatalf("step %d: want %v", i, c.told)
		}
	}
}

// A ReloadSoon reload that fails (database error) is tried again.
func TestReloadSoonRetriesAfterFailure(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	m := New(dnsconf.New(db), dnssrv.New(log, freePort(t)), noIfaces{}, log)
	t.Cleanup(m.Engine.Close)
	if _, err := m.Store.CreateZone(ctx, dnsconf.ZoneInput{Name: "maison.lan"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE zones RENAME TO zones_off`); err != nil {
		t.Fatal(err)
	}
	m.ReloadSoon()
	time.Sleep(reloadDelay + 300*time.Millisecond) // the reload has failed
	if _, err := db.ExecContext(ctx, `ALTER TABLE zones_off RENAME TO zones`); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r := m.Engine.Lookup(ctx, "maison.lan", dns.TypeSOA, netip.Addr{}); r.Source == dnssrv.SourceLocal {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the failed reload was not tried again")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
