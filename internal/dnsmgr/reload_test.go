package dnsmgr

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/store"
)

func TestReloadPause(t *testing.T) {
	for _, c := range []struct{ since, took, want time.Duration }{
		{0, 50 * time.Millisecond, 0}, // small configuration: never waits
		{0, time.Second, time.Second},
		{600 * time.Millisecond, time.Second, 400 * time.Millisecond},
		{time.Hour, time.Second, 0},
		{0, time.Minute, reloadMinGap},
	} {
		if got := reloadPause(c.since, c.took); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

// Changes made at the same time share reloads, and each is served when its
// Reload returns.
func TestReloadShared(t *testing.T) {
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
	z, err := m.Store.CreateZone(ctx, dnsconf.ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("h%d", i)
			if _, err := m.Store.CreateRecord(ctx, z.ID, dnsconf.RecordInput{Name: name, Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.1"}}); err != nil {
				t.Error(err)
				return
			}
			if err := m.Reload(ctx); err != nil {
				t.Error(err)
			}
			if r := m.Engine.Lookup(ctx, name+".maison.lan", dns.TypeA, netip.Addr{}); r.Rcode != "NOERROR" {
				t.Errorf("%s not served after its reload: %+v", name, r)
			}
		}()
	}
	wg.Wait()
	// Held by a reload in progress: those who come meanwhile ask for one.
	m.mu.Lock()
	for range 10 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = m.Reload(ctx) }()
	}
	time.Sleep(100 * time.Millisecond)
	m.nextMu.Lock()
	shared := m.next != nil
	m.nextMu.Unlock()
	m.mu.Unlock()
	wg.Wait()
	if !shared || m.next != nil {
		t.Fatalf("shared %v, next %v", shared, m.next)
	}
}
