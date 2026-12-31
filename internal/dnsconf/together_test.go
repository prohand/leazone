package dnsconf

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/store"
)

// together runs the calls at the same time.
func together(calls ...func() error) error {
	errs := make([]error, len(calls))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, f := range calls {
		wg.Go(func() {
			<-start
			errs[i] = f()
		})
	}
	close(start)
	wg.Wait()
	return errors.Join(errs...)
}

// Two parts of a zone, or the two switches of an interface, changed at the same
// time: both are kept, and the serial only goes up.
func TestChangesTogetherAreKept(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	z, _ = s.Zone(ctx, z.ID)
	for i := range 20 {
		ttl, soa, on := uint32(1000+i), z.SOA, i%2 == 0
		soa.Refresh = uint32(4000 + i)
		err := together(
			func() error { _, err := s.UpdateZone(ctx, z.ID, &ttl, nil); return err },
			func() error { _, err := s.UpdateZone(ctx, z.ID, nil, &soa); return err },
			func() error {
				_, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: fmt.Sprint("r", i), Type: "A", Data: RecordData{IP: "10.0.0.1"}})
				return err
			},
			func() error { _, err := s.SetInterface(ctx, "eth0", &on, nil); return err },
			func() error { _, err := s.SetInterface(ctx, "eth0", nil, &on); return err },
		)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Zone(ctx, z.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.TTL != ttl || got.SOA.Refresh != soa.Refresh || got.Serial != z.Serial+uint32(3*(i+1)) {
			t.Fatalf("round %d: TTL %d want %d, refresh %d want %d, serial %d want %d", i, got.TTL, ttl, got.SOA.Refresh, soa.Refresh,
				got.Serial, z.Serial+uint32(3*(i+1)))
		}
		all, err := s.InterfaceSettings(ctx)
		if x := all["eth0"]; err != nil || x.DNSEnabled != on || x.DHCPEnabled != on {
			t.Fatalf("round %d: interface %+v, want both %v", i, x, on)
		}
	}
}

// A record saved as it is changes nothing. Saved by several at the same time,
// each one is told what it replaced: no change is missed.
func TestChangeRecordTellsBefore(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	z, _ := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	in := func(ip string) RecordInput { return RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: ip}} }
	r, err := s.CreateRecord(ctx, z.ID, in("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	any := func(*Record) error { return nil }
	was, _ := s.Zone(ctx, z.ID)
	if before, _, err := s.ChangeRecord(ctx, z.ID, r.ID, in("10.0.0.1"), any); err != nil || before != nil {
		t.Fatalf("saved as it is: %+v %v", before, err)
	}
	if now, _ := s.Zone(ctx, z.ID); now.Serial != was.Serial {
		t.Fatalf("saved as it is: serial %d, then %d", was.Serial, now.Serial)
	}
	for i := range 20 {
		var mu sync.Mutex
		changes := 0
		set := func(ip string) func() error {
			return func() error {
				before, _, err := s.ChangeRecord(ctx, z.ID, r.ID, in(ip), any)
				if before != nil {
					mu.Lock()
					defer mu.Unlock()
					changes++
				}
				return err
			}
		}
		was, _ := s.Zone(ctx, z.ID)
		if err := together(set("10.0.0.1"), set("10.0.0.2"), set("10.0.0.1")); err != nil {
			t.Fatal(err)
		}
		if now, _ := s.Zone(ctx, z.ID); int(now.Serial-was.Serial) != changes {
			t.Fatalf("round %d: %d changes told, %d made", i, changes, now.Serial-was.Serial)
		}
	}
}

// The zone is deleted while one of its records is added, changed or deleted: it
// is not found, and not an internal error.
func TestZoneDeletedMeanwhile(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	in := RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "10.0.0.1"}}
	for _, what := range []string{"create", "update", "delete"} {
		z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
		if err != nil {
			t.Fatal(err)
		}
		r, err := s.CreateRecord(ctx, z.ID, in)
		if err != nil {
			t.Fatal(err)
		}
		locked, deleted := make(chan struct{}), make(chan error, 1)
		go func() {
			deleted <- s.db.Tx(ctx, func(tx *sql.Tx) error {
				close(locked)
				time.Sleep(200 * time.Millisecond) // the other request has read the zone
				_, err := tx.ExecContext(ctx, `DELETE FROM zones WHERE id = ?`, z.ID)
				return err
			})
		}()
		<-locked
		switch what {
		case "create":
			_, err = s.CreateRecord(ctx, z.ID, RecordInput{Name: "tv", Type: "A", Data: in.Data})
		case "update":
			_, err = s.UpdateRecord(ctx, z.ID, r.ID, RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "10.0.0.2"}})
		case "delete":
			err = s.DeleteRecord(ctx, z.ID, r.ID)
		}
		if e := <-deleted; e != nil || !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: %v (zone: %v), want not found", what, err, e)
		}
	}
}

// Undoing a change also touches the zones of the records it removes, that may
// be gone: this is not an error.
func TestTouchZoneGone(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.db.Tx(ctx, func(tx *sql.Tx) error { return s.TouchZone(ctx, tx, "gone") }); err != nil {
		t.Fatal(err)
	}
}
