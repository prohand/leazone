package devices

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/store"
)

func testDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestLearn(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s := &Store{DB: db, Now: func() time.Time { return now }}

	// First pass: everything is learned, nothing is new.
	fresh, err := s.Learn(ctx, []Seen{{MAC: "AA:BB:CC:00:00:01", IP: "10.0.0.10"}})
	if err != nil || len(fresh) != 0 {
		t.Fatalf("baseline: %v %v", fresh, err)
	}
	now = now.Add(time.Hour)
	fresh, err = s.Learn(ctx, []Seen{
		{MAC: "aa:bb:cc:00:00:01", IP: "10.0.0.10"},
		{MAC: "aa:bb:cc:00:00:02", IP: "10.0.0.11", Hostname: "tel", ScopeID: "s1"},
		{MAC: "aa:bb:cc:00:00:03", IP: "10.0.0.12", Reserved: true},
	})
	if err != nil || len(fresh) != 1 || fresh[0].MAC != "aa:bb:cc:00:00:02" || fresh[0].Hostname != "tel" {
		t.Fatalf("new: %v %v", fresh, err)
	}
	// Seen again: not new any more, even after a restart (fresh cache).
	s2 := &Store{DB: db, Now: s.Now}
	if fresh, _ := s2.Learn(ctx, []Seen{{MAC: "aa:bb:cc:00:00:02"}, {MAC: "aa:bb:cc:00:00:03"}}); len(fresh) != 0 {
		t.Fatalf("again: %v", fresh)
	}
	list, err := s.List(ctx, now.Add(-time.Minute), 0)
	if err != nil || len(list) != 2 || list[0].MAC != "aa:bb:cc:00:00:02" {
		t.Fatalf("list: %v %v", list, err)
	}
	if d, _ := s.Get(ctx, "AA:BB:CC:00:00:01"); d == nil || d.IP != "10.0.0.10" || !d.FirstSeen.Equal(now.Add(-time.Hour)) {
		t.Fatalf("get: %+v", d)
	}
	if d, _ := s.Get(ctx, "aa:bb:cc:00:00:99"); d != nil {
		t.Fatalf("unknown: %+v", d)
	}
}
