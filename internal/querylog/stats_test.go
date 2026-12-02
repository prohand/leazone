package querylog

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

func TestStatsHours(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "logs.db"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.db.Close()
	ctx := context.Background()
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	l.Now = func() time.Time { return now }
	h := now.Unix()
	old := now.Add(-StatsRetention - time.Hour).Unix()
	if err := l.SaveStatsHours(ctx, map[int64][]byte{h: []byte(`{"q":1}`), h - 3600: []byte(`{"q":2}`), old: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	// Same hour again: replaced.
	if err := l.SaveStatsHours(ctx, map[int64][]byte{h: []byte(`{"q":3}`)}); err != nil {
		t.Fatal(err)
	}
	rows, err := l.StatsHours(ctx, h-3600, h+3600)
	if err != nil || len(rows) != 2 || string(rows[0]) != `{"q":2}` || string(rows[1]) != `{"q":3}` {
		t.Fatalf("rows %q %v", rows, err)
	}
	l.Cleanup(ctx)
	if rows, _ := l.StatsHours(ctx, 0, h+3600); len(rows) != 2 {
		t.Fatalf("after cleanup: %d rows", len(rows))
	}
	if err := l.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, _ := l.StatsHours(ctx, 0, h+3600); len(rows) != 0 {
		t.Fatalf("after purge: %d rows", len(rows))
	}
}
