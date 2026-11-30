package querylog

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

// Wait returns once Run has written what was queued: nothing is lost on a
// stop.
func TestWaitWritesQueued(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs.db")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	l, err := Open(path, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.Start(ctx)
	for i := 0; i < 100; i++ {
		l.AddDNS(DNSEntry{Time: time.Now(), Client: "10.0.0.1", Name: "a.example", Type: "A", Rcode: "NOERROR", Source: "cache"})
	}
	cancel()
	l.Wait()
	l2, err := Open(path, log)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.db.Close()
	st, err := l2.Status(context.Background())
	if err != nil || st.DNSEntries != 100 {
		t.Fatalf("entries after stop: %d %v", st.DNSEntries, err)
	}
}
