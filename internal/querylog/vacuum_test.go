package querylog

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fill(t *testing.T, l *Log, n int) {
	t.Helper()
	now := time.Now()
	long := strings.Repeat("x", 200)
	for i := 0; i < n; i++ {
		l.AddDNS(DNSEntry{Time: now, Client: "10.0.0.1", Name: "n.example", Type: "A", Rcode: "NOERROR", Source: "cache", Answer: long})
		if i%10000 == 9999 {
			l.Flush()
		}
	}
	l.Flush()
}

// logs.db shrinks after a purge, and Status gives the size of the files.
func TestPurgeShrinksFile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "logs.db")
	l, err := Open(path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.db.Close()
	var av int
	l.db.QueryRow(`PRAGMA auto_vacuum`).Scan(&av)
	if av != 2 {
		t.Fatalf("auto_vacuum = %d, want 2 (incremental)", av)
	}
	fill(t, l, 20000)
	if err := l.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Size() > 1<<20 {
		t.Fatalf("logs.db is %d bytes after a purge", fi.Size())
	}
	st, _ := l.Status(ctx)
	if st.SizeBytes < fi.Size() {
		t.Fatalf("status %d bytes, file %d", st.SizeBytes, fi.Size())
	}
}

// A purge also removes the entries that Run holds and has not written yet, and
// still answers when Run is over.
func TestPurgeRemovesHeldEntries(t *testing.T) {
	l := openTest(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	l.Start(ctx)
	for round := range 5 {
		for range 50 {
			l.AddDNS(DNSEntry{Time: time.Now(), Client: "10.0.0.1", Name: "old.example", Type: "A"})
		}
		for len(l.dnsCh) > 0 { // taken by Run, written later
			time.Sleep(time.Millisecond)
		}
		if err := l.Purge(ctx); err != nil {
			t.Fatal(err)
		}
		// Written after the older ones: once it is there, they would be too.
		l.AddDNS(DNSEntry{Time: time.Now(), Client: "10.0.0.1", Name: "new.example", Type: "A"})
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			items, _, err := l.DNS(ctx, DNSFilter{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			if len(items) > 0 {
				if len(items) != 1 || items[0].Name != "new.example" {
					t.Fatalf("round %d: %d entries after the purge", round, len(items))
				}
				break
			}
			if time.Now().After(end) {
				t.Fatal("new entry not written")
			}
		}
	}
	stop()
	l.Wait()
	done := make(chan error, 1)
	go func() { done <- l.Purge(context.Background()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("purge of a closed database")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("purge stuck after the end of Run")
	}
}

// A database created without auto_vacuum is converted at open.
func TestOpenConvertsOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE dns_queries (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, client TEXT NOT NULL, name TEXT NOT NULL,
		qtype TEXT NOT NULL, rcode TEXT NOT NULL, source TEXT NOT NULL, latency INTEGER NOT NULL, answer TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	old.Close()
	l, err := Open(path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.db.Close()
	var av int
	l.db.QueryRow(`PRAGMA auto_vacuum`).Scan(&av)
	if av != 2 {
		t.Fatalf("auto_vacuum = %d after open, want 2", av)
	}
}
