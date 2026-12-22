package querylog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTest(t *testing.T) *Log {
	t.Helper()
	l, err := Open(filepath.Join(t.TempDir(), "logs.db"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.ro.Close(); l.db.Close() })
	return l
}

// fillLong writes n long DNS entries.
func fillLong(t *testing.T, l *Log, n int) {
	t.Helper()
	buf := make([]DNSEntry, n)
	for i := range buf {
		buf[i] = DNSEntry{Time: time.Now(), Name: strings.Repeat("x", 2000), Type: "A"}
	}
	if err := l.write(buf, nil); err != nil {
		t.Fatal(err)
	}
}

func fillDHCP(t *testing.T, l *Log, n int) {
	t.Helper()
	var buf []DHCPEntry
	for i := range n {
		buf = append(buf, DHCPEntry{Time: time.Now(), Event: "nak", MAC: fmt.Sprint(i), Detail: strings.Repeat("d", 2000)})
	}
	if err := l.write(nil, buf); err != nil {
		t.Fatal(err)
	}
}

// The size limit holds for both logs, and a flood of one does not empty the
// other.
func TestSizeLimitBothTables(t *testing.T) {
	ctx := context.Background()
	const limit = 10 << 20
	for _, c := range []struct {
		name       string
		dns, dhcp  int
		dnsAtLeast int64
		dhcpLeast  int64
	}{
		{"DHCP flood", 500, 9000, 500, 500},
		{"DNS flood", 9000, 500, 500, 500},
		{"DHCP only", 0, 9000, 0, 500},
	} {
		l := openTest(t)
		l.SetSettings(Settings{DNSQueries: true, DHCPEvents: true, RetentionDays: 7, MaxSizeMB: 10})
		fillLong(t, l, c.dns)
		fillDHCP(t, l, c.dhcp)
		if l.size() <= limit || !l.outgrown() {
			t.Fatalf("%s: %d bytes before the cleanup", c.name, l.size())
		}
		l.Cleanup(ctx)
		st, err := l.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if l.size() > limit || l.outgrown() || st.DNSEntries < c.dnsAtLeast || st.DHCPEntries < c.dhcpLeast {
			t.Fatalf("%s: %d bytes, %+v", c.name, l.size(), st)
		}
	}
}

// The writer cleans up as soon as the file is over its limit, not at the next
// regular cleanup.
func TestSizeLimitWhileWriting(t *testing.T) {
	l := openTest(t)
	l.SetSettings(Settings{DNSQueries: true, DHCPEvents: true, RetentionDays: 7, MaxSizeMB: 10})
	ctx, cancel := context.WithCancel(context.Background())
	l.Start(ctx)
	defer func() { cancel(); l.Wait() }()
	long := strings.Repeat("x", 4000)
	var top int64
	for range 8 {
		for range 2000 {
			l.dnsCh <- DNSEntry{Time: time.Now(), Name: long, Type: "A"}
		}
		top = max(top, l.size())
	}
	if top > 20<<20 { // 64 MB written
		t.Fatalf("the file reached %d bytes", top)
	}
}

// Searches do not hold what the writer needs, however many there are.
func TestSearchesDoNotStopTheWriter(t *testing.T) {
	l := openTest(t)
	fill(t, l, 100)
	ctx := context.Background()
	if _, err := l.ro.Exec(`DELETE FROM dns_queries`); err == nil {
		t.Fatal("the read pool can write")
	}
	for range maxReads { // reads in progress on every connection for reads
		rows, err := l.ro.QueryContext(ctx, `SELECT id FROM dns_queries`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		rows.Next()
	}
	done := make(chan error, 1)
	go func() { done <- l.write([]DNSEntry{{Time: time.Now(), Name: "x"}}, nil) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the writer waits for the searches")
	}
}

func TestSlowSearch(t *testing.T) {
	l := openTest(t)
	fill(t, l, 10)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, _, err := l.DNS(ctx, DNSFilter{Q: "none"}); !errors.Is(err, ErrSlowSearch) {
		t.Fatalf("got %v", err)
	}
}

func TestEmptyWAL(t *testing.T) {
	l := openTest(t)
	fill(t, l, 5000)
	l.reads.RLock() // a search in progress
	l.emptyWAL(1000)
	l.reads.RUnlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		fi, err := os.Stat(l.path + "-wal")
		if err != nil || fi.Size() == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("write-ahead log: %d bytes", fi.Size())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if items, _, err := l.DNS(context.Background(), DNSFilter{}); err != nil || len(items) == 0 {
		t.Fatalf("search afterwards: %d, %v", len(items), err)
	}
}
