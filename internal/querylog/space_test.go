package querylog

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// A client that asks too much is logged in part only, and does not take the
// place of the others; what is left out is counted.
func TestClientLimit(t *testing.T) {
	l := openTest(t)
	now := time.Now()
	l.clients.addr.SetClock(func() time.Time { return now })
	l.clients.net.SetClock(func() time.Time { return now })
	for range clientBurst + 500 {
		l.AddDNS(DNSEntry{Time: now, Client: "192.168.1.66", Name: "x"})
	}
	l.AddDNS(DNSEntry{Time: now, Client: "192.168.1.10", Name: "normal"})
	l.Flush()
	st, err := l.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.DNSEntries != clientBurst+1 || st.Limited != 500 || st.Dropped != 500 || st.LimitedClient != "192.168.1.66" || st.LimitedAt == nil {
		t.Fatalf("%+v", st)
	}
	now = now.Add(10 * time.Second) // the normal pace is logged again
	for range 1000 {
		l.AddDNS(DNSEntry{Time: now, Client: "192.168.1.66", Name: "x"})
	}
	if st, _ := l.Status(context.Background()); st.Limited != 500 {
		t.Fatalf("limited %d", st.Limited)
	}
}

// Changing address does not lift the limit; another network is not concerned.
func TestClientLimitManyAddresses(t *testing.T) {
	c := newClientLimit()
	now := time.Now()
	c.addr.SetClock(func() time.Time { return now })
	c.net.SetClock(func() time.Time { return now })
	ok := 0
	for i := range 15 {
		for range clientBurst {
			if c.allow(fmt.Sprintf("2001:db8::%x", i+1), now) {
				ok++
			}
		}
	}
	if ok != networkBurst {
		t.Fatalf("%d queries logged for one network", ok)
	}
	if !c.allow("2001:db8:1::1", now) || !c.allow("192.168.1.1", now) {
		t.Fatal("another network is limited")
	}
}

// The log stops when the disk is nearly full, and resumes by itself.
func TestLowSpace(t *testing.T) {
	l := openTest(t)
	var free atomic.Int64
	l.space.read = func(string) (int64, int64, error) { return free.Load(), 100 << 30, nil }
	add := func() { l.AddDNS(DNSEntry{Time: time.Now(), Client: "192.168.1.1", Name: "x"}) }
	free.Store(1 << 30)
	if l.checkSpace(true) {
		t.Fatal("paused with free space")
	}
	free.Store(lowSpace - 1)
	if !l.checkSpace(true) {
		t.Fatal("not paused")
	}
	add()
	l.AddDHCP(DHCPEntry{Time: time.Now(), Event: "ack"})
	if len(l.dnsCh)+len(l.dhcpCh) != 0 || l.Dropped() != 2 {
		t.Fatalf("queued %d, dropped %d", len(l.dnsCh), l.Dropped())
	}
	free.Store(lowSpace + 1) // not enough yet: no back and forth
	if !l.checkSpace(true) {
		t.Fatal("resumed too early")
	}
	free.Store(2 * lowSpace)
	if l.checkSpace(true) {
		t.Fatal("still paused")
	}
	add()
	l.Flush()
	st, err := l.Status(context.Background())
	if err != nil || st.DNSEntries != 1 || st.Paused || st.FreeBytes != 2*lowSpace {
		t.Fatalf("%+v %v", st, err)
	}
	// A small disk keeps its log with less.
	l.space.read = func(string) (int64, int64, error) { return 60 << 20, 500 << 20, nil }
	if l.checkSpace(true) {
		t.Fatal("small disk: paused")
	}
}

// What was queued when the disk filled up is not written either.
func TestLowSpaceWriter(t *testing.T) {
	l := openTest(t)
	l.space.read = func(string) (int64, int64, error) { return 0, 100 << 30, nil }
	l.dnsCh <- DNSEntry{Time: time.Now(), Name: "x"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := l.path
	l.Run(ctx)
	l2, err := Open(path, l.log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { l2.ro.Close(); l2.db.Close() }()
	if st, _ := l2.Status(context.Background()); st.DNSEntries != 0 || l.Dropped() != 1 {
		t.Fatalf("%+v, dropped %d", st, l.Dropped())
	}
}

func TestFreeSpace(t *testing.T) {
	free, total, err := freeSpace(t.TempDir())
	if err != nil || free <= 0 || total < free {
		t.Fatalf("%d of %d: %v", free, total, err)
	}
}
