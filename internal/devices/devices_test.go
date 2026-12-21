package devices

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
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

func TestLastSeenAndForget(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s := &Store{DB: db, Now: func() time.Time { return now }}
	const mac = "b8:27:eb:00:00:01"
	learn := func(at time.Time, ip string) []Device {
		t.Helper()
		fresh, err := s.Learn(ctx, []Seen{{MAC: mac, IP: ip, At: at}})
		if err != nil {
			t.Fatal(err)
		}
		return fresh
	}
	learn(now, "10.0.0.10")
	granted := now
	now = now.Add(time.Hour)
	learn(granted, "10.0.0.10") // same lease: not an activity
	if d, _ := s.Get(ctx, mac); !d.LastSeen.Equal(granted) {
		t.Fatalf("last seen: %+v", d)
	}
	learn(now, "10.0.0.11")
	if d, _ := s.Get(ctx, mac); !d.LastSeen.Equal(now) || d.LastIP != "10.0.0.11" || d.IP != "10.0.0.10" {
		t.Fatalf("last seen: %+v", d)
	}

	if _, err := s.SetLabel(ctx, mac, Label{Name: "NAS"}); err != nil {
		t.Fatal(err)
	}
	renewed := now
	now = now.Add(time.Hour)
	if err := s.Forget(ctx, mac); err != nil {
		t.Fatal(err)
	}
	// The other node still holds the old lease: it must not bring it back.
	if fresh := learn(renewed, "10.0.0.11"); len(fresh) != 0 {
		t.Fatalf("forgotten device reported: %v", fresh)
	}
	if d, _ := s.Get(ctx, mac); d != nil {
		t.Fatalf("still known: %+v", d)
	}
	if n, _ := s.Names(ctx); len(n) != 0 {
		t.Fatalf("name kept: %v", n)
	}
	now = now.Add(time.Hour)
	if fresh := learn(now, "10.0.0.12"); len(fresh) != 1 {
		t.Fatalf("a forgotten device that comes back is new: %v", fresh)
	}
}

func TestStaleDevicesDropped(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	s := &Store{DB: testDB(t), Now: func() time.Time { return now }}
	seen := []Seen{{MAC: "da:00:00:00:00:01"}, {MAC: "da:00:00:00:00:02"}, {MAC: "b8:27:eb:00:00:01"}}
	if _, err := s.Learn(ctx, seen); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetLabel(ctx, "da:00:00:00:00:02", Label{Name: "Téléphone"}); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		if _, err := s.Learn(ctx, nil); err != nil {
			t.Fatal(err)
		}
		l, _ := s.Known(ctx, 100)
		return len(l)
	}
	now = now.Add(keepRandom + time.Hour)
	if n := count(); n != 2 {
		t.Fatalf("random MAC not dropped: %d", n)
	}
	now = now.Add(keepKnown)
	if n := count(); n != 1 {
		t.Fatalf("labelled device must stay: %d", n)
	}
}

func TestNormalizeLabel(t *testing.T) {
	l, err := NormalizeLabel(Label{Name: " Imprimante ", Note: "a\r\nb", Tags: []string{"Bureau ", "bureau", "", "2e  étage"}})
	if err != nil || l.Name != "Imprimante" || l.Note != "a\nb" || len(l.Tags) != 2 || l.Tags[1] != "2e étage" {
		t.Fatalf("%+v %v", l, err)
	}
	for _, bad := range []Label{{Name: strings.Repeat("a", 65)}, {Name: "a\x00b"}, {Name: "a\nb"}, {Name: "a\u202eb"}, {Note: strings.Repeat("a", 1001)},
		{Tags: []string{"a,b"}}, {Tags: strings.Split("a b c d e f g h i j k", " ")}} {
		if _, err := NormalizeLabel(bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
	for in, want := range map[string]string{"B8-27-EB-00-00-01": "b8:27:eb:00:00:01", "FD00::1": "fd00::1", "10.0.0.1": "10.0.0.1",
		"127.0.0.1": "", "fe80::1%eth0": "", "x": "", "": ""} {
		if got, _ := ParseID(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestActivity(t *testing.T) {
	var a Activity
	now := time.Now()
	for i := range activityMax + 100 {
		a.Touch(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), now)
	}
	if n := len(a.Recent(now)); n != activityMax {
		t.Fatalf("not bounded: %d", n)
	}
	a.Touch(netip.MustParseAddr("192.0.2.1"), now.Add(ActivityKeep+time.Minute))
	if n := len(a.Recent(now.Add(ActivityKeep + time.Minute))); n != 1 {
		t.Fatalf("old entries kept: %d", n)
	}
	if m := MACOf(netip.MustParseAddr("fd00::ba27:ebff:fe12:3456")); m != "b8:27:eb:12:34:56" {
		t.Fatal(m)
	}
	if m := MACOf(netip.MustParseAddr("fd00::1")); m != "" {
		t.Fatal(m)
	}
}
