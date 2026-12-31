package ddns

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

type countReload struct{ n atomic.Int32 }

func (c *countReload) ReloadSoon() { c.n.Add(1) }

func setup(t *testing.T) (*Updater, *dhcpconf.Scope, *countReload) {
	t.Helper()
	u, sc, rl, _ := setupDB(t)
	return u, sc, rl
}

func setupDB(t *testing.T) (*Updater, *dhcpconf.Scope, *countReload, *store.DB) {
	t.Helper()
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
	dns, dhcp := dnsconf.New(db), dhcpconf.New(db)
	if _, err := dns.EnsureZone(ctx, "lan"); err != nil {
		t.Fatal(err)
	}
	if _, err := dns.EnsureReverseZones(ctx, netip.MustParsePrefix("10.0.10.0/24")); err != nil {
		t.Fatal(err)
	}
	sc, err := dhcp.CreateScope(ctx, dhcpconf.ScopeInput{Name: "s10", Network: "10.0.10.0/24",
		RangeStart: "10.0.10.100", RangeEnd: "10.0.10.149", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	rl := &countReload{}
	return &Updater{DNS: dns, DHCP: dhcp, Reload: rl, Log: log}, sc, rl, db
}

func lease(ip, mac, host string) dhcpsrv.Lease {
	return dhcpsrv.Lease{IP: netip.MustParseAddr(ip), MAC: mac, Hostname: host, State: dhcpsrv.StateBound}
}

// A client cannot register names that other clients look up to find a
// proxy or a tunnel; a reservation made by the admin can.
func TestForbiddenNamesForClients(t *testing.T) {
	u, sc, _ := setup(t)
	ctx := context.Background()
	for i, h := range []string{"wpad", "isatap", "localhost", "WPAD"} {
		l := lease("10.0.10.10"+string(rune('0'+i)), "02:00:00:00:00:0"+string(rune('1'+i)), h)
		if name := u.Bound(ctx, sc, l); name != "" {
			t.Errorf("%s registered as %s", h, name)
		}
	}
	if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: "02:00:00:00:00:99",
		IP: "10.0.10.50", Hostname: "wpad"}); err != nil {
		t.Fatal(err)
	}
	if name := u.Bound(ctx, sc, lease("10.0.10.50", "02:00:00:00:00:99", "")); name != "wpad.lan." {
		t.Fatalf("reserved wpad: %q", name)
	}
	if name := u.Bound(ctx, sc, lease("10.0.10.120", "02:00:00:00:00:a0", "laptop")); name != "laptop.lan." {
		t.Fatalf("normal name: %q", name)
	}
}

// Binding again with the same name and address writes nothing and does
// not reload DNS (no full reload and re-signing per renewal or flood).
func TestBoundUnchangedNoReload(t *testing.T) {
	u, sc, rl := setup(t)
	ctx := context.Background()
	l := lease("10.0.10.120", "02:00:00:00:00:01", "laptop")
	if name := u.Bound(ctx, sc, l); name != "laptop.lan." || rl.n.Load() != 1 {
		t.Fatalf("first bind: %q, reloads %d", name, rl.n.Load())
	}
	if name := u.Bound(ctx, sc, l); name != "laptop.lan." || rl.n.Load() != 1 {
		t.Fatalf("same bind: %q, reloads %d", name, rl.n.Load())
	}
	l.Hostname = "laptop2"
	if name := u.Bound(ctx, sc, l); name != "laptop2.lan." || rl.n.Load() != 2 {
		t.Fatalf("renamed: %q, reloads %d", name, rl.n.Load())
	}
	recs, _ := u.DNS.DHCPOwnerRecords(ctx, Owner(sc.ID, l))
	if len(recs) != 2 {
		t.Fatalf("records after rename: %+v", recs)
	}
}

// A client cannot take the name of a reservation, even while the reserved
// device is off; the reservation takes back a name a client registered
// before it existed.
func TestReservationNameNotSquatted(t *testing.T) {
	u, sc, _ := setup(t)
	ctx := context.Background()
	squat := lease("10.0.10.120", "02:00:00:00:00:66", "nas")
	if name := u.Bound(ctx, sc, squat); name != "nas.lan." {
		t.Fatalf("before the reservation: %q", name)
	}
	if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: "02:00:00:00:00:10",
		IP: "10.0.10.50", Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	u.Active = func(string) bool { return true }
	if name := u.Bound(ctx, sc, lease("10.0.10.50", "02:00:00:00:00:10", "")); name != "nas.lan." {
		t.Fatalf("reservation did not take its name back: %q", name)
	}
	if recs, _ := u.DNS.DHCPOwnerRecords(ctx, Owner(sc.ID, squat)); len(recs) != 0 {
		t.Fatalf("squatter records kept: %+v", recs)
	}
	if name := u.Bound(ctx, sc, lease("10.0.10.121", "02:00:00:00:00:67", "NAS")); name != "" {
		t.Fatalf("client took the name of a reservation: %q", name)
	}
}

// A reservation keeps its name for its device only where names are registered:
// in a scope without them, nobody would ever have the name.
func TestReservationNameFreeWithoutRegistration(t *testing.T) {
	u, sc, _ := setup(t)
	ctx := context.Background()
	off := false
	quiet, err := u.DHCP.CreateScope(ctx, dhcpconf.ScopeInput{Name: "s20", Network: "10.0.20.0/24",
		RangeStart: "10.0.20.100", RangeEnd: "10.0.20.149", DDNSDomain: "lan", DDNSEnabled: &off})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: quiet.ID, MAC: "02:00:00:00:00:10",
		IP: "10.0.20.50", Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	if name := u.Bound(ctx, sc, lease("10.0.10.120", "02:00:00:00:00:66", "nas")); name != "nas.lan." {
		t.Fatalf("name kept by a reservation that does not use it: %q", name)
	}
}

// The scope of a network inside a wider reverse zone registers there.
func TestReverseInWiderZone(t *testing.T) {
	u, _, _ := setup(t)
	ctx := context.Background()
	if _, err := u.DNS.CreateZone(ctx, dnsconf.ZoneInput{Name: "192.168.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.DNS.EnsureReverseZones(ctx, netip.MustParsePrefix("192.168.20.0/24")); err != nil {
		t.Fatal(err)
	}
	z, rel, ok := u.reverse(ctx, netip.MustParseAddr("192.168.20.5"))
	if !ok || z.Name != "168.192.in-addr.arpa" || rel != "5.20" {
		t.Fatalf("%v %q %v", z, rel, ok)
	}
}
