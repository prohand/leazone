package ddns

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/netif"
)

// The name of a reservation, the domain of the scope or its DNS registration
// changed while a client has its address: its records follow, without waiting
// for it to come back as a new client (it only renews).
func TestNameChangedWhileBound(t *testing.T) {
	u, sc, _, db := setupDB(t)
	ctx := context.Background()
	if _, err := u.DNS.EnsureZone(ctx, "autre.lan"); err != nil {
		t.Fatal(err)
	}
	e, err := dhcpsrv.NewEngine(ctx, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e.Hooks = u
	name := "eth0"
	conf := func(change func(*dhcpconf.Scope)) {
		t.Helper()
		c := *sc
		c.Interface = &name
		if change != nil {
			change(&c)
		}
		res, err := u.DHCP.Reservations(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		e.SetConfig([]*dhcpconf.Scope{&c}, res)
		e.WaitHooks(ctx)
	}
	conf(nil)
	e.SetInterfaces([]netif.Interface{{Index: 2, Name: name, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("10.0.10.2/24")}}}},
		map[string]bool{name: true})
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	host := dhcpv4.WithOption(dhcpv4.OptHostName("android"))
	d, _ := dhcpv4.NewDiscovery(hw, host)
	offer := e.Handle(ctx, dhcpsrv.Packet{Msg: d, IfIndex: 2})
	r, _ := dhcpv4.NewRequestFromOffer(offer.Msg, host)
	ack := e.Handle(ctx, dhcpsrv.Packet{Msg: r, IfIndex: 2})
	ip, _ := netip.AddrFromSlice(ack.Msg.YourIPAddr.To4())
	names := func() string {
		rows, err := db.QueryContext(ctx, `SELECT r.name || '.' || z.name FROM records r JOIN zones z ON z.id = r.zone_id
			WHERE r.source = 'dhcp' AND r.type = 'A' ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return strings.Join(out, " ")
	}
	if got := names(); got != "android.lan" {
		t.Fatalf("bound: %q", got)
	}
	res, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: hw.String(), IP: ip.String(), Hostname: "nas"})
	if err != nil {
		t.Fatal(err)
	}
	conf(nil)
	if got := names(); got != "nas.lan" {
		t.Fatalf("reserved: %q", got)
	}
	if l := e.Leases(); len(l) != 1 || l[0].DNSName != "nas.lan." {
		t.Fatalf("lease %+v", l)
	}
	conf(func(c *dhcpconf.Scope) { c.DDNSDomain = "autre.lan" })
	if got := names(); got != "nas.autre.lan" {
		t.Fatalf("other domain: %q", got)
	}
	conf(func(c *dhcpconf.Scope) { c.DDNSEnabled = false })
	if got := names(); got != "" {
		t.Fatalf("registration off: %q", got)
	}
	if err := u.DHCP.DeleteReservation(ctx, res.ID); err != nil {
		t.Fatal(err)
	}
	conf(nil)
	if got := names(); got != "android.lan" {
		t.Fatalf("registration on again, reservation deleted: %q", got)
	}
}

// The owners looked up in the engines are those of the lists of leases.
func TestEngineHolders(t *testing.T) {
	u, sc4, sc6, _ := setup6(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e4, err := dhcpsrv.NewEngine(ctx, u.DHCP6.DB, log)
	if err != nil {
		t.Fatal(err)
	}
	e6, err := dhcp6.NewEngine(ctx, u.DHCP6.DB, log)
	if err != nil {
		t.Fatal(err)
	}
	e4.SetConfig([]*dhcpconf.Scope{sc4}, nil)
	e6.SetConfig(ctx, []*dhcp6.Scope{sc6}, nil)
	now := time.Now()
	const mac = "02:00:00:00:00:01"
	l4 := func(ip, mac, cid, state string, left time.Duration) dhcpsrv.Lease {
		return dhcpsrv.Lease{ScopeID: sc4.ID, IP: netip.MustParseAddr(ip), MAC: mac, ClientID: cid, State: state, Starts: now, Ends: now.Add(left),
			Owner: "x", HLC: 1}
	}
	l6 := func(ip, duid, mac string, left time.Duration) dhcp6.Lease {
		return dhcp6.Lease{ScopeID: sc6.ID, IP: netip.MustParseAddr(ip), DUID: duid, IAID: "00:00:00:01", MAC: mac, State: dhcp6.StateBound,
			Starts: now, Ends: now.Add(left), Owner: "x", HLC: 1}
	}
	e4.ApplyRemote(ctx, []dhcpsrv.Lease{l4("10.0.10.101", mac, "", dhcpsrv.StateBound, time.Hour),
		l4("10.0.10.102", "02:00:00:00:00:02", "ff:00:00:00:01:00:04:05", dhcpsrv.StateBound, time.Hour),
		l4("10.0.10.103", "02:00:00:00:00:03", "", dhcpsrv.StateBound, -time.Hour), l4("10.0.10.104", "02:00:00:00:00:04", "", dhcpsrv.StateReleased, time.Hour)})
	e6.ApplyRemote(ctx, []dhcp6.Lease{l6("fd00:10::1001", "00:04:01", mac, time.Hour), l6("fd00:10::1002", "00:04:05", "", time.Hour),
		l6("fd00:10::1003", "00:04:06", "", -time.Hour)})
	var owners []string
	for _, l := range e4.Leases() {
		owners = append(owners, Owner(sc4.ID, l))
	}
	for _, l := range e6.Leases() {
		owners = append(owners, Owner6(l))
	}
	owners = append(owners, Owner(sc4.ID, dhcpsrv.Lease{MAC: "02:00:00:00:00:02"}), "x|mac:"+mac, "", "v6|")
	active, shares := EngineHolders(e4, e6)
	active2, shares2 := Holders(e4.Leases, e6.Leases)
	var got []bool
	for _, o := range owners {
		got = append(got, active(o))
		if active(o) != active2(o) {
			t.Errorf("active %q: %v", o, active(o))
		}
		for _, p := range owners {
			if isV6(o) != isV6(p) && shares(o, p) != shares2(o, p) {
				t.Errorf("shares %q %q: %v", o, p, shares(o, p))
			}
		}
	}
	if want := []bool{true, true, false, false, true, true, false, false, false, false, false}; !slices.Equal(got, want) {
		t.Fatalf("active: %v", got)
	}
}

// A device seen in two networks: the registration says which lease has its
// name, for the engine to check it.
func TestFollowAsked(t *testing.T) {
	ctx := context.Background()
	u, sc, _ := setup(t)
	sc2, err := u.DHCP.CreateScope(ctx, dhcpconf.ScopeInput{Name: "s20", Network: "10.0.20.0/24",
		RangeStart: "10.0.20.100", RangeEnd: "10.0.20.149", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	u.Active = func(string) bool { return true }
	u.Follow = func(other, owner string) { asked = append(asked, other, owner) }
	a, b := lease("10.0.10.100", "02:00:00:00:00:01", "pc"), lease("10.0.20.100", "02:00:00:00:00:01", "pc")
	if n := u.Bound(ctx, sc, a); n != "pc.lan." || len(asked) != 0 {
		t.Fatalf("first: %q %v", n, asked)
	}
	if n := u.Bound(ctx, sc2, b); n != "" || fmt.Sprint(asked) != fmt.Sprint([]string{Owner(sc.ID, a), Owner(sc2.ID, b)}) {
		t.Fatalf("second: %q %v", n, asked)
	}
}
