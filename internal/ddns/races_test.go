package ddns

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/netif"
)

// The administrator reserves the address of a device with a wrong MAC address,
// then corrects it: the device gets the name of its reservation.
func TestReservationCorrectedWhileBound(t *testing.T) {
	u, sc, _, db := setupDB(t)
	ctx := context.Background()
	e, err := dhcpsrv.NewEngine(ctx, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e.Hooks = u
	name := "eth0"
	conf := func() {
		c := *sc
		c.Interface = &name
		res, err := u.DHCP.Reservations(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		e.SetConfig([]*dhcpconf.Scope{&c}, res)
		e.WaitHooks(ctx)
	}
	conf()
	e.SetInterfaces([]netif.Interface{{Index: 2, Name: name, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("10.0.10.2/24")}}}},
		map[string]bool{name: true})
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	host := dhcpv4.WithOption(dhcpv4.OptHostName("android"))
	d, _ := dhcpv4.NewDiscovery(hw, host)
	offer := e.Handle(ctx, dhcpsrv.Packet{Msg: d, IfIndex: 2})
	r, _ := dhcpv4.NewRequestFromOffer(offer.Msg, host)
	ack := e.Handle(ctx, dhcpsrv.Packet{Msg: r, IfIndex: 2})
	ip, _ := netip.AddrFromSlice(ack.Msg.YourIPAddr.To4())

	in := dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: "02:00:00:00:00:10", IP: ip.String(), Hostname: "nas"}
	res, err := u.DHCP.CreateReservation(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	conf()
	in.MAC = hw.String()
	if _, err := u.DHCP.UpdateReservation(ctx, res.ID, in); err != nil {
		t.Fatal(err)
	}
	conf()
	if got := e.Leases()[0].DNSName; got != "nas.lan." {
		t.Errorf("reservation corrected: the device is %q", got)
	}
	for range 5 {
		m, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest), dhcpv4.WithHwAddr(hw), dhcpv4.WithClientIP(ack.Msg.YourIPAddr), host)
		if x := e.Handle(ctx, dhcpsrv.Packet{Msg: m, IfIndex: 2, Src: ip, Dst: netip.MustParseAddr("10.0.10.2")}); x == nil || x.Msg.MessageType() != dhcpv4.MessageTypeAck {
			t.Fatal("renewal refused")
		}
	}
	if got := e.Leases()[0].DNSName; got != "nas.lan." {
		t.Errorf("after 5 renewals: the device is %q", got)
	}
}

// around runs something just before a call to the real Updater.
type around struct {
	*Updater
	bound func()
	ended func(dhcpsrv.Lease)
}

func (a *around) Bound(ctx context.Context, sc *dhcpconf.Scope, l dhcpsrv.Lease) string {
	if f := a.bound; f != nil {
		a.bound = nil
		f()
	}
	return a.Updater.Bound(ctx, sc, l)
}

func (a *around) Ended(ctx context.Context, sc *dhcpconf.Scope, l dhcpsrv.Lease) {
	if f := a.ended; f != nil {
		a.ended = nil
		f(l)
	}
	a.Updater.Ended(ctx, sc, l)
}

// A lease changes between the moment it is stored and the DNS change: the
// records are those of the lease as it is at the end.
func TestRecordsFollowLastState(t *testing.T) {
	for _, what := range []string{"released while registered", "bound again while expiring"} {
		t.Run(what, func(t *testing.T) {
			u, sc, _, db := setupDB(t)
			ctx := context.Background()
			e, err := dhcpsrv.NewEngine(ctx, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			e.Now = func() time.Time { return now }
			a := &around{Updater: u}
			e.Hooks = a
			name := "eth0"
			c := *sc
			c.Interface = &name
			e.SetConfig([]*dhcpconf.Scope{&c}, nil)
			e.SetInterfaces([]netif.Interface{{Index: 2, Name: name, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("10.0.10.2/24")}}}},
				map[string]bool{name: true})
			get := func(n byte) {
				host := dhcpv4.WithOption(dhcpv4.OptHostName(string('a' + rune(n))))
				d, _ := dhcpv4.NewDiscovery(net.HardwareAddr{2, 0, 0, 0, 0, n}, host)
				r, _ := dhcpv4.NewRequestFromOffer(e.Handle(ctx, dhcpsrv.Packet{Msg: d, IfIndex: 2}).Msg, host)
				e.Handle(ctx, dhcpsrv.Packet{Msg: r, IfIndex: 2})
			}
			want := 0
			if what == "released while registered" {
				a.bound = func() {
					if _, err := e.Release(ctx, sc.ID, e.Leases()[0].IP); err != nil {
						t.Error(err)
					}
				}
				get(1)
			} else {
				want = 1 // the device that came back
				get(1)
				get(2)
				now = now.Add(100 * 24 * time.Hour)
				a.ended = func(l dhcpsrv.Lease) {
					if l.MAC == "02:00:00:00:00:01" {
						get(2)
					} else {
						get(1)
					}
				}
				e.Sweep(ctx)
			}
			e.WaitHooks(ctx)
			var n int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE source = 'dhcp' AND type = 'A'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			bound := 0
			for _, l := range e.Leases() {
				if l.State == dhcpsrv.StateBound {
					bound++
				}
			}
			if n != want || bound != want {
				t.Fatalf("%d lease(s) in use, %d A record(s) in DNS, want %d", bound, n, want)
			}
		})
	}
}

// The device takes its other address (new reservation) while the name of the
// first lease is being registered: at the end the record is the one of the
// lease in use.
func TestMovedWhileRegistering(t *testing.T) {
	u, sc, _, db := setupDB(t)
	ctx := context.Background()
	e, err := dhcpsrv.NewEngine(ctx, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a := &around{Updater: u}
	e.Hooks = a
	name := "eth0"
	c := *sc
	c.Interface = &name
	e.SetConfig([]*dhcpconf.Scope{&c}, nil)
	e.SetInterfaces([]netif.Interface{{Index: 2, Name: name, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("10.0.10.2/24")}}}},
		map[string]bool{name: true})
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	get := func() {
		host := dhcpv4.WithOption(dhcpv4.OptHostName("pc"))
		d, _ := dhcpv4.NewDiscovery(hw, host)
		r, _ := dhcpv4.NewRequestFromOffer(e.Handle(ctx, dhcpsrv.Packet{Msg: d, IfIndex: 2}).Msg, host)
		if x := e.Handle(ctx, dhcpsrv.Packet{Msg: r, IfIndex: 2}); x == nil || x.Msg.MessageType() != dhcpv4.MessageTypeAck {
			t.Error("no ACK")
		}
	}
	a.bound = func() {
		r, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: hw.String(), IP: "10.0.10.9"})
		if err != nil {
			t.Error(err)
			return
		}
		e.SetConfig([]*dhcpconf.Scope{&c}, []*dhcpconf.Reservation{r})
		get()
	}
	get()
	e.WaitHooks(ctx)
	rows, err := db.Query(`SELECT name, data FROM records WHERE source = 'dhcp' AND type = 'A'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var n, d string
		_ = rows.Scan(&n, &d)
		got = append(got, n+" "+d)
	}
	for _, l := range e.Leases() {
		t.Logf("lease %s %s name %q", l.IP, l.State, l.DNSName)
	}
	if len(got) != 1 || got[0] != `pc {"ip":"10.0.10.9"}` {
		t.Fatalf("A records %v, want pc 10.0.10.9", got)
	}
}
