package ddns

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnsconf"
)

// both keeps the leases of the two families for Holders.
type both struct {
	v4 []dhcpsrv.Lease
	v6 []dhcp6.Lease
}

func setup6(t *testing.T) (V6, *dhcpconf.Scope, *dhcp6.Scope, *both) {
	t.Helper()
	ctx := context.Background()
	u, sc4, _, db := setupDB(t)
	u.DHCP6 = &dhcp6.ConfStore{DB: db}
	on := true
	sc6, err := u.DHCP6.SaveScope(ctx, "", dhcp6.ScopeInput{Name: "s6", Enabled: &on, Network: "fd00:10::/64",
		RangeStart: "fd00:10::1000", RangeEnd: "fd00:10::1fff", DDNSEnabled: &on, DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.DNS.EnsureReverseZones(ctx, sc6.Prefix()); err != nil {
		t.Fatal(err)
	}
	b := &both{}
	u.Active, u.Shares = Holders(func() []dhcpsrv.Lease { return b.v4 }, func() []dhcp6.Lease { return b.v6 })
	return V6{u}, sc4, sc6, b
}

func (b *both) add4(sc *dhcpconf.Scope, ip, mac, cid, host string) dhcpsrv.Lease {
	l := lease(ip, mac, host)
	l.ScopeID, l.ClientID, l.Ends = sc.ID, cid, time.Now().Add(time.Hour)
	b.v4 = append(b.v4, l)
	return l
}

func (b *both) add6(sc *dhcp6.Scope, ip, duid, mac, host string) dhcp6.Lease {
	l := dhcp6.Lease{ScopeID: sc.ID, IP: netip.MustParseAddr(ip), DUID: duid, IAID: "00:00:00:01", MAC: mac, Hostname: host,
		State: dhcp6.StateBound, Ends: time.Now().Add(time.Hour)}
	b.v6 = append(b.v6, l)
	return l
}

func TestAAAAAndPTR(t *testing.T) {
	u, _, sc, b := setup6(t)
	ctx := context.Background()
	l := b.add6(sc, "fd00:10::1234", "00:04:aa", "", "nas")
	if n := u.Bound(ctx, sc, l); n != "nas.lan." {
		t.Fatalf("name %q", n)
	}
	recs, err := u.DNS.DHCPOwnerRecords(ctx, Owner6(l))
	if err != nil || len(recs) != 2 {
		t.Fatalf("records %+v %v", recs, err)
	}
	want := map[string]string{"AAAA": "nas", "PTR": "4.3.2.1.0.0.0.0.0.0.0.0.0.0.0.0"}
	for _, r := range recs {
		if want[r.Type] != r.Name {
			t.Errorf("record %+v", r)
		}
		if z, err := u.DNS.Zone(ctx, r.ZoneID); r.Type == "PTR" && (err != nil || z.Name != "0.0.0.0.0.0.0.0.0.1.0.0.0.0.d.f.ip6.arpa") {
			t.Errorf("reverse zone %+v %v", z, err)
		}
	}
	// The end of an older address leaves the records of the current one.
	old := l
	old.IP = netip.MustParseAddr("fd00:10::1111")
	u.Ended(ctx, sc, old)
	if recs, _ := u.DNS.DHCPOwnerRecords(ctx, Owner6(l)); len(recs) != 2 {
		t.Fatal("records removed by the end of another address")
	}
	u.Ended(ctx, sc, l)
	if recs, _ := u.DNS.DHCPOwnerRecords(ctx, Owner6(l)); len(recs) != 0 {
		t.Fatalf("records left: %+v", recs)
	}
}

// Without the zone cut at /64, a wider one receives the PTR.
func TestPTRWiderZone(t *testing.T) {
	u, _, _, _ := setup6(t)
	if _, err := u.DNS.CreateZone(context.Background(), dnsconf.ZoneInput{Name: "fd00::/16"}); err != nil {
		t.Fatal(err)
	}
	z, rel, ok := u.reverse(context.Background(), netip.MustParseAddr("fd00:99::1"))
	if !ok || z.Name != "0.0.d.f.ip6.arpa" || rel != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.9.9.0.0" {
		t.Fatalf("%v %q %v", z, rel, ok)
	}
}

// One device has the same name for its IPv4 and IPv6 addresses; another one
// cannot take it.
func TestNameSharedByFamilies(t *testing.T) {
	u, sc4, sc6, b := setup6(t)
	ctx := context.Background()
	const mac = "02:00:00:00:00:01"
	l4 := b.add4(sc4, "10.0.10.101", mac, "", "pc")
	if n := u.Updater.Bound(ctx, sc4, l4); n != "pc.lan." {
		t.Fatalf("v4 name %q", n)
	}
	for _, x := range []struct{ duid, mac, want string }{
		{"00:04:01", "02:00:00:00:00:09", ""}, // another device
		{"00:04:02", "", ""},                  // unknown: may be another device
		{"00:04:03", mac, "pc.lan."},
	} {
		l := b.add6(sc6, "fd00:10::100"+x.duid[7:], x.duid, x.mac, "pc")
		if n := u.Bound(ctx, sc6, l); n != x.want {
			t.Errorf("DUID %s: name %q, want %q", x.duid, n, x.want)
		}
	}
	// The A record is still there, and its renewal keeps the name.
	if n := u.Updater.Bound(ctx, sc4, l4); n != "pc.lan." {
		t.Fatalf("v4 name lost: %q", n)
	}
	// IPv4 client identifier built from the DUID (RFC 4361): anyone can copy
	// it, it does not give the name of the IPv4 lease.
	l4 = b.add4(sc4, "10.0.10.102", "02:00:00:00:00:02", "ff:00:00:00:01:00:04:05", "srv")
	u.Updater.Bound(ctx, sc4, l4)
	if n := u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::1005", "00:04:05", "", "srv")); n != "" {
		t.Errorf("RFC 4361 client: name %q", n)
	}
	// An IPv4 client takes no name of an IPv6 device known by another MAC.
	l6 := b.add6(sc6, "fd00:10::1006", "00:04:06", "02:00:00:00:00:06", "tv")
	u.Bound(ctx, sc6, l6)
	if n := u.Updater.Bound(ctx, sc4, b.add4(sc4, "10.0.10.103", "02:00:00:00:00:03", "", "tv")); n != "" {
		t.Errorf("name of an IPv6 device taken: %q", n)
	}
}

// The name of a reservation is refused to other clients in both families,
// and may be given to both by two reservations.
func TestReservedNamesAcrossFamilies(t *testing.T) {
	u, sc4, sc6, b := setup6(t)
	ctx := context.Background()
	if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc4.ID, IP: "10.0.10.50",
		MAC: "02:00:00:00:00:01", Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	thief := b.add6(sc6, "fd00:10::1001", "00:04:01", "02:00:00:00:00:66", "nas")
	if n := u.Bound(ctx, sc6, thief); n != "" {
		t.Fatalf("reserved name taken: %q", n)
	}
	l4 := b.add4(sc4, "10.0.10.50", "02:00:00:00:00:01", "", "")
	if n := u.Updater.Bound(ctx, sc4, l4); n != "nas.lan." {
		t.Fatalf("v4 reservation: %q", n)
	}
	// The device of the reservation itself may use the name in IPv6.
	own := b.add6(sc6, "fd00:10::1002", "00:04:02", "02:00:00:00:00:01", "nas")
	if n := u.Bound(ctx, sc6, own); n != "nas.lan." {
		t.Fatalf("same device: %q", n)
	}
	// An IPv6 reservation with the same name, MAC unknown.
	if _, err := u.DHCP6.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: sc6.ID, IP: "fd00:10::50", DUID: "00:04:03",
		Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	r6 := b.add6(sc6, "fd00:10::50", "00:04:03", "", "x")
	if n := u.Bound(ctx, sc6, r6); n != "nas.lan." {
		t.Fatalf("v6 reservation: %q", n)
	}
	if recs, _ := u.DNS.DHCPOwnerRecords(ctx, Owner(sc4.ID, l4)); len(recs) != 2 {
		t.Fatalf("the IPv4 reservation lost its records: %+v", recs)
	}
	if n := u.Updater.Bound(ctx, sc4, l4); n != "nas.lan." {
		t.Fatalf("v4 reservation after v6: %q", n)
	}
	if recs, _ := u.DNS.DHCPOwnerRecords(ctx, Owner6(r6)); len(recs) != 2 {
		t.Fatalf("the IPv6 reservation lost its records: %+v", recs)
	}
}
