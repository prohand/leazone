package ddns

import (
	"context"
	"testing"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
)

// The MAC address a client writes in its DUID gives it no name: neither the
// one of a reservation nor the one of an IPv4 lease. The one seen does, and
// so does the one of the DUID behind a relay that does not tell the real one.
func TestNameByMACInDUID(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	for _, c := range []struct {
		seen, relay string
		want        string
	}{
		{"", "", ""},
		{"02:00:00:00:00:66", "", ""},
		{"02:00:00:00:00:66", "fd00:99::1", ""},
		{mac, "", "ok"},
		{"", "fd00:99::1", "ok"},
	} {
		u, sc4, sc6, b := setup6(t)
		ctx := context.Background()
		if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc4.ID, IP: "10.0.10.50", MAC: mac, Hostname: "nas"}); err != nil {
			t.Fatal(err)
		}
		if _, err := u.DHCP6.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: sc6.ID, IP: "fd00:10::51", MAC: mac, Hostname: "nas6"}); err != nil {
			t.Fatal(err)
		}
		u.Updater.Bound(ctx, sc4, b.add4(sc4, "10.0.10.101", mac, "", "pc"))
		for _, x := range []struct{ ip, host, want string }{
			{"fd00:10::1001", "nas", "nas.lan."}, // reserved in IPv4
			{"fd00:10::1002", "pc", "pc.lan."},   // name of the IPv4 lease
			{"fd00:10::51", "x", "nas6.lan."},    // the reserved address
		} {
			l := b.add6(sc6, x.ip, "00:03:00:01:"+mac, c.seen, x.host)
			l.Relay = c.relay
			b.v6[len(b.v6)-1] = l
			want := x.want
			if c.want == "" {
				if want = ""; x.host == "x" {
					want = "x.lan." // its own name
				}
			}
			if n := u.Bound(ctx, sc6, l); n != want {
				t.Errorf("seen %q relay %q: %s got %q, want %q", c.seen, c.relay, x.host, n, want)
			}
			b.v6 = b.v6[:0]
		}
	}
}

// An IPv4 client does not take the name of an active IPv6 one of which
// nothing is known; one that has the name already keeps it.
func TestIPv4NameHeldByUnknownIPv6(t *testing.T) {
	u, sc4, sc6, b := setup6(t)
	ctx := context.Background()
	u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::1001", "00:04:01", "", "nas"))
	if n := u.Updater.Bound(ctx, sc4, b.add4(sc4, "10.0.10.101", "02:00:00:00:00:66", "", "nas")); n != "" {
		t.Fatalf("name taken: %q", n)
	}
	// The IPv4 identifier made of its DUID may be a copy.
	l4 := b.add4(sc4, "10.0.10.102", "02:00:00:00:00:01", "ff:00:00:00:01:00:04:01", "nas")
	if n := u.Updater.Bound(ctx, sc4, l4); n != "" {
		t.Fatalf("name taken with a copied DUID: %q", n)
	}
	b.v6[0].MAC = "02:00:00:00:00:02" // another device, seen since
	if n := u.Updater.Bound(ctx, sc4, l4); n != "" {
		t.Fatalf("name taken with a copied DUID: %q", n)
	}
	b.v6[0].MAC = l4.MAC // the same one
	if n := u.Updater.Bound(ctx, sc4, l4); n != "nas.lan." {
		t.Fatalf("same device: %q", n)
	}
	b.v6[0].MAC = ""
	// Registered by an earlier version.
	l4.ClientID, b.v4[len(b.v4)-1].ClientID = "", ""
	z, err := u.DNS.ZoneByName(ctx, "lan")
	if err != nil {
		t.Fatal(err)
	}
	recs, _ := u.DNS.DHCPOwnerRecords(ctx, Owner6(b.v6[0]))
	if err := u.DNS.PutDHCPRecord(ctx, z.ID, "nas", "A", 300, recs[0].Data, Owner(sc4.ID, l4)); err != nil {
		t.Fatal(err)
	}
	if n := u.Updater.Bound(ctx, sc4, l4); n != "nas.lan." {
		t.Fatalf("name lost: %q", n)
	}
}

// A client on an address then reserved for another device does not get the
// name of the reservation.
func TestReservedNameForItsDeviceOnly(t *testing.T) {
	u, sc4, sc6, b := setup6(t)
	ctx := context.Background()
	if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc4.ID, IP: "10.0.10.101", MAC: "02:00:00:00:00:01", Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc4.ID, IP: "10.0.10.102", ClientID: "01:02", Hostname: "tv"}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.DHCP6.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: sc6.ID, IP: "fd00:10::1001", DUID: "00:04:01", Hostname: "srv"}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ ip, mac, cid, host, want string }{
		{"10.0.10.101", "02:00:00:00:00:66", "", "pc", "pc.lan."},
		{"10.0.10.101", "02:00:00:00:00:66", "", "wpad", ""},
		{"10.0.10.101", "02:00:00:00:00:01", "", "pc", "nas.lan."},
		{"10.0.10.102", "02:00:00:00:00:02", "01:02", "", "tv.lan."},
	} {
		if n := u.Updater.Bound(ctx, sc4, b.add4(sc4, x.ip, x.mac, x.cid, x.host)); n != x.want {
			t.Errorf("%+v: got %q", x, n)
		}
	}
	for duid, want := range map[string]string{"00:04:02": "other.lan.", "00:04:01": "srv.lan."} {
		if n := u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::1001", duid, "", "other")); n != want {
			t.Errorf("DUID %s: got %q", duid, n)
		}
	}
}

// A reservation gives its name whatever is known of the IPv6 device that has
// it, and a device with an identifier made of its DUID keeps its own.
func TestReservedNameHeldByUnknownIPv6(t *testing.T) {
	u, sc4, sc6, b := setup6(t)
	ctx := context.Background()
	u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::1001", "00:04:01", "", "nas"))
	if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc4.ID, IP: "10.0.10.101", MAC: "02:00:00:00:00:01", Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	l4 := b.add4(sc4, "10.0.10.101", "02:00:00:00:00:01", "ff:00:00:00:01:00:04:01", "x")
	if n := u.Updater.Bound(ctx, sc4, l4); n != "nas.lan." {
		t.Fatalf("reservation: %q", n)
	}
	// First in IPv4, then in IPv6: its renewals keep the name.
	l4 = b.add4(sc4, "10.0.10.102", "02:00:00:00:00:02", "ff:00:00:00:01:00:04:02", "tv")
	u.Updater.Bound(ctx, sc4, l4)
	u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::1002", "00:04:02", "", "tv"))
	if n := u.Updater.Bound(ctx, sc4, l4); n != "tv.lan." {
		t.Fatalf("name lost: %q", n)
	}
}
