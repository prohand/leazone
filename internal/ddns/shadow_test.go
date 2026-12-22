package ddns

import (
	"context"
	"testing"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
)

// A name the administrator gives with the "*" of the zone, or in a view only,
// is not free for a client: only a reservation gives it.
func TestNamesOfWildcardAndViews(t *testing.T) {
	u, sc4, sc6, b := setup6(t)
	ctx := context.Background()
	z, err := u.DNS.ZoneByName(ctx, "lan")
	if err != nil {
		t.Fatal(err)
	}
	add := func(in dnsconf.RecordInput) string {
		t.Helper()
		r, err := u.DNS.CreateRecord(ctx, z.ID, in)
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	n := byte(0)
	ask := func(host string) (string, string) {
		n++
		x := string("0123456789abcdef"[n])
		mac := "02:00:00:00:01:0" + x
		return u.Updater.Bound(ctx, sc4, b.add4(sc4, "10.0.10.13"+string("0123456789"[n%10]), mac, "", host)),
			u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::110"+x, "00:04:0"+x, mac, host))
	}
	v, err := u.DNS.CreateView(ctx, dnsconf.ViewInput{Name: "VPN", Networks: []string{"10.8.0.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	add(dnsconf.RecordInput{Name: "intranet", Type: "A", Data: dnsconf.RecordData{IP: "10.8.0.10"}, ViewID: &v.ID})
	add(dnsconf.RecordInput{Name: "*", Type: "TXT", Data: dnsconf.RecordData{Text: "x"}}) // gives no address
	if v4, v6 := ask("intranet"); v4 != "" || v6 != "" {
		t.Errorf("name of a view: %q %q", v4, v6)
	}
	if v4, v6 := ask("pc"); v4 != "pc.lan." || v6 != "pc.lan." {
		t.Errorf("ordinary name: %q %q", v4, v6)
	}

	// The reserved device has the name in both families, nobody else.
	const mac = "02:00:00:00:00:01"
	for host, ip := range map[string]string{"intranet": "10.0.10.101", "vault": "10.0.10.102"} {
		m := mac
		if host == "vault" {
			m = "02:00:00:00:00:02"
		}
		if _, err := u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc4.ID, IP: ip, MAC: m, Hostname: host}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := u.DHCP6.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: sc6.ID, IP: "fd00:10::1001", DUID: "00:04:77", Hostname: "srv"}); err != nil {
		t.Fatal(err)
	}
	add(dnsconf.RecordInput{Name: "*", Type: "A", Data: dnsconf.RecordData{IP: "192.168.1.10"}})
	if v4, v6 := ask("grafana"); v4 != "" || v6 != "" {
		t.Errorf("name of the wildcard: %q %q", v4, v6)
	}
	if got := u.Updater.Bound(ctx, sc4, b.add4(sc4, "10.0.10.101", mac, "", "x")); got != "intranet.lan." {
		t.Errorf("reserved: %q", got)
	}
	if got := u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::1200", "00:04:21", mac, "intranet")); got != "intranet.lan." {
		t.Errorf("IPv6 of the reserved device: %q", got)
	}
	if got := u.Bound(ctx, sc6, b.add6(sc6, "fd00:10::1001", "00:04:77", "", "x")); got != "srv.lan." {
		t.Errorf("reserved in IPv6: %q", got)
	}
}
