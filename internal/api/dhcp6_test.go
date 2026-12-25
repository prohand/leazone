package api

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/rfc1035label"
	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/netif"
)

// lease6 makes a client get an IPv6 address on eth0.20.
func lease6(t *testing.T, h *harness, mac net.HardwareAddr, host string) string {
	t.Helper()
	m, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatal(err)
	}
	m.MessageType = dhcpv6.MessageTypeRequest
	server := dhcp6.NodeDUID("test")
	m.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{HWType: 1, LinkLayerAddr: mac}))
	m.AddOption(dhcpv6.OptServerID(server))
	m.AddOption(&dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 1}})
	m.AddOption(&dhcpv6.OptFQDN{DomainName: &rfc1035label.Labels{Labels: []string{host}}})
	req, ok := dhcp6.NewRequest(m, 20, netip.MustParseAddr("fe80::9"))
	if !ok {
		t.Fatal("request refused")
	}
	req.MAC = mac.String() // what the server reads in the neighbor table
	res := h.dhcp.Engine6.Handle(context.Background(), req, server, dhcp6.Info{})
	msg := res.Reply
	if msg == nil || msg.Options.OneIANA() == nil || msg.Options.OneIANA().Options.OneAddress() == nil {
		t.Fatalf("no address: %+v", res.Reply)
	}
	return msg.Options.OneIANA().Options.OneAddress().IPv6Addr.String()
}

func TestDHCP6ScopeLeaseAndDNS(t *testing.T) {
	h := newHarness(t, nil)
	h.ifaces.list = append(h.ifaces.list, netif.Interface{Name: "eth0.20", Index: 20, Up: true,
		Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("fd00:20::1/64")}}})
	c := adminClient(t, h)
	in := map[string]any{"name": "lan6", "network": "fd00:20::/64", "rangeStart": "fd00:20::1000", "rangeEnd": "fd00:20::10ff",
		"ddnsDomain": "invites.lan"}
	bad := map[string]any{"name": "x", "network": "fd00::/48", "rangeStart": "10.0.0.1", "rangeEnd": "fd00::1"}
	if s := c.do("POST", "/api/v1/dhcp/v6/scopes", bad, nil); s != 422 {
		t.Fatalf("invalid scope: %d", s)
	}
	var sc scopeResp6
	if s := c.do("POST", "/api/v1/dhcp/v6/scopes", in, &sc); s != 201 {
		t.Fatalf("scope: %d", s)
	}
	if sc.Interface != "eth0.20" || sc.Size != 256 || len(sc.ReverseZones) != 1 || !strings.HasSuffix(sc.ReverseZones[0], ".ip6.arpa") {
		t.Fatalf("scope: %+v", sc)
	}
	ip := lease6(t, h, net.HardwareAddr{0xb8, 0x27, 0xeb, 1, 2, 3}, "pi")
	waitLookup(t, c, "pi.invites.lan", "AAAA", ip)
	ptr, _ := dns.ReverseAddr(ip)
	waitLookup(t, c, ptr, "PTR", "pi.invites.lan.")

	type leases struct{ Items []leaseResp6 }
	var ls leases
	if s := c.do("GET", "/api/v1/dhcp/v6/leases?q=pi", nil, &ls); s != 200 || len(ls.Items) != 1 {
		t.Fatalf("leases: %d %+v", s, ls)
	}
	if l := ls.Items[0]; l.IP != ip || l.MAC != "b8:27:eb:01:02:03" || l.Hostname != "pi" || l.DNSName == nil || l.Reserved || l.ScopeName != "lan6" {
		t.Fatalf("lease: %+v", l)
	}
	// Devices page: one entry with the IPv6 address.
	var dev inventoryItem
	if s := c.do("GET", "/api/v1/devices/b8:27:eb:01:02:03", nil, &dev); s != 200 || !dev.Active || len(dev.IPs) != 1 || dev.IPs[0] != ip {
		t.Fatalf("device: %d %+v", s, dev)
	}

	h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password")
	op := h.client()
	op.login("op", "operator password")
	if s := op.do("POST", "/api/v1/dhcp/v6/scopes", in, nil); s != 403 {
		t.Fatalf("operator creates a scope: %d", s)
	}
	var res dhcp6.Reservation
	path := "/api/v1/dhcp/v6/leases/" + sc.ID + "/" + ip
	if s := op.do("POST", path+"/reserve", nil, &res); s != 201 || res.IP != ip || res.DUID == "" || res.MAC != "b8:27:eb:01:02:03" {
		t.Fatalf("reserve: %d %+v", s, res)
	}
	if s := op.do("POST", path+"/reserve", nil, nil); s != 409 {
		t.Fatalf("reserved twice: %d", s)
	}
	if s := op.do("PUT", "/api/v1/dhcp/v6/reservations/"+res.ID, map[string]any{"scopeId": sc.ID, "ip": "fd00:20::50", "duid": res.DUID,
		"hostname": "framboise"}, &res); s != 200 || res.IP != "fd00:20::50" {
		t.Fatalf("reservation: %d %+v", s, res)
	}
	if s := op.do("PUT", "/api/v1/dhcp/v6/reservations/"+res.ID, map[string]any{"scopeId": sc.ID, "ip": "fd00:20::1", "duid": res.DUID}, nil); s != 422 {
		t.Fatalf("reservation of an address of this server: %d", s)
	}
	if s := op.do("DELETE", path, nil, nil); s != 204 {
		t.Fatalf("release: %d", s)
	}
	waitLookup(t, c, "pi.invites.lan", "AAAA", "")
	for _, p := range []string{"/x", "/10.0.0.1", "/fd00:20::9999"} {
		if s := op.do("DELETE", "/api/v1/dhcp/v6/leases/"+sc.ID+p, nil, nil); s != 404 {
			t.Fatalf("release %s: %d", p, s)
		}
	}
	// The reserved address and its name are given to the device.
	if got := lease6(t, h, net.HardwareAddr{0xb8, 0x27, 0xeb, 1, 2, 3}, "pi"); got != "fd00:20::50" {
		t.Fatalf("reserved address: %s", got)
	}
	waitLookup(t, c, "framboise.invites.lan", "AAAA", "fd00:20::50")

	// Deleting the scope removes leases and records.
	if s := op.do("DELETE", "/api/v1/dhcp/v6/scopes/"+sc.ID, nil, nil); s != 403 {
		t.Fatalf("operator deletes a scope: %d", s)
	}
	if s := c.do("DELETE", "/api/v1/dhcp/v6/scopes/"+sc.ID, nil, nil); s != 204 {
		t.Fatalf("delete: %d", s)
	}
	waitLookup(t, c, "framboise.invites.lan", "AAAA", "")
	if s := c.do("GET", "/api/v1/dhcp/v6/leases?all=true", nil, &ls); s != 200 || len(ls.Items) != 0 {
		t.Fatalf("leases left: %d %+v", s, ls)
	}
}
