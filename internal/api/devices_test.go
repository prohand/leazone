package api

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/devices"
)

// The list joins leases, reservations, DNS questions and labels.
func TestInventory(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)
	ctx := context.Background()
	in := map[string]any{"name": "20", "vlanId": 20, "network": "10.20.0.0/24", "rangeStart": "10.20.0.100",
		"rangeEnd": "10.20.0.199", "gateway": "10.20.0.1", "dnsServers": []string{"10.20.0.2"}, "interface": "eth0.20", "ddnsDomain": "invites.lan"}
	var sc struct{ ID string }
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, &sc); s != 201 {
		t.Fatalf("scope: %d", s)
	}
	if s := c.do("PATCH", "/api/v1/interfaces/eth0.20", map[string]any{"dhcpEnabled": true}, nil); s != 200 {
		t.Fatalf("interface: %d", s)
	}
	pi := lease(t, h, []byte{0xb8, 0x27, 0xeb, 1, 2, 3}, "pi")
	lease(t, h, []byte{0xda, 0, 0, 0, 0, 1}, "tel")
	if s := c.do("POST", "/api/v1/dhcp/reservations", map[string]any{"scopeId": sc.ID, "mac": "00:11:22:33:44:55", "ip": "10.20.0.50", "hostname": "nas"}, nil); s != 201 {
		t.Fatalf("reservation: %d", s)
	}
	h.srv.activity.Touch(netip.MustParseAddr("10.20.0.60"), time.Now())                   // fixed address
	h.srv.activity.Touch(netip.MustParseAddr("10.20.0.2"), time.Now())                    // our own address
	h.srv.activity.Touch(pi, time.Now())                                                  // leased address
	h.srv.activity.Touch(netip.MustParseAddr("10.20.0.50"), time.Now().Add(-2*time.Hour)) // reserved, without a lease
	if _, err := h.srv.devices.Learn(ctx, []devices.Seen{{MAC: "00:aa:00:00:00:09", IP: "10.20.0.70", ScopeID: sc.ID, At: time.Now().Add(-48 * time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	list := func() map[string]inventoryItem {
		t.Helper()
		var out struct {
			Items []inventoryItem
			Total int
		}
		if s := c.do("GET", "/api/v1/devices", nil, &out); s != 200 || out.Total != len(out.Items) {
			t.Fatalf("list: %d %+v", s, out)
		}
		m := map[string]inventoryItem{}
		for _, d := range out.Items {
			m[d.ID] = d
		}
		return m
	}
	m := list()
	if len(m) != 5 {
		t.Fatalf("devices: %+v", m)
	}
	if d := m["b8:27:eb:01:02:03"]; d.Manufacturer != "Raspberry Pi Foundation" || !d.Active || d.Hostname != "pi" || len(d.IPs) != 1 || d.VLANID == nil || *d.VLANID != 20 {
		t.Fatalf("pi: %+v", d)
	}
	if d := m["da:00:00:00:00:01"]; !d.RandomMAC || d.Manufacturer != "" {
		t.Fatalf("random: %+v", d)
	}
	if d := m["00:11:22:33:44:55"]; !d.Reserved || d.Active || d.LastSeen == nil || d.Hostname != "nas" {
		t.Fatalf("reserved: %+v", d)
	}
	if d := m["10.20.0.60"]; d.Source != "dns" || !d.Active || d.MAC != "" || d.ScopeName != "20" {
		t.Fatalf("fixed: %+v", d)
	}
	if d := m["00:aa:00:00:00:09"]; d.Active || d.IPs[0] != "10.20.0.70" {
		t.Fatalf("old: %+v", d)
	}

	// Name, tags: shown wherever the client is named.
	if s := c.do("PUT", "/api/v1/devices/B8-27-EB-01-02-03", map[string]any{"name": "Domotique", "note": "", "tags": []string{"IoT"}}, nil); s != 200 {
		t.Fatalf("label: %d", s)
	}
	var ls struct{ Items []leaseResp }
	c.do("GET", "/api/v1/dhcp/leases?q=domotique", nil, &ls)
	if len(ls.Items) != 1 || ls.Items[0].DeviceName != "Domotique" {
		t.Fatalf("leases: %+v", ls)
	}
	if s := c.do("PUT", "/api/v1/devices/10.20.0.60", map[string]any{"name": "Imprimante", "note": "", "tags": []string{}}, nil); s != 200 {
		t.Fatalf("label: %d", s)
	}
	names := h.srv.hostNames(ctx, map[string]bool{pi.String(): true, "10.20.0.60": true, "10.20.0.61": true})
	if len(names) != 2 || names[pi.String()] != "Domotique" || names["10.20.0.60"] != "Imprimante" {
		t.Fatalf("names: %v", names)
	}

	c.expect("PUT", "/api/v1/devices/nope", map[string]any{"name": "x", "note": "", "tags": []string{}}, 400, TBadRequest)
	c.expect("PUT", "/api/v1/devices/10.20.0.60", map[string]any{"name": "a\nb", "note": "", "tags": []string{}}, 422, TValidation)
	c.expect("DELETE", "/api/v1/devices/b8:27:eb:01:02:03", nil, 409, TConflict) // active
	c.expect("DELETE", "/api/v1/devices/00:11:22:33:44:55", nil, 409, TConflict) // reserved
	c.expect("DELETE", "/api/v1/devices/00:00:00:00:00:77", nil, 404, TNotFound)
	if s := c.do("DELETE", "/api/v1/devices/00:aa:00:00:00:09", nil, nil); s != 204 {
		t.Fatalf("forget: %d", s)
	}
	if _, ok := list()["00:aa:00:00:00:09"]; ok {
		t.Fatal("forgotten device still listed")
	}
}
