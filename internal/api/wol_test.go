package api

import (
	"context"
	"net/netip"
	"testing"
)

func TestWakeOnLAN(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)

	type sent struct {
		mac string
		dst netip.Addr
	}
	var got []sent
	old := wakeSend
	wakeSend = func(_ context.Context, mac string, dst netip.Addr) error {
		got = append(got, sent{mac, dst})
		return nil
	}
	t.Cleanup(func() { wakeSend = old })

	var sc struct {
		ID     string
		Errors map[string]string
	}
	in := map[string]any{"name": "20", "vlanId": 20, "network": "10.20.0.0/24", "rangeStart": "10.20.0.100",
		"rangeEnd": "10.20.0.199", "gateway": "10.20.0.1", "dnsServers": []string{"10.20.0.2"}, "interface": "eth0.20", "ddnsDomain": "invites.lan"}
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, &sc); s != 201 {
		t.Fatalf("create scope: %d %v", s, sc.Errors)
	}

	var out struct{ SentTo string }
	if s := c.do("POST", "/api/v1/dhcp/wake", map[string]string{"mac": "AA-BB-CC-DD-EE-FF", "scopeId": sc.ID}, &out); s != 200 || out.SentTo != "10.20.0.255" {
		t.Fatalf("wake: %d %+v", s, out)
	}
	if len(got) != 1 || got[0].mac != "aa-bb-cc-dd-ee-ff" || got[0].dst.String() != "10.20.0.255" {
		t.Fatalf("sent: %+v", got)
	}
	if s := c.do("POST", "/api/v1/dhcp/wake", map[string]string{"mac": "aa:bb:cc:dd:ee:ff"}, &out); s != 200 || out.SentTo != "255.255.255.255" {
		t.Fatalf("wake without scope: %d %+v", s, out)
	}
	if s := c.do("POST", "/api/v1/dhcp/wake", map[string]string{"mac": "nope"}, nil); s != 422 {
		t.Fatalf("bad mac: %d", s)
	}
	if s := c.do("POST", "/api/v1/dhcp/wake", map[string]string{"mac": "aa:bb:cc:dd:ee:ff", "scopeId": "missing"}, nil); s != 404 {
		t.Fatalf("unknown scope: %d", s)
	}
	if len(got) != 2 {
		t.Fatalf("refused requests must not send: %d sends", len(got))
	}
}
