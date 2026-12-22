package api

import (
	"strings"
	"testing"
)

func TestDHCP6Settings(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	type view struct {
		Settings struct {
			Enabled      bool
			Interfaces   []string
			DNSServers   []string
			Domains      []string
			RefreshHours int
			Relays       []string
		}
		Status struct{ Enabled bool }
	}
	var v view
	if s := c.do("GET", "/api/v1/dhcp/v6", nil, &v); s != 200 || v.Settings.Enabled || v.Settings.RefreshHours != 24 || v.Settings.Interfaces == nil {
		t.Fatalf("default: %d %+v", s, v)
	}
	c.expect("PUT", "/api/v1/dhcp/v6", map[string]any{"enabled": true}, 422, TValidation)
	c.expect("PUT", "/api/v1/dhcp/v6", map[string]any{"interfaces": []string{"eth0"}, "dnsServers": []string{"192.0.2.1"}}, 422, TValidation)
	if s := c.do("PUT", "/api/v1/dhcp/v6", map[string]any{"enabled": true, "interfaces": []string{"eth0"}, "dnsServers": []string{"FD00::53"},
		"domains": []string{"Maison.lan."}, "refreshHours": 12}, &v); s != 200 {
		t.Fatalf("save: %d", s)
	}
	if !v.Settings.Enabled || v.Settings.DNSServers[0] != "fd00::53" || v.Settings.Domains[0] != "maison.lan" || v.Settings.RefreshHours != 12 || !v.Status.Enabled {
		t.Fatalf("saved: %+v", v)
	}
	// The interface does not know the relays yet: it keeps them.
	body := map[string]any{"enabled": true, "interfaces": []string{"eth0"}, "relays": []string{"FD00::1"}}
	c.do("PUT", "/api/v1/dhcp/v6", body, nil)
	delete(body, "relays")
	c.do("PUT", "/api/v1/dhcp/v6", body, nil)
	if c.do("GET", "/api/v1/dhcp/v6", nil, &v); len(v.Settings.Relays) != 1 || v.Settings.Relays[0] != "fd00::1" {
		t.Fatalf("relays: %+v", v)
	}
	body["relays"] = []string{}
	if c.do("PUT", "/api/v1/dhcp/v6", body, &v); len(v.Settings.Relays) != 0 {
		t.Fatalf("relays kept: %+v", v)
	}
}

func TestDNSRecursiveSetting(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var st struct {
		Recursive         bool
		RecursionNetworks []string
		CacheMaxTTL       int `json:"cacheMaxTtl"`
		ServeStale        bool
		StaleMaxAge       int
	}
	if s := c.do("GET", "/api/v1/dns/settings", nil, &st); s != 200 || st.Recursive {
		t.Fatalf("default: %d %+v", s, st)
	}
	body := map[string]any{"cacheSize": 100, "cacheMaxTtl": 3600, "recursionNetworks": []string{"10.0.0.0/8"}, "recursive": true}
	if s := c.do("PUT", "/api/v1/dns/settings", body, &st); s != 200 || !st.Recursive {
		t.Fatalf("put: %d %+v", s, st)
	}
	st.Recursive = false
	if c.do("GET", "/api/v1/dns/settings", nil, &st); !st.Recursive || st.CacheMaxTTL != 3600 {
		t.Fatalf("saved: %+v", st)
	}
	// A client that does not know the stale settings keeps them.
	if !st.ServeStale || st.StaleMaxAge != 86400 {
		t.Fatalf("stale settings changed by an older client: %+v", st)
	}
	body["serveStale"], body["staleMaxAge"] = false, 59
	c.expect("PUT", "/api/v1/dns/settings", body, 422, TValidation)
	body["staleMaxAge"] = 3600
	if s := c.do("PUT", "/api/v1/dns/settings", body, &st); s != 200 || st.ServeStale || st.StaleMaxAge != 3600 {
		t.Fatalf("stale settings: %d %+v", s, st)
	}
}

func TestDNSViews(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var z, v, rec struct{ ID, ViewID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	c.expect("POST", "/api/v1/dns/views", map[string]any{"name": "VPN", "networks": []string{"x"}}, 422, TValidation)
	if s := c.do("POST", "/api/v1/dns/views", map[string]any{"name": "VPN", "networks": []string{"10.8.0.0/24"}}, &v); s != 201 {
		t.Fatalf("create view: %d", s)
	}
	recs := "/api/v1/dns/zones/" + z.ID + "/records"
	c.do("POST", recs, map[string]any{"name": "nas", "type": "A", "data": map[string]string{"ip": "192.168.1.10"}}, nil)
	if s := c.do("POST", recs, map[string]any{"name": "nas", "type": "A", "data": map[string]string{"ip": "10.8.0.10"}, "viewId": v.ID}, &rec); s != 201 || rec.ViewID != v.ID {
		t.Fatalf("create record: %d %+v", s, rec)
	}
	c.expect("DELETE", "/api/v1/dns/views/"+v.ID, nil, 409, TConflict)
	for client, want := range map[string]string{"": "192.168.1.10", "192.168.1.5": "192.168.1.10", "10.8.0.5": "10.8.0.10"} {
		var lr struct {
			View    string
			Answers []string
		}
		c.do("POST", "/api/v1/dns/lookup", map[string]string{"name": "nas.maison.lan", "type": "A", "client": client}, &lr)
		if len(lr.Answers) != 1 || !strings.HasSuffix(lr.Answers[0], want) || (lr.View == "VPN") != (client == "10.8.0.5") {
			t.Errorf("seen from %q: %+v", client, lr)
		}
	}
	c.expect("POST", "/api/v1/dns/lookup", map[string]string{"name": "nas.maison.lan", "type": "A", "client": "nope"}, 422, TValidation)
	c.do("DELETE", recs+"/"+rec.ID, nil, nil)
	if s := c.do("DELETE", "/api/v1/dns/views/"+v.ID, nil, nil); s != 204 {
		t.Fatalf("delete view: %d", s)
	}
}
