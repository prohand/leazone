package api

import "testing"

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
}

func TestDNSRecursiveSetting(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var st struct {
		Recursive         bool
		RecursionNetworks []string
		CacheMaxTTL       int `json:"cacheMaxTtl"`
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
}
