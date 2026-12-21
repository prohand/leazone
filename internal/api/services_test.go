package api

import (
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/auth"
)

// Services and safe search: a rule by network, the global set, and what
// "test a domain" says about them.
func TestBlockServicesAPI(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	c.do("PUT", "/api/v1/settings/modules", map[string]bool{"blocking": true}, nil)
	if _, err := h.auth.CreateUser(t.Context(), "lecteur", auth.RoleReadonly, adminPass); err != nil {
		t.Fatal(err)
	}
	ro := h.client()
	ro.login("lecteur", adminPass)

	const base = "/api/v1/blocking/services"
	off := map[string]any{"google": false, "bing": false, "duckduckgo": false, "youtube": ""}
	set := map[string]any{"services": []string{"netflix"}, "safeSearch": map[string]any{"google": true, "youtube": "strict"}}
	ro.expect("PUT", base+"/global", set, 403, TForbidden)
	if s := c.do("PUT", base+"/global", set, nil); s != 200 {
		t.Fatalf("global: %d", s)
	}
	c.expect("PUT", base+"/global", map[string]any{"services": []string{"nope"}, "safeSearch": off}, 422, TValidation)

	rule := map[string]any{"targetKind": "network", "target": "192.168.30.0/24", "services": []string{"tiktok"}, "safeSearch": off}
	ro.expect("POST", base+"/rules", rule, 403, TForbidden)
	var made struct {
		ID      string
		Enabled bool
	}
	if s := c.do("POST", base+"/rules", rule, &made); s != 201 || made.ID == "" || !made.Enabled {
		t.Fatalf("rule: %d %+v", s, made)
	}
	c.expect("POST", base+"/rules", map[string]any{"targetKind": "vlan", "target": "30", "services": []string{}, "safeSearch": off}, 422, TValidation)

	var list struct {
		Catalog []struct{ ID, Name string }
		Global  struct{ Services []string }
		Rules   []struct{ Target string }
	}
	if s := ro.do("GET", base, nil, &list); s != 200 || len(list.Catalog) < 20 || len(list.Global.Services) != 1 || len(list.Rules) != 1 {
		t.Fatalf("list: %d %+v", s, list)
	}

	type answer struct {
		Blocked         bool
		Reason, Rewrite string
		Other           []string
	}
	check := func(name, client string) (a answer) {
		t.Helper()
		if s := ro.do("POST", "/api/v1/blocking/check", map[string]string{"name": name, "client": client}, &a); s != 200 {
			t.Fatalf("check %s: %d", name, s)
		}
		return a
	}
	if a := check("www.netflix.com", ""); !a.Blocked || !strings.Contains(a.Reason, "Netflix") {
		t.Errorf("netflix: %+v", a)
	}
	if a := check("www.google.fr", ""); a.Blocked || a.Rewrite != "forcesafesearch.google.com" {
		t.Errorf("google: %+v", a)
	}
	if a := check("v16.tiktokcdn.com", "192.168.30.7"); !a.Blocked || !strings.Contains(a.Reason, "192.168.30.0/24") {
		t.Errorf("tiktok in the network: %+v", a)
	}
	if a := check("tiktok.com", "192.168.1.7"); a.Blocked || len(a.Other) != 1 {
		t.Errorf("tiktok elsewhere: %+v", a)
	}

	rule["enabled"] = false
	if s := c.do("PUT", base+"/rules/"+made.ID, rule, nil); s != 200 {
		t.Fatalf("update: %d", s)
	}
	if a := check("tiktok.com", "192.168.30.7"); a.Blocked {
		t.Errorf("disabled rule: %+v", a)
	}
	if s := c.do("DELETE", base+"/rules/"+made.ID, nil, nil); s != 204 {
		t.Fatalf("delete: %d", s)
	}
	c.expect("DELETE", base+"/rules/"+made.ID, nil, 404, TNotFound)
}

// The rules are in the configuration history: an undo puts them back and
// reloads the blocking.
func TestBlockServicesUndo(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	c.do("PUT", "/api/v1/settings/modules", map[string]bool{"blocking": true}, nil)
	blocked := func() bool {
		var d struct{ Blocked bool }
		if s := c.do("POST", "/api/v1/blocking/check", map[string]string{"name": "www.netflix.com"}, &d); s != 200 {
			t.Fatalf("check: %d", s)
		}
		return d.Blocked
	}
	set := map[string]any{"services": []string{"netflix"}, "safeSearch": map[string]any{"youtube": ""}}
	if s := c.do("PUT", "/api/v1/blocking/services/global", set, nil); s != 200 {
		t.Fatalf("global: %d", s)
	}
	entry := c.header.Get(HistoryHeader)
	if !blocked() {
		t.Fatal("not blocked")
	}
	if s := c.do("POST", "/api/v1/history/"+entry+"/undo", map[string]any{}, nil); s != 200 || blocked() {
		t.Fatalf("still blocked after the undo: %d", s)
	}
}
