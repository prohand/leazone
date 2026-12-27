package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// A secret is left out of the audit, not the fact that it changed.
func TestSSOSecretAudited(t *testing.T) {
	h, idp, c := ssoHarness(t)
	c.saveSSO(idp.settings(nil))
	n := len(h.audited("settings.update"))
	c.saveSSO(idp.settings(map[string]any{"clientSecret": "another-secret-value"}))
	if got := len(h.audited("settings.update")); got != n+1 {
		t.Errorf("client secret changed: %d audit entries, want %d", got, n+1)
	}
}

func TestNotifySecretAudited(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	save := func(id, url, secret string) string {
		var v struct {
			Settings struct {
				Channels []struct{ ID string } `json:"channels"`
			} `json:"settings"`
		}
		in := map[string]any{"channels": []map[string]any{{"id": id, "type": "webhook", "name": "Chat", "enabled": true, "url": url,
			"header": "X-Secret", "secret": secret}}, "events": map[string]bool{}, "cooldownMinutes": 30}
		if s := c.do("PUT", "/api/v1/settings/notifications", in, &v); s != 200 {
			t.Fatal(s)
		}
		return v.Settings.Channels[0].ID
	}
	id := save("", "https://chat.example/hooks/AAAA", "one")
	n := len(h.audited("settings.update"))
	save(id, "https://chat.example/hooks/BBBB", "one")
	if got := len(h.audited("settings.update")); got != n+1 {
		t.Errorf("webhook address changed: %d audit entries, want %d", got, n+1)
	}
	n = len(h.audited("settings.update"))
	save(id, "https://chat.example/hooks/BBBB", "two")
	if got := len(h.audited("settings.update")); got != n+1 {
		t.Errorf("secret changed: %d audit entries, want %d", got, n+1)
	}
	n = len(h.audited("settings.update"))
	save(id, "https://chat.example/hooks/BBBB", "two")
	if got := len(h.audited("settings.update")); got != n {
		t.Error("audit entry without any change")
	}
}

// Fields left out keep their value, and a list replaced is a change.
func TestDNSSettingsPartial(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	st := map[string]any{}
	c.do("GET", "/api/v1/dns/settings", nil, &st)
	st["rebindProtection"], st["rebindExceptions"], st["doh"], st["dot"] = true, []string{"a.lan"}, true, true
	if s := c.do("PUT", "/api/v1/dns/settings", st, nil); s != 200 {
		t.Fatal(s)
	}
	n := len(h.audited("dns.settings.update"))
	st["rebindExceptions"] = []string{"b.lan"}
	c.do("PUT", "/api/v1/dns/settings", st, nil)
	if got := len(h.audited("dns.settings.update")); got != n+1 {
		t.Errorf("exception replaced: %d audit entries, want %d", got, n+1)
	}
	delete(st, "doh")
	delete(st, "dot")
	out := map[string]any{}
	c.do("PUT", "/api/v1/dns/settings", st, &out)
	if out["doh"] != true || out["dot"] != true {
		t.Errorf("doh and dot omitted (openapi: unchanged): got %v and %v", out["doh"], out["dot"])
	}
}

func TestNamesCountedInCharacters(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var p problemFull
	if s := c.do("POST", "/api/v1/me/tokens", map[string]any{"name": strings.Repeat("é", 40), "scope": "read"}, &p); s != 201 {
		t.Errorf("40 characters: %d %+v", s, p)
	}
	if s := c.do("POST", "/api/v1/vlans", map[string]any{"name": strings.Repeat("é", 40), "vlanId": 20}, &p); s == 422 && p.Errors["name"] != "" {
		t.Errorf("vlan: 40 characters: %d %+v", s, p)
	}
}

func TestDNSSettingsHistory(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	st := map[string]any{}
	c.do("GET", "/api/v1/dns/settings", nil, &st)
	for _, d := range []string{"a.lan", "b.lan"} {
		st["rebindExceptions"] = []string{d}
		if s := c.do("PUT", "/api/v1/dns/settings", st, nil); s != 200 {
			t.Fatal(s)
		}
	}
	var hist struct {
		Items []struct{ Action, Target string }
	}
	c.do("GET", "/api/v1/history", nil, &hist)
	for _, it := range hist.Items {
		if it.Action != "dns.settings.update" {
			t.Errorf("history entry named %q (target %q), want dns.settings.update", it.Action, it.Target)
		}
	}
}

// The browsers send the ASCII form of a name with accents (Host, Origin).
func TestPublicURLWithAccents(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	if s := c.do("PUT", "/api/v1/settings/general", map[string]any{"publicUrl": "https://léa.lan"}, nil); s != 200 {
		t.Fatal(s)
	}
	req, _ := http.NewRequest("GET", "https://xn--la-bja.lan/api/v1/system/info", nil)
	resp, err := h.client().hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v struct {
		PasskeysAvailable         bool   `json:"passkeysAvailable"`
		PasskeysUnavailableReason string `json:"passkeysUnavailableReason"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&v)
	if !v.PasskeysAvailable {
		t.Errorf("passkeys refused at the public address: %s", v.PasskeysUnavailableReason)
	}
}
