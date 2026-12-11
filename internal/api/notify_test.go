package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

func TestNotificationSettings(t *testing.T) {
	const pw = "sauvegarde très secrète"
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var mu sync.Mutex
	var got []http.Header
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		got = append(got, r.Header.Clone())
		mu.Unlock()
	}))
	defer hook.Close()

	var view struct {
		Settings struct {
			Channels []struct {
				ID        string `json:"id"`
				Name      string `json:"name"`
				SecretSet bool   `json:"secretSet"`
			} `json:"channels"`
			Events          map[string]bool `json:"events"`
			CooldownMinutes int             `json:"cooldownMinutes"`
		} `json:"settings"`
		Events []struct{ Type, Title string } `json:"events"`
	}
	if s := c.do("GET", "/api/v1/settings/notifications", nil, &view); s != 200 || len(view.Events) == 0 ||
		view.Settings.CooldownMinutes != 30 || !view.Settings.Events["dhcp.scope"] {
		t.Fatalf("defaults: %d %+v", s, view)
	}
	in := map[string]any{"channels": []map[string]any{{"type": "webhook", "name": "Chat", "enabled": true,
		"url": hook.URL, "header": "X-Secret", "secret": "jeton-très-secret"}}, "events": map[string]bool{"dns.forwarder": false}}
	c.expect("PUT", "/api/v1/settings/notifications", map[string]any{"channels": []map[string]any{{"type": "webhook", "url": "ftp://x"}}},
		422, TValidation)

	// Step-up needed: the session is no longer recent.
	h.clock = 10 * time.Minute
	c.expect("PUT", "/api/v1/settings/notifications", in, 403, TStepUp)
	h.clock = 0
	raw := map[string]any{}
	if s := c.do("PUT", "/api/v1/settings/notifications", in, &raw); s != 200 {
		t.Fatalf("save: %d %v", s, raw)
	}
	b, _ := json.Marshal(raw)
	if strings.Contains(string(b), "jeton-très-secret") || !strings.Contains(string(b), `"secretSet":true`) {
		t.Fatalf("secret returned: %s", b)
	}
	c.do("GET", "/api/v1/settings/notifications", nil, &view)
	if len(view.Settings.Channels) != 1 || !view.Settings.Channels[0].SecretSet || view.Settings.Events["dns.forwarder"] {
		t.Fatalf("saved: %+v", view.Settings)
	}
	id := view.Settings.Channels[0].ID

	// Test message to the saved channel, with its secret.
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if s := c.do("POST", "/api/v1/settings/notifications/test", map[string]string{"channelId": id}, &res); s != 200 || !res.OK {
		t.Fatalf("test: %d %+v", s, res)
	}
	mu.Lock()
	if len(got) != 1 || got[0].Get("X-Secret") != "jeton-très-secret" {
		t.Fatalf("webhook: %v", got)
	}
	mu.Unlock()
	c.expect("POST", "/api/v1/settings/notifications/test", map[string]string{"channelId": "nope"}, 422, TValidation)

	// Audited, never with the secret.
	entries, _, _ := h.audit.List(context.Background(), audit.Query{Q: "notif"})
	actions := map[string]bool{}
	for _, e := range entries {
		actions[e.Action] = true
		raw, _ := json.Marshal(e.Details)
		if strings.Contains(string(raw), "jeton-très-secret") {
			t.Fatalf("secret in the audit log: %s", raw)
		}
	}
	if !actions["settings.update"] || !actions["notify.test"] {
		t.Fatalf("audit: %v", actions)
	}

	// Read-only users cannot read the settings.
	if _, err := h.auth.CreateUser(context.Background(), "lecteur", auth.RoleReadonly, adminPass); err != nil {
		t.Fatal(err)
	}
	ro := h.client()
	ro.login("lecteur", adminPass)
	ro.expect("GET", "/api/v1/settings/notifications", nil, 403, TForbidden)

	// Backups carry the settings (secret sealed) and restore them.
	file, err := h.srv.backup.Create(context.Background(), pw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(file), "jeton-très-secret") || !strings.Contains(string(file), "notify") {
		t.Fatal("backup without the notification settings, or with the secret in clear")
	}
	h2 := newHarness(t, nil)
	if _, err := h2.srv.backup.Restore(context.Background(), file, pw, false); err != nil {
		t.Fatal(err)
	}
	if name, err := h2.srv.notify.Test(context.Background(), id); err != nil || name != "Chat" {
		t.Fatalf("restored channel: %q %v", name, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[1].Get("X-Secret") != "jeton-très-secret" {
		t.Fatalf("restored secret: %v", got)
	}
}
