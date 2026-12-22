package api

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

func TestBackupDestinations(t *testing.T) {
	h := newHarness(t, nil)
	c, _, _ := adminWithSecret(t, h)
	if _, err := h.auth.CreateUser(t.Context(), "lecteur", auth.RoleReadonly, adminPass); err != nil {
		t.Fatal(err)
	}
	ro := h.client()
	ro.login("lecteur", adminPass)

	const base = "/api/v1/backup/destinations"
	ro.expect("GET", base, nil, 403, TForbidden)
	in := map[string]any{"type": "s3", "name": "Nuage", "enabled": false, "keep": 7, "region": "eu-west-3", "bucket": "sauvegardes",
		"accessKey": "AKIAEXAMPLE", "secret": "tres-secret-9"}
	var d struct {
		ID        string
		SecretSet bool
	}
	if s := c.do("POST", base, in, &d); s != 201 || !d.SecretSet {
		t.Fatalf("create: %d %+v", s, d)
	}
	var raw struct{ Items []map[string]any }
	if s := c.do("GET", base, nil, &raw); s != 200 || len(raw.Items) != 1 {
		t.Fatalf("list: %d", s)
	}
	for k, v := range raw.Items[0] {
		if v == "tres-secret-9" || k == "secret" || k == "secretEnc" {
			t.Errorf("secret returned in %s", k)
		}
	}
	// Another server: the secret must be typed again.
	in["secret"], in["endpoint"] = "", "https://ailleurs.example"
	c.expect("PUT", base+"/"+d.ID, in, 422, TValidation)
	c.expect("PUT", base+"/none", in, 404, TNotFound)
	c.expect("POST", base+"/"+d.ID+"/send", nil, 409, TConflict) // daily backups are off

	// A mounted folder, end to end: test, send now, list, read back, restore check.
	if s := c.do("PUT", "/api/v1/settings/general", map[string]any{"autoBackup": true, "backupPassword": "phrase de passe longue"}, nil); s != 200 {
		t.Fatalf("auto backup: %d", s)
	}
	dir := t.TempDir()
	in = map[string]any{"type": "folder", "name": "NAS", "enabled": true, "keep": 7, "path": dir}
	var res struct {
		OK    bool
		Error string
	}
	if s := c.do("POST", base+"/test", in, &res); s != 200 {
		t.Fatalf("test: %d", s)
	}
	if !res.OK && strings.Contains(res.Error, "en mémoire") {
		t.Skip("the temporary folder of this machine is in memory")
	}
	if !res.OK {
		t.Fatalf("folder refused: %s", res.Error)
	}
	c.expect("POST", base, map[string]any{"type": "folder", "name": "x", "enabled": true, "keep": 7, "path": h.srv.cfg.DataDir + "/x"}, 422, TValidation)
	if s := c.do("POST", base, in, &d); s != 201 {
		t.Fatalf("create folder: %d", s)
	}
	if s := c.do("POST", base+"/"+d.ID+"/send", nil, nil); s != 202 {
		t.Fatalf("send: %d", s)
	}
	var files struct {
		Items []struct {
			Name string
			Mine bool
		}
	}
	for deadline := time.Now().Add(10 * time.Second); len(files.Items) == 0; time.Sleep(20 * time.Millisecond) {
		c.do("GET", base+"/"+d.ID+"/files", nil, &files)
		if time.Now().After(deadline) {
			t.Fatal("nothing sent")
		}
	}
	if !files.Items[0].Mine {
		t.Errorf("files: %+v", files)
	}
	resp, err := c.hc.Get("https://" + testHost + base + "/" + d.ID + "/files/" + files.Items[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("read back: %d %v", resp.StatusCode, err)
	}
	if s := c.do("POST", "/api/v1/restore", map[string]any{"password": "phrase de passe longue", "content": string(body), "dryRun": true}, nil); s != 200 {
		t.Errorf("restore check: %d", s)
	}
	c.expect("GET", base+"/"+d.ID+"/files/leazone-20200101.yaml", nil, 404, TNotFound)
	if s := c.do("DELETE", base+"/"+d.ID, nil, nil); s != 204 {
		t.Errorf("delete: %d", s)
	}

	entries, _, _ := h.audit.List(t.Context(), audit.Query{Action: "backup.destination.create"})
	if len(entries) != 2 {
		t.Errorf("audit: %d entries", len(entries))
	}
	for _, e := range entries {
		for k, v := range e.Details {
			if v == "tres-secret-9" {
				t.Errorf("secret in the audit log: %s", k)
			}
		}
	}

	// Sending backups elsewhere needs a recent proof of identity.
	h.clock = 6 * time.Minute
	c.expect("POST", base, in, 403, TStepUp)
	c.expect("POST", base+"/test", in, 403, TStepUp)
}
