package api

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/auth"
)

type histEntry struct {
	ID, Actor, Action, Target, Reason string
	Rows                              int
	Undoable                          bool
	Tables                            []string
	Changes                           []struct {
		Table, Label, Op string
		Fields           []struct {
			Name          string
			Before, After any
		}
	}
}

type histResult struct {
	ID, Last, Action, Target string
	Count, Rows              int
	StepUp                   bool
	Warnings                 []string
}

func (c *testClient) history(query string) []histEntry {
	c.h.t.Helper()
	var l struct{ Items []histEntry }
	if s := c.do("GET", "/api/v1/history"+query, nil, &l); s != 200 {
		c.h.t.Fatalf("history: %d", s)
	}
	return l.Items
}

func (c *testClient) answers(name string) string {
	c.h.t.Helper()
	var lr struct{ Answers []string }
	c.do("POST", "/api/v1/dns/lookup", map[string]string{"name": name, "type": "A"}, &lr)
	return strings.Join(lr.Answers, ",")
}

// A change made through the API is one entry, and its undo is served right
// away, audited, and an entry too.
func TestHistoryUndo(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var z, rec struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	created := c.header.Get(HistoryHeader)
	c.do("POST", "/api/v1/dns/zones/"+z.ID+"/records", map[string]any{"name": "nas", "type": "A", "data": map[string]string{"ip": "192.168.20.5"}}, &rec)
	if s := c.do("DELETE", "/api/v1/dns/zones/"+z.ID+"/records/"+rec.ID, nil, nil); s != 204 {
		t.Fatalf("delete: %d", s)
	}
	id := c.header.Get(HistoryHeader)
	if id == "" || c.answers("nas.maison.lan") != "" {
		t.Fatalf("no entry (%q) or record still served", id)
	}
	c.do("GET", "/api/v1/dns/zones", nil, nil)
	if c.header.Get(HistoryHeader) != "" {
		t.Fatal("a read made an entry")
	}

	list := c.history("")
	if len(list) != 3 || list[0].ID != id || list[0].Action != "dns.record.delete" || list[0].Actor != "admin" || !list[0].Undoable {
		t.Fatalf("history: %+v", list)
	}
	if l := c.history("?q=192.168.20.5"); len(l) != 2 {
		t.Fatalf("search in the values: %+v", l)
	}
	if l := c.history("?kind=dhcp"); len(l) != 0 {
		t.Fatalf("kind: %+v", l)
	}
	c.expect("GET", "/api/v1/history?kind=nope", nil, 422, TValidation)
	c.expect("GET", "/api/v1/history?cursor=nope", nil, 422, TValidation)
	c.expect("GET", "/api/v1/history/nope", nil, 404, TNotFound)
	var e histEntry
	c.do("GET", "/api/v1/history/"+id, nil, &e)
	if len(e.Changes) != 1 || e.Changes[0].Op != "delete" || e.Changes[0].Label != "nas.maison.lan A" {
		t.Fatalf("detail: %+v", e)
	}

	var res histResult
	if s := c.do("POST", "/api/v1/history/"+id+"/undo", map[string]any{"dryRun": true}, &res); s != 200 || res.Rows != 1 || res.ID != "" {
		t.Fatalf("dry run: %d %+v", s, res)
	}
	if len(c.history("")) != 3 || c.answers("nas.maison.lan") != "" {
		t.Fatal("the dry run changed something")
	}
	if s := c.do("POST", "/api/v1/history/"+id+"/undo", map[string]any{}, &res); s != 200 || res.ID == "" {
		t.Fatalf("undo: %d %+v", s, res)
	}
	if a := c.answers("nas.maison.lan"); !strings.Contains(a, "192.168.20.5") {
		t.Fatalf("record not served after the undo: %q", a)
	}
	list = c.history("")
	if len(list) != 4 || list[0].Action != "history.undo" || !list[0].Undoable || list[1].Reason != "undone" {
		t.Fatalf("after the undo: %+v", list[:2])
	}
	c.expect("POST", "/api/v1/history/"+id+"/undo", map[string]any{}, 409, TConflict)
	var audit struct {
		Items []struct {
			Action  string
			Details map[string]any
		}
	}
	c.do("GET", "/api/v1/audit?action=history.", nil, &audit)
	if len(audit.Items) != 1 || audit.Items[0].Action != "history.undo" || audit.Items[0].Details["entry"] != id {
		t.Fatalf("audit: %+v", audit)
	}

	// Back to the empty zone, then a change seen since the preview.
	if s := c.do("POST", "/api/v1/history/"+created+"/revert", map[string]any{"dryRun": true}, &res); s != 200 || res.Count != 3 || res.Rows != 1 {
		t.Fatalf("revert preview: %d %+v", s, res)
	}
	c.do("POST", "/api/v1/dns/zones/"+z.ID+"/records", map[string]any{"name": "tv", "type": "A", "data": map[string]string{"ip": "192.168.20.6"}}, nil)
	c.expect("POST", "/api/v1/history/"+created+"/revert", map[string]any{"last": res.Last}, 409, TConflict)
	if s := c.do("POST", "/api/v1/history/"+created+"/revert", map[string]any{}, &res); s != 200 || res.Count != 4 {
		t.Fatalf("revert: %d %+v", s, res)
	}
	if a := c.answers("nas.maison.lan") + c.answers("tv.maison.lan"); a != "" {
		t.Fatalf("still served after the revert: %q", a)
	}
}

// An undo never does more than the caller could do by hand.
func TestHistoryPermissions(t *testing.T) {
	h := newHarness(t, nil)
	c, secret, _ := adminWithSecret(t, h)
	var z, rec struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	zone := c.header.Get(HistoryHeader)
	token := func(name, scope string, zones []string) *testClient {
		body := map[string]any{"name": name, "scope": scope}
		if zones != nil {
			body["zones"] = zones
		}
		var out struct{ Token string }
		if s := c.do("POST", "/api/v1/me/tokens", body, &out); s != 201 || out.Token == "" {
			t.Fatalf("token %s: %d", name, s)
		}
		tc := h.client()
		tc.origin, tc.token = "", out.Token
		return tc
	}
	limited, read, write := token("zone", "write", []string{z.ID}), token("ro", "read", nil), token("rw", "write", nil)
	if c.header.Get(HistoryHeader) != "" {
		t.Fatal("a token made an entry")
	}
	if s := limited.do("POST", "/api/v1/dns/zones/"+z.ID+"/records", map[string]any{"name": "nas", "type": "A", "data": map[string]string{"ip": "192.168.20.5"}}, &rec); s != 201 {
		t.Fatalf("limited token: %d", s)
	}
	id := limited.header.Get(HistoryHeader)

	h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password")
	h.auth.CreateUser(context.Background(), "ro", auth.RoleReadonly, "readonly password")
	op, ro := h.client(), h.client()
	op.login("op", "operator password")
	ro.login("ro", "readonly password")
	if len(c.history("")) != 2 {
		t.Fatalf("accounts and tokens must not be in the history: %+v", c.history(""))
	}
	for _, x := range []*testClient{limited, op, ro} {
		x.expect("GET", "/api/v1/history", nil, 403, TForbidden)
		x.expect("GET", "/api/v1/history/"+id, nil, 403, TForbidden)
	}
	for _, x := range []*testClient{limited, op, ro, read} {
		for _, verb := range []string{"undo", "revert"} {
			x.expect("POST", "/api/v1/history/"+id+"/"+verb, map[string]any{"dryRun": true}, 403, TForbidden)
			x.expect("POST", "/api/v1/history/"+id+"/"+verb, map[string]any{}, 403, TForbidden)
		}
	}
	anon := h.client()
	anon.expect("GET", "/api/v1/history", nil, 401, TUnauthenticated)

	// A plain write token does what needs no confirmation of identity.
	if s := write.do("POST", "/api/v1/history/"+id+"/undo", map[string]any{}, nil); s != 200 {
		t.Fatalf("write token: %d", s)
	}
	write.expect("POST", "/api/v1/history/"+zone+"/undo", map[string]any{}, 403, TForbidden)

	// Deleting the zone asks for a step-up, as by hand.
	h.clock = 6 * time.Minute
	var res histResult
	if s := c.do("POST", "/api/v1/history/"+zone+"/undo", map[string]any{"dryRun": true}, &res); s != 200 || !res.StepUp {
		t.Fatalf("preview: %d %+v", s, res)
	}
	c.expect("POST", "/api/v1/history/"+zone+"/undo", map[string]any{}, 403, TStepUp)
	if s := c.do("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}, nil); s != 200 {
		t.Fatalf("step-up: %d", s)
	}
	if s := c.do("POST", "/api/v1/history/"+zone+"/undo", map[string]any{}, nil); s != 200 {
		t.Fatalf("undo after the step-up: %d", s)
	}
	var zones struct{ Items []struct{ ID string } }
	if c.do("GET", "/api/v1/dns/zones", nil, &zones); len(zones.Items) != 0 {
		t.Fatalf("zone still there: %+v", zones)
	}
}

// The settings of the history itself, and a restore through the API.
func TestHistorySettingsAndRestore(t *testing.T) {
	h := newHarness(t, nil)
	c, secret, _ := adminWithSecret(t, h)
	set := map[string]any{"dnsQueries": true, "dhcpEvents": true, "retentionDays": 7, "maxSizeMb": 500, "historyDays": 30}
	var got struct{ HistoryDays int }
	if s := c.do("PUT", "/api/v1/logs/settings", set, &got); s != 200 || got.HistoryDays != 30 {
		t.Fatalf("log settings: %d %+v", s, got)
	}
	entry := c.header.Get(HistoryHeader)
	delete(set, "historyDays") // a client that does not know it
	if s := c.do("PUT", "/api/v1/logs/settings", set, &got); s != 200 || got.HistoryDays != 30 {
		t.Fatalf("log settings without the days: %d %+v", s, got)
	}
	set["historyDays"] = 366
	c.expect("PUT", "/api/v1/logs/settings", set, 422, TValidation)
	if s := c.do("POST", "/api/v1/history/"+entry+"/undo", map[string]any{}, nil); s != 200 {
		t.Fatalf("undo: %d", s)
	}
	if c.do("GET", "/api/v1/logs/settings", nil, &got); got.HistoryDays != 90 {
		t.Fatalf("days after the undo: %+v", got)
	}

	const pw = "un mot de passe solide"
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, nil)
	zone := c.header.Get(HistoryHeader)
	_, file := downloadBackup(t, c, pw)
	if strings.Contains(file, "history") {
		t.Fatal("the history is in the backup")
	}
	if s := c.do("POST", "/api/v1/restore", map[string]any{"password": pw, "content": file}, nil); s != 200 {
		t.Fatalf("restore: %d", s)
	}
	c = h.client()
	c.login("admin", adminPass)
	h.clock = 31 * time.Second
	if s := c.do("POST", "/api/v1/auth/mfa/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}, nil); s != 200 {
		t.Fatalf("login after the restore: %d", s)
	}
	list := c.history("")
	if list[0].Action != "backup.restore" || list[0].Reason != "restore" || list[1].ID != zone || list[1].Reason != "before-restore" {
		t.Fatalf("history after the restore: %+v", list)
	}
	c.expect("POST", "/api/v1/history/"+zone+"/undo", map[string]any{}, 409, TConflict)
}

// A zone comes back with the names of the DHCP clients, which are not in the
// history: they only renew their lease meanwhile.
func TestUndoZoneDeletionDHCPNames(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)
	if s := c.do("POST", "/api/v1/dhcp/scopes", map[string]any{"name": "20", "network": "10.20.0.0/24", "rangeStart": "10.20.0.100",
		"rangeEnd": "10.20.0.199", "interface": "eth0.20", "ddnsDomain": "invites.lan"}, nil); s != 201 {
		t.Fatalf("scope: %d", s)
	}
	if s := c.do("PATCH", "/api/v1/interfaces/eth0.20", map[string]any{"dhcpEnabled": true}, nil); s != 200 {
		t.Fatalf("interface: %d", s)
	}
	ip := lease(t, h, net.HardwareAddr{2, 0, 0, 0, 0, 1}, "tablette").String()
	waitLookup(t, c, "tablette.invites.lan", "A", ip)
	for _, name := range []string{"invites.lan", "0.20.10.in-addr.arpa"} {
		var zones struct{ Items []struct{ ID, Name string } }
		c.do("GET", "/api/v1/dns/zones", nil, &zones)
		for _, z := range zones.Items {
			if z.Name != name {
				continue
			}
			if s := c.do("DELETE", "/api/v1/dns/zones/"+z.ID, nil, nil); s != 204 {
				t.Fatalf("delete %s: %d", name, s)
			}
			id := c.header.Get(HistoryHeader)
			if s := c.do("POST", "/api/v1/history/"+id+"/undo", map[string]any{}, nil); s != 200 {
				t.Fatalf("undo %s: %d", name, s)
			}
		}
		waitLookup(t, c, "tablette.invites.lan", "A", ip)
		ptr, _ := dns.ReverseAddr(ip)
		waitLookup(t, c, ptr, "PTR", "tablette.invites.lan.")
	}
}
