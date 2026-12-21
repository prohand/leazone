package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A token limited to some zones lists them and manages their records, and
// gets 403 everywhere else; tokens without a limit keep working as before.
func TestZoneScopedToken(t *testing.T) {
	h := newHarness(t, nil)
	c, _, _ := adminWithSecret(t, h)
	var za, zb struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "a.lan"}, &za)
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "b.lan"}, &zb)
	var recB struct{ ID string }
	if s := c.do("POST", "/api/v1/dns/zones/"+zb.ID+"/records", map[string]any{"name": "x", "type": "A", "data": map[string]string{"ip": "10.0.0.1"}}, &recB); s != 201 {
		t.Fatalf("record in b: %d", s)
	}

	c.expect("POST", "/api/v1/me/tokens", map[string]any{"name": "e", "scope": "write", "zones": []string{}}, 422, TValidation)
	c.expect("POST", "/api/v1/me/tokens", map[string]any{"name": "u", "scope": "write", "zones": []string{"nope"}}, 422, TValidation)
	var created struct {
		Token string
		Item  struct{ Zones []string }
	}
	if s := c.do("POST", "/api/v1/me/tokens", map[string]any{"name": "acme", "scope": "write", "zones": []string{za.ID, za.ID}}, &created); s != 201 {
		t.Fatalf("scoped token: %d", s)
	}
	if len(created.Item.Zones) != 1 || created.Item.Zones[0] != za.ID {
		t.Fatalf("zones: %+v", created.Item)
	}
	var readOnly, plain struct{ Token string }
	c.do("POST", "/api/v1/me/tokens", map[string]any{"name": "ro", "scope": "read", "zones": []string{za.ID}}, &readOnly)
	c.do("POST", "/api/v1/me/tokens", map[string]any{"name": "all", "scope": "write"}, &plain)
	var list struct {
		Items []struct {
			Name  string
			Zones []string
		}
	}
	c.do("GET", "/api/v1/me/tokens", nil, &list)
	for _, it := range list.Items {
		if (it.Name == "all") != (it.Zones == nil) {
			t.Fatalf("token list: %+v", list.Items)
		}
	}

	tc := h.client()
	tc.origin, tc.token = "", created.Token
	var zones struct{ Items []struct{ ID string } }
	if s := tc.do("GET", "/api/v1/dns/zones", nil, &zones); s != 200 || len(zones.Items) != 1 || zones.Items[0].ID != za.ID {
		t.Fatalf("zone list: %d %+v", s, zones)
	}
	for _, p := range []string{"/dns/zones/" + za.ID, "/dns/zones/" + za.ID + "/records", "/dns/zones/" + za.ID + "/export"} {
		if s := tc.do("GET", "/api/v1"+p, nil, nil); s != 200 {
			t.Fatalf("GET %s: %d", p, s)
		}
	}
	var rec struct{ ID string }
	body := map[string]any{"name": "_acme-challenge", "type": "TXT", "data": map[string]string{"text": "tok"}}
	if s := tc.do("POST", "/api/v1/dns/zones/"+za.ID+"/records", body, &rec); s != 201 {
		t.Fatalf("record in its zone: %d", s)
	}
	if s := tc.do("DELETE", "/api/v1/dns/zones/"+za.ID+"/records/"+rec.ID, nil, nil); s != 204 {
		t.Fatalf("delete in its zone: %d", s)
	}
	// Another zone's record cannot be reached through the allowed zone.
	tc.expect("DELETE", "/api/v1/dns/zones/"+za.ID+"/records/"+recB.ID, nil, 404, TNotFound)

	// Another zone, and the zone itself (not its records): refused.
	for _, r := range []struct{ method, path string }{
		{"GET", "/dns/zones/" + zb.ID}, {"GET", "/dns/zones/" + zb.ID + "/records"}, {"GET", "/dns/zones/" + zb.ID + "/export"},
		{"POST", "/dns/zones/" + zb.ID + "/records"}, {"PUT", "/dns/zones/" + zb.ID + "/records/" + recB.ID},
		{"DELETE", "/dns/zones/" + zb.ID + "/records/" + recB.ID}, {"POST", "/dns/zones/" + zb.ID + "/import"},
		{"PATCH", "/dns/zones/" + za.ID}, {"DELETE", "/dns/zones/" + za.ID}, {"POST", "/dns/zones"},
	} {
		tc.expect(r.method, "/api/v1"+r.path, body, 403, TForbidden)
	}

	// Every other route of the API is refused, whatever its path parameters
	// (filled with the allowed zone, so only the route itself decides).
	allowed := map[string]bool{
		"GET /dns/zones": true, "GET /dns/zones/{id}": true, "GET /dns/zones/{id}/export": true,
		"POST /dns/zones/{id}/import": true, "GET /dns/zones/{id}/records": true, "POST /dns/zones/{id}/records": true,
		"PUT /dns/zones/{id}/records/{rid}": true, "DELETE /dns/zones/{id}/records/{rid}": true,
	}
	checked := 0
	for _, r := range h.srv.Routes() {
		// The callback of the SSO always redirects to a page (sso_test.go).
		if allowed[r.Method+" "+r.Path] || r.Path == "/events" || r.Path == ssoCallbackPath {
			continue
		}
		path := r.Path
		for strings.Contains(path, "{") {
			i, j := strings.Index(path, "{"), strings.Index(path, "}")
			v := "x"
			if path[i+1:j] == "id" {
				v = za.ID
			}
			path = path[:i] + v + path[j+1:]
		}
		var p problemResp
		s := tc.do(r.Method, "/api/v1"+path, nil, &p)
		if s == 403 {
			checked++
			continue
		}
		// Only the routes open without an account may answer otherwise.
		anon := h.client()
		anon.origin = ""
		if as := anon.do(r.Method, "/api/v1"+path, nil, nil); as == 401 || as == 403 {
			t.Errorf("%s %s with a zone token: %d %s", r.Method, path, s, p.Type)
		}
	}
	if checked < 100 {
		t.Fatalf("only %d routes refused", checked)
	}

	// Read-only and limited: reads its zone, writes nothing.
	tc.token = readOnly.Token
	if s := tc.do("GET", "/api/v1/dns/zones/"+za.ID+"/records", nil, nil); s != 200 {
		t.Fatalf("read token: %d", s)
	}
	tc.expect("POST", "/api/v1/dns/zones/"+za.ID+"/records", body, 403, TForbidden)

	// A token without a limit is not affected.
	tc.token = plain.Token
	if s := tc.do("GET", "/api/v1/dns/zones", nil, &zones); s != 200 || len(zones.Items) != 2 {
		t.Fatalf("plain token zones: %d %+v", s, zones)
	}
	if s := tc.do("GET", "/api/v1/dhcp/scopes", nil, nil); s != 200 {
		t.Fatalf("plain token elsewhere: %d", s)
	}
}

// TSIG keys: admin only, step-up to create and delete, the secret is
// returned once and never again.
func TestTSIGKeysAPI(t *testing.T) {
	h := newHarness(t, nil)
	c, secret, _ := adminWithSecret(t, h)
	var z struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)

	c.expect("POST", "/api/v1/dns/tsig-keys", map[string]any{"name": "k", "zones": []string{}}, 422, TValidation)
	var created struct {
		Item struct {
			ID, Name, Algorithm string
			Zones, Names, Types []string
		}
		Secret string
	}
	in := map[string]any{"name": "cert-manager", "zones": []string{z.ID}, "names": []string{"_acme-challenge.*"}, "types": []string{"TXT"}}
	if s := c.do("POST", "/api/v1/dns/tsig-keys", in, &created); s != 201 || len(created.Secret) != 44 || created.Item.Algorithm != "hmac-sha256" {
		t.Fatalf("create: %d %+v", s, created)
	}
	c.expect("POST", "/api/v1/dns/tsig-keys", in, 409, TConflict)
	var raw map[string]any
	c.do("GET", "/api/v1/dns/tsig-keys", nil, &raw)
	if strings.Contains(strings.ToLower(jsonString(raw)), "secret") || strings.Contains(jsonString(raw), created.Secret) {
		t.Fatalf("secret listed: %v", raw)
	}
	var upd struct{ Types []string }
	if s := c.do("PUT", "/api/v1/dns/tsig-keys/"+created.Item.ID, map[string]any{"zones": []string{z.ID}, "types": []string{"TXT", "A"}}, &upd); s != 200 || len(upd.Types) != 2 {
		t.Fatalf("update: %d %+v", s, upd)
	}
	// Without a recent step-up: create and delete are refused.
	h.clock = 6 * time.Minute
	c.expect("POST", "/api/v1/dns/tsig-keys", map[string]any{"name": "other", "zones": []string{z.ID}}, 403, TStepUp)
	c.expect("DELETE", "/api/v1/dns/tsig-keys/"+created.Item.ID, nil, 403, TStepUp)
	if s := c.do("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}, nil); s != 200 {
		t.Fatalf("step-up: %d", s)
	}
	if s := c.do("DELETE", "/api/v1/dns/tsig-keys/"+created.Item.ID, nil, nil); s != 204 {
		t.Fatalf("delete: %d", s)
	}

	// Tokens never manage keys.
	tc := h.client()
	tc.origin = ""
	var tok struct{ Token string }
	c.do("POST", "/api/v1/me/tokens", map[string]any{"name": "w", "scope": "write"}, &tok)
	tc.token = tok.Token
	tc.expect("POST", "/api/v1/dns/tsig-keys", in, 403, TForbidden)
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
