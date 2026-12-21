package api

import (
	"strings"
	"testing"
	"time"
)

// Secondary zones and transfer rules through the API: conflicts with the
// local zones, keys of the right usage only, re-verification.
func TestZoneTransfersAPI(t *testing.T) {
	h := newHarness(t, nil)
	c, secret, _ := adminWithSecret(t, h)
	var z struct {
		ID       string
		Transfer struct{ Networks, Keys, Notify []string }
	}
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	if z.Transfer.Networks == nil || len(z.Transfer.Networks)+len(z.Transfer.Keys)+len(z.Transfer.Notify) != 0 {
		t.Fatalf("a new zone may be copied: %+v", z)
	}
	type keyResp struct {
		Item struct {
			ID, Usage string
			Zones     []string
		}
		Secret string
	}
	var upd, xfr keyResp
	c.do("POST", "/api/v1/dns/tsig-keys", map[string]any{"name": "maj", "zones": []string{z.ID}}, &upd)
	c.expect("POST", "/api/v1/dns/tsig-keys", map[string]any{"name": "x", "usage": "transfer", "secret": "c2hvcnQ="}, 422, TValidation)
	c.expect("POST", "/api/v1/dns/tsig-keys", map[string]any{"name": "x", "zones": []string{z.ID}, "secret": strings.Repeat("A", 44)}, 422, TValidation)
	if s := c.do("POST", "/api/v1/dns/tsig-keys", map[string]any{"name": "copie", "usage": "transfer", "zones": []string{z.ID}}, &xfr); s != 201 || xfr.Item.Usage != "transfer" || len(xfr.Item.Zones) != 0 || upd.Item.Usage != "update" {
		t.Fatalf("keys: %d %+v %+v", s, upd, xfr)
	}
	// A transfer key cannot be turned into an update key.
	c.expect("PUT", "/api/v1/dns/tsig-keys/"+xfr.Item.ID, map[string]any{"zones": []string{z.ID}}, 409, TConflict)

	rule := "/api/v1/dns/zones/" + z.ID + "/transfer"
	c.expect("PUT", rule, map[string]any{"keys": []string{upd.Item.ID}}, 422, TValidation)
	c.expect("PUT", rule, map[string]any{"networks": []string{"0.0.0.0/0"}}, 422, TValidation)
	c.expect("PUT", rule, map[string]any{"notify": []string{"ns.exemple.org"}}, 422, TValidation)
	in := map[string]any{"networks": []string{"192.0.2.5"}, "keys": []string{xfr.Item.ID}, "notify": []string{"192.0.2.5"}}
	if s := c.do("PUT", rule, in, &z); s != 200 || z.Transfer.Networks[0] != "192.0.2.5/32" || z.Transfer.Notify[0] != "192.0.2.5:53" {
		t.Fatalf("rule: %d %+v", s, z)
	}
	c.expect("DELETE", "/api/v1/dns/tsig-keys/"+xfr.Item.ID, nil, 409, TConflict)

	const path = "/api/v1/dns/secondary-zones"
	c.expect("POST", path, map[string]any{"name": "maison.lan", "primaries": []string{"127.0.0.1:1"}}, 409, TConflict)
	c.expect("POST", path, map[string]any{"name": "ex.org", "primaries": []string{}}, 422, TValidation)
	c.expect("POST", path, map[string]any{"name": "ex.org", "primaries": []string{"127.0.0.1:1"}, "tsigKeyId": upd.Item.ID}, 422, TValidation)
	var s struct {
		ID     string
		Status struct{ State, Error string }
	}
	if code := c.do("POST", path, map[string]any{"name": "ex.org", "primaries": []string{"127.0.0.1:1"}, "tsigKeyId": xfr.Item.ID}, &s); code != 201 || s.Status.State != "empty" {
		t.Fatalf("create: %d %+v", code, s)
	}
	c.expect("POST", "/api/v1/dns/zones", map[string]any{"name": "ex.org"}, 409, TConflict)
	if code := c.do("POST", path+"/"+s.ID+"/refresh", nil, &s); code != 200 || s.Status.Error == "" {
		t.Fatalf("refresh: %d %+v", code, s)
	}
	var recs struct {
		Items []any
		Total int
	}
	if code := c.do("GET", path+"/"+s.ID+"/records?limit=10", nil, &recs); code != 200 || recs.Items == nil {
		t.Fatalf("records: %d %+v", code, recs)
	}
	c.expect("GET", path+"/nope/records", nil, 404, TNotFound)

	// Its records are not those of a zone: nothing can write them.
	c.expect("POST", "/api/v1/dns/zones/"+s.ID+"/records", map[string]any{"name": "a", "type": "A", "data": map[string]any{"ip": "192.0.2.1"}}, 404, TNotFound)

	h.clock = 6 * time.Minute
	c.expect("PUT", rule, in, 403, TStepUp)
	c.expect("DELETE", path+"/"+s.ID, nil, 403, TStepUp)
	if code := c.do("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": totpCode(t, secret, time.Now().Add(h.clock))}, nil); code != 200 {
		t.Fatalf("step-up: %d", code)
	}
	if code := c.do("DELETE", path+"/"+s.ID, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	var raw map[string]any
	c.do("GET", "/api/v1/audit", nil, &raw)
	if j := jsonString(raw); strings.Contains(j, xfr.Secret) || !strings.Contains(j, "dns.secondary.create") || !strings.Contains(j, "dns.zone.transfer") {
		t.Fatalf("audit: %s", j)
	}
}
