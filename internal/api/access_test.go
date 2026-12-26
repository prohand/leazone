package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

func TestTokenLimits(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var z, other struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "autre.lan"}, &other)
	rec := func(name, typ, val string) map[string]any {
		if typ == "TXT" {
			return map[string]any{"name": name, "type": typ, "data": map[string]any{"text": val}}
		}
		return map[string]any{"name": name, "type": typ, "data": map[string]any{"ip": val}}
	}
	base := "/api/v1/dns/zones/" + z.ID + "/records"
	var www struct{ ID string }
	if s := c.do("POST", base, rec("www", "A", "10.0.0.1"), &www); s != 201 {
		t.Fatalf("record: %d", s)
	}
	create := func(body map[string]any) *testClient {
		t.Helper()
		var out struct{ Token string }
		body["name"], body["scope"] = "t", "write"
		if s := c.do("POST", "/api/v1/me/tokens", body, &out); s != 201 {
			t.Fatalf("token: %d", s)
		}
		k := h.client()
		k.origin, k.token = "", out.Token
		return k
	}
	// Bad limits.
	for _, bad := range []map[string]any{
		{"networks": []string{"x"}}, {"names": []string{"www"}}, {"types": []string{"A"}},
		{"zones": []string{z.ID}, "names": []string{" "}},
	} {
		bad["name"], bad["scope"] = "t", "write"
		c.expect("POST", "/api/v1/me/tokens", bad, 422, TValidation)
	}
	// Records.
	acme := create(map[string]any{"zones": []string{z.ID}, "names": []string{"_acme-challenge*"}, "types": []string{"txt"}})
	var txt struct{ ID string }
	if s := acme.do("POST", base, rec("_acme-challenge.www.maison.lan.", "TXT", "x"), &txt); s != 201 {
		t.Fatalf("allowed record: %d", s)
	}
	if s := acme.do("PUT", base+"/"+txt.ID, rec("_acme-challenge.www", "TXT", "y"), nil); s != 200 {
		t.Fatalf("allowed change: %d", s)
	}
	acme.expect("POST", base, rec("_acme-challenge", "A", "10.0.0.6"), 403, TForbidden)
	acme.expect("POST", base, rec("www", "TXT", "x"), 403, TForbidden)
	acme.expect("PUT", base+"/"+www.ID, rec("_acme-challenge", "TXT", "x"), 403, TForbidden) // takes another record
	acme.expect("PUT", base+"/"+txt.ID, rec("www", "A", "10.0.0.6"), 403, TForbidden)
	acme.expect("DELETE", base+"/"+www.ID, nil, 403, TForbidden)
	acme.expect("POST", "/api/v1/dns/zones/"+z.ID+"/import", map[string]any{"content": "www 300 IN A 10.0.0.6\n"}, 403, TForbidden)
	acme.expect("POST", "/api/v1/dns/zones/"+other.ID+"/records", rec("_acme-challenge", "TXT", "x"), 403, TForbidden)
	if s := acme.do("DELETE", base+"/"+txt.ID, nil, nil); s != 204 {
		t.Fatalf("allowed delete: %d", s)
	}
	// Addresses.
	near := create(map[string]any{"networks": []string{"127.0.0.1", "10.0.0.0/8"}})
	if s := near.do("GET", "/api/v1/dns/zones", nil, nil); s != 200 {
		t.Fatalf("from an allowed address: %d", s)
	}
	near.expect("POST", "/api/v1/me/tokens", map[string]any{"name": "t2", "scope": "write"}, 403, TForbidden)
	create(map[string]any{"networks": []string{"10.1.2.3/8"}}).expect("GET", "/api/v1/dns/zones", nil, 401, TUnauthenticated)
	if len(h.audited("token.refused")) != 1 {
		t.Fatal("refusal not audited")
	}
}

func TestOpenAccess(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	ctx := context.Background()
	bob := h.user("bob", auth.RoleReadonly)
	if _, _, err := h.auth.CreateToken(ctx, bob.ID, "script", "read", nil); err != nil {
		t.Fatal(err)
	}
	b1, b2 := h.client(), h.client()
	b1.login("bob", "amber window 47")
	b2.login("bob", "amber window 47")
	var out struct {
		Sessions, Tokens []struct {
			ID, Username string
			Current      bool
		}
	}
	if !localRoute("DELETE", "/access/sessions/{id}") || localRoute("DELETE", "/access/tokens/{id}") {
		t.Fatal("sessions belong to each node, tokens to the primary")
	}
	b1.expect("GET", "/api/v1/access", nil, 403, TForbidden)
	c.do("GET", "/api/v1/access", nil, &out)
	if len(out.Sessions) != 3 || len(out.Tokens) != 1 || out.Tokens[0].Username != "bob" {
		t.Fatalf("access: %+v", out)
	}
	b1.expect("DELETE", "/api/v1/access/tokens/"+out.Tokens[0].ID, nil, 403, TForbidden)
	if s := c.do("DELETE", "/api/v1/access/tokens/"+out.Tokens[0].ID, nil, nil); s != 204 {
		t.Fatalf("revoke token: %d", s)
	}
	c.expect("DELETE", "/api/v1/access/tokens/"+out.Tokens[0].ID, nil, 404, TNotFound)
	// The other sessions of the caller, not the others' ones.
	if s := b2.do("DELETE", "/api/v1/me/sessions", nil, nil); s != 204 {
		t.Fatalf("close the others: %d", s)
	}
	b1.expect("GET", "/api/v1/me", nil, 401, TUnauthenticated)
	if s := b2.do("GET", "/api/v1/me", nil, nil); s != 200 {
		t.Fatalf("own session closed: %d", s)
	}
	c.do("GET", "/api/v1/access", nil, &out)
	for _, se := range out.Sessions {
		if !se.Current {
			if s := c.do("DELETE", "/api/v1/access/sessions/"+se.ID, nil, nil); s != 204 {
				t.Fatalf("revoke session: %d", s)
			}
		}
	}
	b2.expect("GET", "/api/v1/me", nil, 401, TUnauthenticated)
}

func TestAuditFilters(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	h.client().do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "bad password!!"}, nil)
	count := func(query string) int {
		var out struct{ Items []audit.Entry }
		if s := c.do("GET", "/api/v1/audit?limit=500&"+query, nil, &out); s != 200 {
			t.Fatalf("%s: %d", query, s)
		}
		return len(out.Items)
	}
	all, bad := count(""), count("result=failure")
	if bad != 1 || count("result=success") != all-1 {
		t.Fatalf("result: %d of %d", bad, all)
	}
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	if count("from="+at(-time.Hour)+"&to="+at(time.Hour)) != all || count("to="+at(-time.Hour)) != 0 || count("from="+at(time.Hour)) != 0 {
		t.Fatal("dates")
	}
	var one struct{ Items []audit.Entry }
	c.do("GET", "/api/v1/audit?limit=1", nil, &one)
	if count("node="+one.Items[0].NodeID) != all || count("node=x") != 0 {
		t.Fatal("node")
	}
	c.expect("GET", "/api/v1/audit?from=hier", nil, 422, TValidation)
	c.expect("GET", "/api/v1/audit?result=x", nil, 422, TValidation)
}

func TestPages(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var z struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	path := "/api/v1/dns/zones/" + z.ID + "/records"
	for _, n := range []string{"a1", "a2", "a3", "b1"} {
		c.do("POST", path, map[string]any{"name": n, "type": "A", "data": map[string]any{"ip": "10.0.0.1"}}, nil)
	}
	get := func(query string) (names string, total int) {
		var out struct {
			Items []struct{ Name, Type string }
			Total int
		}
		if s := c.do("GET", path+query, nil, &out); s != 200 {
			t.Fatalf("%s: %d", query, s)
		}
		for _, x := range out.Items {
			names += x.Name + " "
		}
		return names, out.Total
	}
	if n, total := get("?q=A1"); n != "a1 " || total != 1 {
		t.Fatalf("search: %s of %d", n, total)
	}
	if n, total := get("?q=10.0.0.1&offset=1&limit=2"); n != "a2 a3 " || total != 4 {
		t.Fatalf("page: %s of %d", n, total)
	}
	if n, total := get("?q=10.0.0.1&offset=99"); n != "" || total != 4 {
		t.Fatalf("past the end: %s of %d", n, total)
	}
	c.expect("GET", path+"?limit=x", nil, 422, TValidation)
	for _, p := range []string{"/api/v1/dhcp/reservations", "/api/v1/dhcp/leases"} {
		var out struct {
			Items []any
			Total *int
		}
		if s := c.do("GET", p+"?limit=1", nil, &out); s != 200 || out.Items == nil || out.Total == nil {
			t.Errorf("%s: %d %+v", p, s, out)
		}
	}
}

func TestDoH(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var z struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	c.do("POST", "/api/v1/dns/zones/"+z.ID+"/records", map[string]any{"name": "nas", "type": "A", "data": map[string]any{"ip": "10.0.0.7"}}, nil)
	raw, _ := new(dns.Msg).SetQuestion("nas.maison.lan.", dns.TypeA).Pack()
	anon := h.client().hc
	ask := func(method string, body []byte, kind string) (int, string) {
		url := "https://" + testHost + "/dns-query"
		if method == "GET" {
			url += "?dns=" + base64.RawURLEncoding.EncodeToString(body)
		}
		req, _ := http.NewRequest(method, url, bytes.NewReader(body))
		req.Header.Set("Content-Type", kind)
		resp, err := anon.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		m := new(dns.Msg)
		if resp.Header.Get("Content-Type") != dohType || m.Unpack(out) != nil || len(m.Answer) == 0 {
			return resp.StatusCode, ""
		}
		return resp.StatusCode, m.Answer[0].(*dns.A).A.String()
	}
	if _, ip := ask("POST", raw, dohType); ip != "" {
		t.Fatal("on without being asked")
	}
	set := func(change map[string]any) {
		t.Helper()
		var st map[string]any
		c.do("GET", "/api/v1/dns/settings", nil, &st)
		maps.Copy(st, change)
		if s := c.do("PUT", "/api/v1/dns/settings", st, nil); s != 200 {
			t.Fatalf("settings: %d", s)
		}
	}
	set(map[string]any{"doh": true})
	for _, method := range []string{"GET", "POST"} {
		if s, ip := ask(method, raw, dohType); s != 200 || ip != "10.0.0.7" {
			t.Errorf("%s: %d %q", method, s, ip)
		}
	}
	if s, _ := ask("POST", raw, "text/plain"); s != http.StatusUnsupportedMediaType {
		t.Errorf("type: %d", s)
	}
	for _, method := range []string{"GET", "POST"} {
		if s, _ := ask(method, make([]byte, maxDoHQuery+1), dohType); s/100 != 4 {
			t.Errorf("%s too large: %d", method, s)
		}
	}
	if s, _ := ask("PUT", raw, dohType); s != http.StatusMethodNotAllowed {
		t.Errorf("method: %d", s)
	}
	set(map[string]any{"recursionNetworks": []string{"10.0.0.0/8"}})
	if s, _ := ask("POST", raw, dohType); s != http.StatusForbidden {
		t.Errorf("from outside: %d", s)
	}
}

// Without its limits (removed by hand, or by a node that does not know them),
// a limited token opens nothing.
func TestTokenLimitsCannotBeTakenOff(t *testing.T) {
	h := newHarness(t, nil)
	adminClient(t, h) // second factor asked of the administrators only
	ctx := context.Background()
	u, err := h.auth.CreateUser(ctx, "bob", auth.RoleReadonly, "amber window 47")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := h.auth.CreateLimitedToken(ctx, u.ID, "t", "read", nil, nil, &auth.TokenLimits{Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.auth.AuthenticateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.db.Exec(`UPDATE api_tokens SET limits = NULL`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.auth.AuthenticateToken(ctx, tok); err == nil {
		t.Fatal("accepted without its limits")
	}
}
