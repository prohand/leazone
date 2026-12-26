package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

func TestVersionOnlyOnceLoggedIn(t *testing.T) {
	h := newHarness(t, nil)
	var info struct{ Product, Version string }
	h.client().do("GET", "/api/v1/system/info", nil, &info)
	if info.Product == "" || info.Version != "" {
		t.Fatalf("logged out: %+v", info)
	}
	adminClient(t, h).do("GET", "/api/v1/system/info", nil, &info)
	if info.Version == "" {
		t.Fatal("no version once logged in")
	}
}

func TestForwardedAddressForms(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.7": "203.0.113.7", "203.0.113.7:4711": "203.0.113.7", "[2001:db8::7]:4711": "2001:db8::7",
		"[2001:db8::7]": "2001:db8::7", "2001:db8::7": "2001:db8::7", "fe80::1%eth0": "fe80::1", "::ffff:203.0.113.7": "203.0.113.7", "unknown": "", "": ""} {
		if a, ok := hopAddr(in); ok != (want != "") || ok && a.String() != want {
			t.Errorf("%q: %v %v", in, a, ok)
		}
	}
}

// The key in the address of a list is only shown to those who change it.
func TestBlockListKeyHidden(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 ads.example.com\n"))
	}))
	defer src.Close()
	if s := c.do("POST", "/api/v1/blocking/lists", map[string]any{"name": "Test", "url": src.URL + "/l?key=s3cret"}, nil); s != 201 {
		t.Fatalf("create: %d", s)
	}
	if _, err := h.auth.CreateUser(t.Context(), "lecteur", auth.RoleReadonly, adminPass); err != nil {
		t.Fatal(err)
	}
	ro := h.client()
	ro.login("lecteur", adminPass)
	var out struct{ Items []struct{ URL string } }
	ro.do("GET", "/api/v1/blocking/lists", nil, &out)
	if len(out.Items) != 1 || out.Items[0].URL != src.URL+"/l?…" {
		t.Fatalf("read-only: %+v", out)
	}
	c.do("GET", "/api/v1/blocking/lists", nil, &out)
	if !strings.HasSuffix(out.Items[0].URL, "key=s3cret") {
		t.Fatalf("admin: %+v", out)
	}
	for _, e := range h.audited("blocking.list.create") {
		if u, _ := e.Details["url"].(string); strings.Contains(u, "s3cret") {
			t.Fatalf("audit: %v", e.Details)
		}
	}
}

// Saving again what is there does not fill the audit log.
func TestUnchangedNotAudited(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	var z, rec struct{ ID string }
	c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "maison.lan"}, &z)
	in := map[string]any{"name": "www", "type": "A", "data": map[string]any{"ip": "192.168.1.10"}}
	if s := c.do("POST", "/api/v1/dns/zones/"+z.ID+"/records", in, &rec); s != 201 {
		t.Fatalf("create: %d", s)
	}
	count := func() int {
		items, _, _ := h.audit.List(context.Background(), audit.Query{Limit: 200})
		return len(items)
	}
	n := count()
	path := "/api/v1/dns/zones/" + z.ID + "/records/" + rec.ID
	var set map[string]any
	c.do("GET", "/api/v1/dns/settings", nil, &set)
	for range 3 {
		if s := c.do("PUT", path, in, nil); s != 200 {
			t.Fatalf("update: %d", s)
		}
		if s := c.do("PUT", "/api/v1/dns/settings", set, nil); s != 200 {
			t.Fatalf("settings: %d", s)
		}
	}
	if m := count(); m != n {
		t.Fatalf("%d entries for nothing", m-n)
	}
	in["data"] = map[string]any{"ip": "192.168.1.11"}
	c.do("PUT", path, in, nil)
	if m := count(); m != n+1 {
		t.Fatalf("a change gave %d entries", m-n)
	}
}
