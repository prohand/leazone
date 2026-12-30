package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/notify"
	"gopkg.in/yaml.v3"
)

// A Technitium token without the DHCP permission: what could be imported is
// served and recorded, and the refusal is in the report.
func TestImportPartialFailure(t *testing.T) {
	h := newHarness(t, nil)
	tech := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/settings/get":
			fmt.Fprint(w, `{"status":"ok","response":{"version":"13.6"}}`)
		case "/api/zones/list":
			fmt.Fprint(w, `{"status":"ok","response":{"zones":[{"name":"imp.lan","type":"Primary"}]}}`)
		case "/api/zones/records/get":
			fmt.Fprint(w, `{"status":"ok","response":{"records":[]}}`)
		case "/api/zones/export":
			fmt.Fprint(w, "nas.imp.lan. 60 IN A 10.0.0.9\n")
		default:
			fmt.Fprint(w, `{"status":"error","errorMessage":"Access was denied."}`)
		}
	}))
	defer tech.Close()
	h.srv.importClient = tech.Client()
	c := adminClient(t, h)
	var rep struct {
		Created, Errors int
		Items           []struct{ Kind, Name, Action, Detail string }
	}
	if s := c.do("POST", "/api/v1/import/technitium", map[string]any{"url": tech.URL, "token": "tok", "dryRun": false}, &rep); s != 200 {
		t.Fatalf("import: %d", s)
	}
	if len(rep.Items) != 2 {
		t.Fatalf("report: %+v", rep)
	}
	denied, zone := rep.Items[0], rep.Items[1] // the scopes come first
	if rep.Created != 1 || rep.Errors != 1 || denied.Kind != "scope" || denied.Action != "error" || !strings.Contains(denied.Detail, "Access was denied") ||
		zone.Kind != "zone" || zone.Action != "create" {
		t.Fatalf("report: %+v", rep)
	}
	waitLookup(t, c, "nas.imp.lan", "A", "10.0.0.9")
	if items, _, _ := h.audit.List(context.Background(), audit.Query{Action: "import.technitium"}); len(items) != 1 {
		t.Fatalf("audit entries: %d, want 1", len(items))
	}
}

// secondary makes the server a cluster node that is not primary.
func (h *harness) secondary() {
	h.t.Helper()
	n, err := cluster.New(cluster.Deps{Config: &config.Config{NodeName: "n2", ClusterKey: strings.Repeat("k3y-", 11)}, DB: h.srv.db,
		NodeID: "node-test", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		h.t.Fatal(err)
	}
	h.srv.cluster = n
}

// The body of a change is read before the node is kept primary for it: a
// client that sends it slowly holds no failback. What the handler gets is
// unchanged, an interrupted body included.
func TestBodyReadBeforeClusterWrite(t *testing.T) {
	h := newHarness(t, nil)
	rs, err := repl.Open(context.Background(), h.srv.db)
	if err != nil {
		t.Fatal(err)
	}
	n, err := cluster.New(cluster.Deps{Config: &config.Config{NodeName: "n1", ClusterKey: strings.Repeat("k3y-", 11)}, DB: h.srv.db,
		Repl: rs, NodeID: "node-test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ConfigApplied: func(context.Context) {}})
	if err != nil {
		t.Fatal(err)
	}
	adminClient(t, h) // an account: the node has a configuration
	if err := n.Promote(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.srv.cluster = n
	for _, end := range []error{io.EOF, io.ErrUnexpectedEOF} {
		pr, pw := io.Pipe()
		started, done := make(chan string), make(chan struct{})
		go func() {
			h.srv.clusterWrite(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/v1/me/password", pr), func(_ http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if (err == nil) != (end == io.EOF) {
					t.Errorf("end of the body: %v, want %v", err, end)
				}
				started <- string(b)
			})
			close(done)
		}()
		_, _ = pw.Write([]byte(`{"a"`))
		select {
		case <-started:
			t.Fatal("handler started before the end of the body")
		case <-time.After(50 * time.Millisecond):
		}
		_, _ = pw.Write([]byte(`:1}`))
		pw.CloseWithError(end)
		if got := <-started; got != `{"a":1}` {
			t.Fatalf("body %q", got)
		}
		<-done
	}
}

// A secondary refuses the configuration changes with a problem document, but
// its own restart is allowed.
func TestSecondaryRestartAndProblem(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	h.secondary()
	var p map[string]any
	if s := c.do("POST", "/api/v1/dns/zones", map[string]any{"name": "x.lan"}, &p); s != 409 || p["type"] != TNotPrimary || p["status"] != 409.0 {
		t.Fatalf("change on a secondary: %d %v", s, p)
	}
	if _, ok := p["primaryUrl"]; !ok || p["detail"] == nil || p["title"] == nil {
		t.Fatalf("not-primary problem: %v", p)
	}
	if ct := c.header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content type of the 409: %q", ct)
	}
	if s := c.do("POST", "/api/v1/system/restart", nil, nil); s != 200 {
		t.Fatalf("restart of a secondary: %d", s)
	}
	for end := time.Now().Add(5 * time.Second); h.restarts.Load() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the node did not restart")
		}
	}
}

// get asks for a file of the interface, without the transparent
// decompression of the Go client.
func (h *harness) get(method, path string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+testHost+path, nil)
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, r)
	return w
}

// The page of a client known by its IP only survives a reload of the page.
func TestClientRouteWithDots(t *testing.T) {
	h := newHarness(t, nil)
	for p, want := range map[string]int{"/clients/10.0.0.5": 200, "/clients/fd00::1.2": 200, "/assets/old-Abc123.js": 404, "/assets/x/y.css": 404,
		"/robots.txt": 404} {
		w := h.get("GET", p, nil)
		if w.Code != want || (want == 200) != strings.Contains(w.Body.String(), "<title>Leazone") {
			t.Errorf("%s: %d %.60q, want %d", p, w.Code, w.Body, want)
		}
	}
}

func TestStaticFilesGzip(t *testing.T) {
	h := newHarness(t, nil)
	js := strings.Repeat("export const value = 'text that repeats';\n", 200)
	noise := make([]byte, 4096) // does not compress
	src := rand.New(rand.NewPCG(1, 2))
	for i := range noise {
		noise[i] = byte(src.Uint32())
	}
	ui := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>Leazone</title>")}, "favicon.svg": {Data: []byte(js)},
		"assets/a.js": {Data: []byte(js)}, "assets/a.css": {Data: []byte(js)}, "assets/a.svg": {Data: []byte(js)},
		"assets/f.woff2": {Data: []byte(js)}, "assets/noise.js": {Data: noise}}
	h.srv.ui = ui
	h.srv.mux = http.NewServeMux()
	h.srv.registerRoutes()

	cases := []struct {
		path, accept string
		gz, vary     bool
	}{
		{"/assets/a.js", "gzip, deflate, br, zstd", true, true},
		{"/assets/a.css", "br;q=1.0, GZIP;q=0.5", true, true},
		{"/assets/a.svg", "*", true, true},
		{"/assets/a.js", "", false, true},
		{"/assets/a.js", "br", false, true},
		{"/assets/a.js", "gzip;q=0", false, true},
		{"/assets/a.js", "gzip; q=0.000, *", false, true},
		{"/assets/a.js", "*;q=0", false, true},
		{"/assets/noise.js", "gzip", false, true},
		{"/assets/f.woff2", "gzip", false, false},
		{"/favicon.svg", "gzip", false, false},
		{"/", "gzip", false, false},
	}
	for _, c := range cases {
		for _, m := range []string{"GET", "HEAD"} {
			name := m + " " + c.path + " " + c.accept
			head := map[string]string{}
			if c.accept != "" {
				head["Accept-Encoding"] = c.accept
			}
			w := h.get(m, c.path, head)
			if w.Code != 200 || (w.Header().Get("Content-Encoding") == "gzip") != c.gz || (w.Header().Get("Vary") == "Accept-Encoding") != c.vary {
				t.Errorf("%s: %d %v", name, w.Code, w.Header())
				continue
			}
			if c.path == "/" {
				continue
			}
			plain := h.get("GET", c.path, nil)
			for _, k := range []string{"Content-Type", "Cache-Control", "X-Content-Type-Options"} {
				if w.Header().Get(k) != plain.Header().Get(k) {
					t.Errorf("%s: %s %q, uncompressed %q", name, k, w.Header().Get(k), plain.Header().Get(k))
				}
			}
			if m == "HEAD" {
				if w.Body.Len() != 0 {
					t.Errorf("%s: body of %d bytes", name, w.Body.Len())
				}
				if l := h.get("GET", c.path, head).Body.Len(); w.Header().Get("Content-Length") != strconv.Itoa(l) {
					t.Errorf("%s: length %s, want %d", name, w.Header().Get("Content-Length"), l)
				}
				continue
			}
			if w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
				t.Errorf("%s: length %s, body %d", name, w.Header().Get("Content-Length"), w.Body.Len())
			}
			body := w.Body.Bytes()
			if c.gz {
				zr, err := gzip.NewReader(bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				if body, err = io.ReadAll(zr); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(body, ui[c.path[1:]].Data) {
				t.Errorf("%s: wrong content", name)
			}
		}
	}
	// API answers are never compressed (BREACH).
	if w := h.get("GET", "/api/v1/system/info", map[string]string{"Accept-Encoding": "gzip"}); w.Header().Get("Content-Encoding") != "" {
		t.Error("API answer compressed")
	}
	// Unknown names keep nothing in memory; concurrent first requests agree.
	h.srv.gz.Clear()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			h.get("GET", "/assets/missing"+strconv.Itoa(i)+".js", map[string]string{"Accept-Encoding": "gzip"})
			if w := h.get("GET", "/assets/a.js", map[string]string{"Accept-Encoding": "gzip"}); w.Header().Get("Content-Encoding") != "gzip" {
				t.Error("concurrent request not compressed")
			}
		})
	}
	wg.Wait()
	n := 0
	h.srv.gz.Range(func(any, any) bool { n++; return true })
	if n != 1 {
		t.Errorf("%d files kept, want 1", n)
	}
}

// An open dashboard does not hold back the stop of the node.
func TestStopEndsEventStreams(t *testing.T) {
	h := newHarness(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u, err := h.auth.GetUserByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := h.auth.CreateSession(ctx, u.ID, auth.LevelFull, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.srv.ListenAndServe(ctx, ln) }()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test
	req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/api/v1/events", nil)
	req.Header.Set("Cookie", SessionCookie+"="+tok)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := resp.Body.Read(make([]byte, 16)); err != nil || resp.StatusCode != 200 {
		t.Fatalf("events: %d %v", resp.StatusCode, err)
	}
	start := time.Now()
	cancel()
	<-done
	if d := time.Since(start); d > 4*time.Second { // the grace period is 5 s
		t.Fatalf("stop took %v with an open event stream", d)
	}
}

// Settings saved while the sessions could not all be ended: an error, but
// the change is in the audit log.
func TestSavedSettingsAudited(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	ctx := context.Background()
	u, err := h.auth.CreateUser(ctx, "bob", auth.RoleReadonly, "bob quiet river 47")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.auth.CreateSession(ctx, u.ID, auth.LevelFull, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.db.ExecContext(ctx, `CREATE TRIGGER zz BEFORE UPDATE OF revoked_at ON sessions BEGIN SELECT RAISE(ABORT, 'disk'); END`); err != nil {
		t.Fatal(err)
	}
	sec := h.auth.Security()
	sec.MFARequiredFor = "all"
	c.expect("PUT", "/api/v1/settings/security", sec, 500, TInternal)
	c.expect("PUT", "/api/v1/settings/sso", map[string]any{"enabled": false, "publicClient": true, "name": "IdP",
		"issuer": "https://idp.example.org", "clientId": "leazone"}, 500, TInternal)
	if h.auth.Security().MFARequiredFor != "all" {
		t.Fatal("settings not applied")
	}
	items, _, _ := h.audit.List(ctx, audit.Query{Action: "settings.update"})
	if len(items) != 2 || items[0].Target != "sso" || items[0].Result != audit.Failure ||
		items[1].Target != "security" || items[1].Result != audit.Failure {
		t.Fatalf("audit: %+v", items)
	}
}

// The specification gives what these answers hold.
func TestSpecMatchesAnswers(t *testing.T) {
	h := newHarness(t, nil)
	var spec struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]map[string]any
			}
		}
	}
	raw, _ := json.Marshal(json.RawMessage(h.srv.spec))
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	sch := spec.Components.Schemas
	enum := fmt.Sprint(sch["NotifyEventType"].Properties["type"]["enum"])
	for _, e := range notify.EventTypes {
		if !strings.Contains(enum, e.Type) {
			t.Errorf("event type %s not in the specification (%s)", e.Type, enum)
		}
	}
	for _, f := range [][2]string{{"UpdateState", "checkedAt"}, {"DHCP6Status", "lastRequest"}} {
		if typ := fmt.Sprint(sch[f[0]].Properties[f[1]]["type"]); typ != "[string null]" {
			t.Errorf("%s.%s: type %s, may be null", f[0], f[1], typ)
		}
	}
	for _, k := range []string{"primaryUrl", "reason"} {
		if sch["Problem"].Properties[k] == nil {
			t.Errorf("Problem.%s not in the specification", k)
		}
	}
}

// A value of the wrong type is the error of its field, in the words of the
// interface and not those of the Go decoder.
func TestWrongTypeInBody(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	for _, x := range []struct {
		method, path, body string
		status             int
		field, want        string
	}{
		{"POST", "/dns/zones", `{"name":"a.lan","ttl":4294967296}`, 422, "ttl", "nombre trop grand ou trop petit"},
		{"POST", "/dns/zones", `{"name":"a.lan","ttl":-1}`, 422, "ttl", "nombre trop grand ou trop petit"},
		{"POST", "/dns/zones", `{"name":"a.lan","soa":{"refresh":1099511627776}}`, 422, "soa.refresh", "nombre trop grand ou trop petit"},
		{"POST", "/vlans", `{"vlanId":5.5,"name":"x"}`, 422, "vlanId", "nombre entier attendu"},
		{"POST", "/vlans", `{"vlanId":"5","name":"x"}`, 422, "vlanId", "nombre entier attendu"},
		{"POST", "/vlans", `{"vlanId":5,"name":["x"]}`, 422, "name", "texte attendu"},
		{"POST", "/dns/forwarders", `{"protocol":"udp","address":"10.0.0.1","enabled":"yes"}`, 422, "enabled", "true ou false attendu"},
		{"POST", "/dns/views", `{"name":"v","networks":"10.0.0.0/8"}`, 422, "networks", "liste attendue"},
		{"PUT", "/dhcp/v6", `{"refreshHours":1e30}`, 422, "refreshHours", "nombre entier attendu"},
		{"POST", "/me/tokens", `{"name":"x","scope":"read","expiresAt":"demain"}`, 400, "", "date attendue"},
		{"POST", "/vlans", `[1]`, 400, "", "un objet {…} est attendu"},
		{"POST", "/vlans", `{"vlanId":5,}`, 400, "", "erreur au caractère 13"},
		{"POST", "/vlans", `{"vlanId":5`, 400, "", "corps vide, incomplet"},
		{"POST", "/vlans", `{"vlanID2":5}`, 400, "", `champ inconnu "vlanID2"`},
	} {
		var p Problem
		s := c.do(x.method, "/api/v1"+x.path, json.RawMessage(x.body), &p)
		got := p.Detail
		if x.field != "" {
			got = p.Errors[x.field]
		}
		if s != x.status || !strings.Contains(got, x.want) || (x.status == 422) != (p.Type == TValidation) {
			t.Errorf("%s %s: %d %+v", x.path, x.body, s, p)
		}
	}
}

// The cluster key: administrators only, on the primary, and never shown.
func TestClusterKeyChange(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	c := adminClient(t, h)
	c.expect("POST", "/api/v1/cluster/key", map[string]any{}, 409, TConflict) // single node
	h.secondary()
	c.expect("POST", "/api/v1/cluster/key", map[string]any{}, 409, TConflict) // key set by the environment
	rs, err := repl.Open(ctx, h.srv.db)
	if err != nil {
		t.Fatal(err)
	}
	var saved string
	n, err := cluster.New(cluster.Deps{Config: &config.Config{NodeName: "n1", ClusterKey: strings.Repeat("k3y-", 11)}, DB: h.srv.db,
		Repl: rs, NodeID: "node-test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ConfigApplied: func(context.Context) {},
		SaveKeys: func(_ context.Context, _ string, k *config.KeyChange, _ time.Time) error {
			if saved = ""; k != nil {
				saved = k.Other
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.cluster = n
	c.expect("POST", "/api/v1/cluster/key", map[string]any{}, 409, TConflict) // not the primary
	if err := n.Promote(ctx); err != nil {
		t.Fatal(err)
	}
	bob, err := h.auth.CreateUser(ctx, "bob", auth.RoleOperator, "amber window 47")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := h.auth.CreateToken(ctx, bob.ID, "t", "write", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := h.client()
	b.token = tok
	b.expect("POST", "/api/v1/cluster/key", map[string]any{}, 403, TForbidden)
	b.expect("DELETE", "/api/v1/cluster/key", nil, 403, TForbidden)

	var raw json.RawMessage
	if s := c.do("POST", "/api/v1/cluster/key", map[string]any{}, &raw); s != 200 || saved == "" {
		t.Fatalf("%d %s", s, raw)
	}
	if !strings.Contains(string(raw), `"phase":"prepared"`) || strings.Contains(string(raw), saved) {
		t.Fatalf("%s", raw)
	}
	if s := c.do("DELETE", "/api/v1/cluster/key", nil, &raw); s != 200 || saved != "" || !strings.Contains(string(raw), `"phase":""`) {
		t.Fatalf("%d %s", s, raw)
	}
	c.expect("DELETE", "/api/v1/cluster/key", nil, 409, TConflict)
	if items, _, _ := h.audit.List(ctx, audit.Query{Action: "cluster.key.change"}); len(items) < 2 {
		t.Fatalf("audit entries: %d", len(items))
	}
}
