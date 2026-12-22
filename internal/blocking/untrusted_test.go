package blocking

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseTooManyEntries(t *testing.T) {
	line := "0.0.0.0" + strings.Repeat(" a", 400_000) + "\n"
	if _, err := Parse(strings.NewReader(strings.Repeat(line, 14)), FormatAuto); !errors.Is(err, errTooLong) {
		t.Fatalf("got %v", err)
	}
	p, err := Parse(strings.NewReader("0.0.0.0 ads.example ads.example\n||x.example^\n"), FormatAuto)
	if err != nil || len(p.hashed().deny) != 2 {
		t.Fatalf("%v, %d domains", err, len(p.hashed().deny))
	}
}

// A redirect goes no further inside the network than the address chosen by
// the administrator.
func TestListRedirects(t *testing.T) {
	// 127.0.0.1 stands for a public server, 127.0.0.2 for one of the network.
	old := levelOf
	levelOf = func(a netip.Addr) int {
		if a == netip.MustParseAddr("127.0.0.2") {
			return levelPrivate
		}
		return levelPublic
	}
	defer func() { levelOf = old }()
	var inside atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "127.0.0.2:") {
			inside.Add(1)
		}
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, "http://"+to+"/list", http.StatusFound)
			return
		}
		fmt.Fprintln(w, "ads.example")
	}))
	l, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	pub, priv := fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("127.0.0.2:%d", port)
	m := newManager(t)
	get := func(url string) error {
		tmp, _, err := m.download(context.Background(), &List{ID: "x", URL: url})
		if tmp != "" {
			os.Remove(tmp)
		}
		return err
	}
	for url, want := range map[string]bool{
		"http://" + pub + "/list":        true,
		"http://" + priv + "/list":       true, // typed by the administrator
		"http://" + pub + "/?to=" + pub:  true,
		"http://" + priv + "/?to=" + pub: true,
	} {
		if err := get(url); (err == nil) != want {
			t.Errorf("%s: %v", url, err)
		}
	}
	inside.Store(0)
	if err := get("http://" + pub + "/?to=" + priv); !errors.Is(err, errInternal) || strings.Contains(err.Error(), "http://") {
		t.Errorf("redirect inside: %v", err)
	}
	if inside.Load() != 0 {
		t.Error("the internal server was asked")
	}
}

// A public name never leads inside, whatever its owner makes it resolve to;
// an internal server is reached by its address or a local name.
func TestListPublicNameInside(t *testing.T) {
	oldLevel, oldLookup, oldProxy := levelOf, lookupIP, proxyOf
	defer func() { levelOf, lookupIP, proxyOf = oldLevel, oldLookup, oldProxy }()
	h := func(local bool) *hops { return &hops{local: local} }
	pub, priv, host := netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("127.0.0.1")
	for _, c := range []struct {
		local bool
		a     netip.Addr
		want  error
	}{{false, pub, nil}, {false, priv, errPublicName}, {false, host, errPublicName}, {true, priv, nil}, {true, host, nil}} {
		if err := h(c.local).allow(c.a); !errors.Is(err, c.want) {
			t.Errorf("local=%v %s: %v", c.local, c.a, err)
		}
	}
	zones := func(host string) bool { return inDomain(host, "maison.example") }
	for name, want := range map[string]bool{"192.168.1.1": true, "::1": true, "nas": true, "nas.lan": true, "x.home.arpa": true, "localhost": true,
		"nas.maison.example": true, "maison.example": true, "autremaison.example": false, "lists.example": false, "lan.example": false, "xlan": true, "a.xlan": false} {
		if got := localName(name, zones); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}

	// The whole download: the name resolves to a server on this host.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprintln(w, "ads.example") }))
	defer srv.Close()
	m := newManager(t)
	list := &List{ID: "x", URL: "http://localtest.example" + srv.URL[strings.LastIndex(srv.URL, ":"):] + "/list"}
	proxyOf = func(r *http.Request) (*url.URL, error) { return url.Parse(srv.URL) }
	lookupIP = func(_ context.Context, name string) ([]netip.Addr, error) {
		switch name {
		case "unknown.example":
			return nil, errors.New("no such host")
		case "public.example", "nas.maison.example":
			if name == "nas.maison.example" {
				return []netip.Addr{priv}, nil
			}
			return []netip.Addr{pub}, nil
		}
		return []netip.Addr{pub, host}, nil
	}
	get := func() error {
		tmp, _, err := m.download(context.Background(), list)
		if tmp != "" {
			os.Remove(tmp)
		}
		return err
	}
	if err := get(); !errors.Is(err, errPublicName) || hits.Load() != 0 {
		t.Fatalf("through the proxy: %v, %d requests", err, hits.Load())
	}
	list.URL = "http://nas.maison.example/list"
	if err := get(); !errors.Is(err, errPublicName) {
		t.Fatalf("zone not known: %v", err)
	}
	m.LocalZone = func(_ context.Context, name string) bool { return zones(name) }
	if err := get(); err != nil {
		t.Fatalf("local zone: %v", err)
	}
	list.URL = "http://unknown.example/list" // only the proxy knows it
	if err := get(); err != nil {
		t.Fatalf("name not known here: %v", err)
	}

	// Redirects sent by a server behind the proxy.
	target := ""
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		hits.Add(1)
		fmt.Fprintln(w, "ads.example")
	}))
	defer proxy.Close()
	proxyOf = func(r *http.Request) (*url.URL, error) { return url.Parse(proxy.URL) }
	list.URL = "http://public.example/start"
	for to, want := range map[string]error{"/list": nil, "http://public.example/list": nil, "http://other.example/list": errInternal,
		"http://192.168.1.1/list": errInternal, "http://nas.maison.example/list": errInternal, "http://unknown.example/list": errUnknown,
		"http://localhost/list": errInternal} {
		target = to
		hits.Store(0)
		if err := get(); !errors.Is(err, want) || (want != nil) != (hits.Load() == 0) {
			t.Errorf("redirect to %s: %v, %d requests", to, err, hits.Load())
		}
	}
}

func TestAddressLevels(t *testing.T) {
	for a, want := range map[string]int{"9.9.9.9": levelPublic, "2620:fe::fe": levelPublic, "192.168.1.1": levelPrivate, "fd00::1": levelPrivate,
		"100.64.1.1": levelPrivate, "127.0.0.1": levelHost, "::1": levelHost, "::ffff:127.0.0.1": levelHost, "169.254.1.1": levelHost, "0.0.0.0": levelHost} {
		if got := levelOf(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %d, want %d", a, got, want)
		}
	}
	req := func(u string) *http.Request { return httptest.NewRequest("GET", u, nil) }
	if err := checkRedirect(req("http://a.example/"), []*http.Request{req("https://a.example/")}); !errors.Is(err, errDowngrade) {
		t.Errorf("https to http: %v", err)
	}
}

// What the server writes in its status line is not repeated.
func TestStatusTextNotRepeated(t *testing.T) {
	m := newManager(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		fmt.Fprint(c, "HTTP/1.1 404 <!channel> <https://evil.example|click>\r\nContent-Length: 0\r\n\r\n")
		c.Close()
	}))
	defer srv.Close()
	if _, _, err := m.download(context.Background(), &List{ID: "x", URL: srv.URL}); err == nil || err.Error() != "le serveur a répondu 404 Not Found" {
		t.Fatalf("got %v", err)
	}
}

// A download cut short by the end of the program is not tried again at once.
func TestInterruptedDownload(t *testing.T) {
	m := newManager(t)
	if err := os.MkdirAll(m.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(m.dir, "list-interrupted.123.tmp")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.interrupted()
	if _, err := os.Stat(f); err == nil || !m.recentFailure("list-interrupted") || m.recentFailure("other") {
		t.Fatal("the leftover file is not taken as a failure, or stays")
	}
	failures.Store("list-interrupted", time.Now().Add(-time.Hour))
	if m.recentFailure("list-interrupted") {
		t.Fatal("never tried again")
	}
}

// The rules of a VLAN follow the network of the client, not the address of
// the server it asks.
func TestPolicyFollowsClientNetwork(t *testing.T) {
	e := NewEngine()
	addr := netip.MustParseAddr
	e.SetLocals(map[netip.Addr]IfInfo{
		addr("192.168.10.1"): {Name: "eth0.10", VLAN: 10, Prefix: netip.MustParsePrefix("192.168.10.0/24")},
		addr("192.168.30.1"): {Name: "eth0.30", VLAN: 30, Prefix: netip.MustParsePrefix("192.168.30.0/24")},
		addr("192.168.30.2"): {Name: "eth1", Prefix: netip.MustParsePrefix("192.168.30.0/24")},
	})
	for _, c := range []struct {
		client, local string
		vlan          int
	}{
		{"192.168.30.5", "192.168.30.1", 30},
		{"192.168.30.5", "192.168.10.1", 30}, // asks the address of the other VLAN
		{"192.168.30.5", "192.168.30.2", 0},  // same network, another interface
		{"192.168.10.5", "192.168.10.1", 10},
		{"10.99.0.5", "192.168.10.1", 10}, // routed network: the address asked
	} {
		if o := e.origin(addr(c.client), addr(c.local)); o.vlan != c.vlan {
			t.Errorf("%s asking %s: VLAN %d, want %d", c.client, c.local, o.vlan, c.vlan)
		}
	}
}

// The address asked never tells the interface: not for a client behind a
// router, nor when several interfaces are on its network, nor for a
// link-local client.
func TestPolicyOfRoutedClients(t *testing.T) {
	addr := netip.MustParseAddr
	e := NewEngine()
	now := time.Now()
	e.Now = func() time.Time { return now }
	e.SetLocals(map[netip.Addr]IfInfo{
		addr("192.168.10.1"): {Name: "eth0.10", VLAN: 10, Prefix: netip.MustParsePrefix("192.168.10.0/24")},
		addr("192.168.30.1"): {Name: "eth0.30", VLAN: 30, Prefix: netip.MustParsePrefix("192.168.30.0/24")},
		addr("fd00:10::1"):   {Name: "eth0.10", VLAN: 10, Prefix: netip.MustParsePrefix("fd00:10::/64")},
		addr("fd00:30::1"):   {Name: "eth0.30", VLAN: 30, Prefix: netip.MustParsePrefix("fd00:30::/64")},
		addr("10.5.0.1"):     {Name: "eth1", Prefix: netip.MustParsePrefix("10.5.0.0/24")},
		addr("10.5.0.2"):     {Name: "eth0.50", VLAN: 50, Prefix: netip.MustParsePrefix("10.5.0.0/24")},
	})
	asked := 0
	e.Route = func(a netip.Addr) string {
		asked++
		switch a {
		case addr("10.99.0.5"):
			return "eth0.30"
		case addr("10.5.0.9"):
			return "eth0.50"
		}
		return ""
	}
	if o := e.origin(addr("10.99.0.5"), addr("192.168.10.1")); o.vlan != 0 || asked != 0 {
		t.Fatalf("no rule needs it: %+v, %d lookups", o, asked)
	}
	e.Load(Config{Enabled: true, Settings: Settings{DefaultEnabled: false}, Rules: []*Rule{{Domain: "x.example", Kind: "deny"}},
		Policies: []*Policy{{TargetKind: "vlan", Target: "30", Enabled: true}}})
	for _, c := range []struct {
		client, local string
		vlan          int
	}{
		{"10.99.0.5", "192.168.10.1", 30},
		{"10.99.0.5", "192.168.30.1", 30},
		{"10.98.0.5", "192.168.30.1", 0}, // no route back
		{"10.5.0.9", "10.5.0.1", 50},
		{"10.5.0.9", "192.168.10.1", 50},
		{"192.168.10.5", "192.168.30.1", 10},
		{"fe80::5", "fd00:10::1%eth0.30", 30},
		{"fe80::5", "fd00:10::1", 0},
	} {
		if o := e.origin(addr(c.client), addr(c.local)); o.vlan != c.vlan {
			t.Errorf("%s asking %s: VLAN %d, want %d", c.client, c.local, o.vlan, c.vlan)
		}
	}
	if asked != 3 {
		t.Errorf("%d route lookups", asked)
	}
	if b, _ := e.Filter("x.example", addr("10.99.0.5"), addr("192.168.10.1"), true); !b {
		t.Error("the rule of the VLAN is escaped")
	}
	if d, applies := e.Explain("x.example", addr("10.99.0.5")); !d.Blocked || !applies {
		t.Error("the test tool does not agree")
	}
	now = now.Add(routeTTL + time.Second)
	e.origin(addr("10.99.0.5"), addr("192.168.10.1"))
	if asked < 4 {
		t.Error("route never looked up again")
	}
}
