package blocking

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
