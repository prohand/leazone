package api

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/netif"
)

const testSetupCode = "K7QM-2XVD-9HTA"

// First start: no account, the page asks for the setup code of the logs.
func TestFirstStartCreatesAdmin(t *testing.T) {
	h := newHarness(t, map[string]string{"_setup": testSetupCode})
	c := h.client()

	var st stateResp
	if c.do("GET", "/api/v1/auth/session", nil, &st); st.State != "setup_required" {
		t.Fatalf("session state %q, want setup_required", st.State)
	}
	var setup struct{ State string }
	if c.do("GET", "/api/v1/setup", nil, &setup); setup.State != "setup_required" {
		t.Fatalf("setup state %q", setup.State)
	}

	var p struct {
		Type   string
		Errors map[string]string
	}
	if s := c.do("POST", "/api/v1/setup/admin", map[string]string{"code": "AAAA-BBBB-CCCC", "username": "chef", "password": "un mot de passe solide"}, &p); s != 422 || p.Errors["code"] == "" {
		t.Fatalf("wrong code: %d %+v", s, p)
	}
	// Case, dashes and the digits 0/1 typed for O/I do not matter; the
	// password policy still applies.
	if s := c.do("POST", "/api/v1/setup/admin", map[string]string{"code": "k7qm2xvd9hta", "username": "chef", "password": "court"}, &p); s != 422 || p.Errors["password"] == "" {
		t.Fatalf("short password: %d %+v", s, p)
	}
	if s := c.do("POST", "/api/v1/setup/admin", map[string]string{"code": strings.ToLower(testSetupCode), "username": "chef", "password": "un mot de passe solide"}, &st); s != 200 || st.State != "mfa_setup_required" {
		t.Fatalf("create admin: %d %+v", s, st)
	}
	u, err := h.auth.GetUserByName(context.Background(), "chef")
	if err != nil || u.Role != "admin" {
		t.Fatalf("admin account: %+v %v", u, err)
	}

	// Done: the page is closed, anonymous visitors get the login page.
	other := h.client()
	if other.do("GET", "/api/v1/auth/session", nil, &st); st.State != "anonymous" {
		t.Fatalf("after setup: %q", st.State)
	}
	other.expect("POST", "/api/v1/setup/admin", map[string]string{"code": testSetupCode, "username": "pirate", "password": "un autre mot de passe"}, 409, TConflict)
	other.expect("POST", "/api/v1/setup/join", map[string]string{"code": testSetupCode, "joinCode": "lzj1-x"}, 409, TConflict)
}

// Without a setup code (accounts exist), the setup routes are closed.
func TestSetupClosedWithAccounts(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client()
	var setup struct{ State string }
	if c.do("GET", "/api/v1/setup", nil, &setup); setup.State != "done" {
		t.Fatalf("setup state %q", setup.State)
	}
	c.expect("POST", "/api/v1/setup/admin", map[string]string{"code": "", "username": "x", "password": "un mot de passe solide"}, 409, TConflict)
}

func lan(name, cidr string) netif.Interface {
	return netif.Interface{Name: name, Up: true, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix(cidr)}}}
}

// A cluster created on the first node, joined from the first start page of
// the second one.
func TestCreateAndJoinCluster(t *testing.T) {
	h1 := newHarness(t, nil)
	h1.ifaces.list = append(h1.ifaces.list, lan("eth0", "192.168.1.2/24"))
	c := adminClient(t, h1)

	var info struct {
		Mode      string
		Pending   bool
		Addresses []struct{ IP string }
	}
	if c.do("GET", "/api/v1/cluster/setup", nil, &info); info.Mode != "none" || len(info.Addresses) != 1 || info.Addresses[0].IP != "192.168.1.2" {
		t.Fatalf("setup info: %+v", info)
	}
	var p struct{ Errors map[string]string }
	if s := c.do("POST", "/api/v1/cluster/setup", map[string]string{"address": "10.9.9.9", "peer": "10.9.9.9", "vip": "172.16.0.1"}, &p); s != 422 ||
		p.Errors["address"] == "" || p.Errors["peer"] == "" || p.Errors["vip"] == "" {
		t.Fatalf("bad request accepted: %d %+v", s, p)
	}
	var cred struct{ JoinCode, WitnessKey, Peer string }
	if s := c.do("POST", "/api/v1/cluster/setup", map[string]string{"nodeName": "dns1", "address": "192.168.1.2", "peer": "192.168.1.3",
		"witness": "192.168.1.4", "vip": "192.168.1.10"}, &cred); s != 200 || !strings.HasPrefix(cred.JoinCode, "lzj1-") ||
		!strings.HasPrefix(cred.WitnessKey, "lzw1-") || cred.Peer != "192.168.1.3" {
		t.Fatalf("create cluster: %d %+v", s, cred)
	}
	// Not active before a restart (the witness starts first).
	if h1.restarts.Load() != 0 {
		t.Fatal("create restarted the node")
	}
	if c.do("GET", "/api/v1/cluster/setup", nil, &info); info.Mode != "ui" || !info.Pending {
		t.Fatalf("after create: %+v", info)
	}
	var again struct{ JoinCode string }
	if s := c.do("GET", "/api/v1/cluster/credentials", nil, &again); s != 200 || again.JoinCode != cred.JoinCode {
		t.Fatalf("credentials again: %d", s)
	}

	// Second node, first start.
	h2 := newHarness(t, map[string]string{"_setup": testSetupCode})
	j := h2.client()
	j.expect("POST", "/api/v1/setup/join", map[string]string{"code": testSetupCode, "joinCode": cred.JoinCode}, 422, TValidation)
	h2.ifaces.list = append(h2.ifaces.list, lan("enp1s0", "192.168.1.3/24"))
	j.expect("POST", "/api/v1/setup/join", map[string]string{"code": testSetupCode, "joinCode": "lzj1-abc"}, 422, TValidation)
	j.expect("POST", "/api/v1/setup/join", map[string]string{"code": "AAAA-AAAA-AAAA", "joinCode": cred.JoinCode}, 422, TValidation)
	var res struct{ Address, Peer string }
	if s := j.do("POST", "/api/v1/setup/join", map[string]string{"code": testSetupCode, "joinCode": cred.JoinCode, "nodeName": "dns2"}, &res); s != 200 ||
		res.Address != "192.168.1.3" || res.Peer != "192.168.1.2" {
		t.Fatalf("join: %d %+v", s, res)
	}
	n, err := h2.sys.Node(context.Background())
	if err != nil || n.Cluster == nil {
		t.Fatalf("node settings: %+v %v", n, err)
	}
	if cl := n.Cluster; cl.NodeName != "dns2" || cl.PreferredRole != "secondary" || cl.VIP != "192.168.1.10/24" ||
		cl.VIPInterface != "enp1s0" || cl.Witness != "https://192.168.1.4:7443" {
		t.Fatalf("joined cluster: %+v", cl)
	}
	deadline := time.Now().Add(3 * time.Second)
	for h2.restarts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if h2.restarts.Load() != 1 {
		t.Fatal("the joined node did not restart")
	}

	// Leave (cancel) on the first node: single node again after the restart.
	if s := c.do("DELETE", "/api/v1/cluster/setup", nil, nil); s != 200 {
		t.Fatalf("leave: %d", s)
	}
	if c.do("GET", "/api/v1/cluster/setup", nil, &info); info.Mode != "none" {
		t.Fatalf("after leave: %+v", info)
	}
}

// General settings: saved, applied at once, and read-only when the
// environment sets them.
func TestGeneralSettings(t *testing.T) {
	h := newHarness(t, map[string]string{"LEAZONE_LOG_LEVEL": "warn"})
	c := adminClient(t, h)
	var g struct {
		PublicURL         string
		TrustedProxies    []string
		LogLevel          string
		AutoBackup        bool
		BackupPasswordSet bool
		UpdateCheck       bool
		Fixed             map[string]string
	}
	if c.do("GET", "/api/v1/settings/general", nil, &g); g.Fixed["logLevel"] != "LEAZONE_LOG_LEVEL" || g.LogLevel != "warn" || !g.UpdateCheck {
		t.Fatalf("fixed log level: %+v", g)
	}
	c.expect("PUT", "/api/v1/settings/general", map[string]any{"logLevel": "debug"}, 422, TValidation)
	c.expect("PUT", "/api/v1/settings/general", map[string]any{"publicUrl": "http://x"}, 422, TValidation)
	c.expect("PUT", "/api/v1/settings/general", map[string]any{"autoBackup": true}, 422, TValidation)
	if s := c.do("PUT", "/api/v1/settings/general", map[string]any{"publicUrl": "https://leazone.test/", "trustedProxies": []string{"127.0.0.1", "10.0.0.0/8"},
		"autoBackup": true, "backupPassword": "mot de passe des sauvegardes"}, &g); s != 200 {
		t.Fatalf("save: %d", s)
	}
	if g.PublicURL != "https://leazone.test" || len(g.TrustedProxies) != 2 || !g.AutoBackup || !g.BackupPasswordSet {
		t.Fatalf("saved: %+v", g)
	}
	if h.srv.cfg.Public() != "https://leazone.test" || len(h.srv.cfg.Proxies()) != 2 {
		t.Fatalf("not applied: %q %v", h.srv.cfg.Public(), h.srv.cfg.Proxies())
	}
	if pw := h.sys.BackupPassword(context.Background()); pw != "mot de passe des sauvegardes" {
		t.Fatalf("backup password %q", pw)
	}
	var list struct{ Enabled bool }
	if c.do("GET", "/api/v1/backups", nil, &list); !list.Enabled {
		t.Fatal("automatic backups not reported as enabled")
	}
	if c.do("PUT", "/api/v1/settings/general", map[string]any{"updateCheck": false}, &g); g.UpdateCheck || !g.AutoBackup {
		t.Fatalf("update check off: %+v", g)
	}
	var up struct {
		Current string
		Enabled bool
	}
	if s := c.do("GET", "/api/v1/system/update", nil, &up); s != 200 || up.Current == "" {
		t.Fatalf("update state: %d %+v", s, up)
	}

	// Web interface port of this node: saved, then the node restarts.
	c.expect("PUT", "/api/v1/settings/node", map[string]string{"httpListen": "10.9.9.9:8443"}, 422, TValidation)
	if s := c.do("PUT", "/api/v1/settings/node", map[string]string{"httpListen": "9443"}, nil); s != 200 {
		t.Fatalf("node settings: %d", s)
	}
	n, _ := h.sys.Node(context.Background())
	if n.HTTPListen != ":9443" {
		t.Fatalf("http listen %q", n.HTTPListen)
	}
}
