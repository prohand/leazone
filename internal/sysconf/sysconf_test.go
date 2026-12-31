package sysconf

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

func newManager(t *testing.T, env map[string]string, cidr string) *Manager {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), dir, log); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	master, _ := secrets.NewBox(secrets.NewDEK())
	cfg, err := config.Load(func(k string) string {
		if k == "LEAZONE_CONFIG_DIR" {
			return dir
		}
		return env[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	ifs := []netif.Interface{{Name: "eth0", Addresses: []netif.Address{{Prefix: netip.MustParsePrefix(cidr)}}}}
	return &Manager{DB: db, Box: box, Master: master, Cfg: cfg, Log: log, Ifaces: func() []netif.Interface { return ifs }}
}

// A cluster saved from the interface becomes the cluster configuration of
// the node at the next start.
func TestApplyNodeCluster(t *testing.T) {
	ctx := context.Background()
	m := newManager(t, nil, "192.168.1.2/24")
	if _, err := m.CreateCluster(ctx, ClusterRequest{NodeName: "dns1", Address: "192.168.1.2", Peer: "192.168.1.3",
		Witness: "ping:192.168.1.1", VIP: "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	if m.Cfg.Clustered() {
		t.Fatal("cluster in effect before the restart")
	}
	if err := m.SetHTTPListen(ctx, ":9443"); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyNode(ctx); err != nil {
		t.Fatal(err)
	}
	c := m.Cfg
	if !c.Clustered() || c.NodeName != "dns1" || c.ClusterAddr != "https://192.168.1.2:7443" || c.ClusterListen != "192.168.1.2:7443" ||
		len(c.Peers) != 1 || c.Peers[0] != "https://192.168.1.3:7443" || c.Witness != "ping:192.168.1.1" ||
		c.VIP != "192.168.1.10/24" || c.VIPInterface != "eth0" || c.PreferredRole != "primary" || c.HTTPListen != ":9443" {
		t.Fatalf("config: %+v", c)
	}
	if _, err := m.CreateCluster(ctx, ClusterRequest{Address: "192.168.1.2", Peer: "192.168.1.3"}); err == nil {
		t.Fatal("second cluster accepted")
	}
}

// Settings set by the environment win, and the interface cannot change them.
func TestEnvironmentWins(t *testing.T) {
	ctx := context.Background()
	m := newManager(t, map[string]string{"LEAZONE_HTTP_LISTEN": ":8443", "LEAZONE_PUBLIC_URL": "https://a.lan",
		"LEAZONE_NODE_NAME": "n1"}, "192.168.1.2/24")
	if err := m.SetHTTPListen(ctx, ":9443"); err == nil {
		t.Fatal("fixed listen address changed")
	}
	if _, err := m.SetGeneral(ctx, GeneralUpdate{PublicURL: ptr("https://b.lan")}); err == nil {
		t.Fatal("fixed public URL changed")
	}
	if _, err := m.CreateCluster(ctx, ClusterRequest{Address: "192.168.1.2", Peer: "192.168.1.3"}); err == nil {
		t.Fatal("cluster created while LEAZONE_NODE_NAME is set")
	}
	if err := m.Cfg.SetDynamic("https://b.lan", nil); err != nil || m.Cfg.Public() != "https://a.lan" {
		t.Fatalf("dynamic public URL over the environment: %q %v", m.Cfg.Public(), err)
	}
}

func TestJoinCodeErrors(t *testing.T) {
	for _, code := range []string{"", "abc", "lzj1-", "lzj1-!!!", "lzj1-e30"} {
		if _, err := decodeJoinCode(code); err == nil {
			t.Errorf("%q accepted", code)
		}
	}
}

func ptr[T any](v T) *T { return &v }

// Variables of an older install are kept in the database.
func TestAdoptEnvironment(t *testing.T) {
	ctx := context.Background()
	m := newManager(t, map[string]string{"LEAZONE_HTTP_LISTEN": "127.0.0.1:8443", "LEAZONE_PUBLIC_URL": "https://a.lan",
		"LEAZONE_TRUSTED_PROXIES": "127.0.0.1"}, "192.168.1.2/24")
	if err := m.AdoptEnvironment(ctx); err != nil {
		t.Fatal(err)
	}
	g, _ := m.General(ctx)
	n, _ := m.Node(ctx)
	if g.PublicURL != "https://a.lan" || len(g.TrustedProxies) != 1 || n.HTTPListen != "127.0.0.1:8443" {
		t.Fatalf("adopted: %+v %+v", g, n)
	}
	// Once only: a value changed in the interface is not overwritten.
	g.PublicURL = "https://b.lan"
	_ = m.DB.PutSetting(ctx, GeneralKey, g)
	_ = m.AdoptEnvironment(ctx)
	if g2, _ := m.General(ctx); g2.PublicURL != "https://b.lan" {
		t.Fatalf("overwritten: %q", g2.PublicURL)
	}
}

func TestNormalizeWitness(t *testing.T) {
	for in, want := range map[string]string{
		"":                                "",
		"192.168.1.4":                     "https://192.168.1.4:7443",
		"ping:192.168.1.1":                "ping:192.168.1.1",
		"ping:192.168.1.1, 192.168.1.254": "ping:192.168.1.1,192.168.1.254",
		"ping:192.168.1.1,192.168.1.1":    "ping:192.168.1.1",
		"https://192.168.1.4":             "https://192.168.1.4:7443",
	} {
		if got, msg := normalizeWitness(in); got != want || msg != "" {
			t.Errorf("%q: got %q %q, want %q", in, got, msg, want)
		}
	}
	for _, bad := range []string{"ping:", "ping:x", "ping:1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4", "nope"} {
		if _, msg := normalizeWitness(bad); msg == "" {
			t.Errorf("%q accepted", bad)
		}
	}
}

// On the primary the virtual IP is on the interface: the cluster settings
// stay editable there, and it is never taken for an address of the server.
func TestUpdateClusterHoldingVIP(t *testing.T) {
	ctx := context.Background()
	m := newManager(t, nil, "192.168.1.2/24")
	in := ClusterRequest{NodeName: "dns1", Address: "192.168.1.2", Peer: "192.168.1.3", Witness: "ping:192.168.1.1", VIP: "192.168.1.10"}
	if _, err := m.CreateCluster(ctx, in); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyNode(ctx); err != nil {
		t.Fatal(err)
	}
	m.Ifaces = func() []netif.Interface {
		return []netif.Interface{{Name: "eth0", Addresses: []netif.Address{
			{Prefix: netip.MustParsePrefix("192.168.1.10/24")}, {Prefix: netip.MustParsePrefix("192.168.1.2/24")}}}}
	}
	in.Witness = "ping:192.168.1.254"
	if err := m.UpdateCluster(ctx, in); err != nil {
		t.Fatalf("witness change refused on the primary: %v", err)
	}
	if a := m.addresses(); len(a) != 1 || a[0].IP != "192.168.1.2" {
		t.Fatalf("addresses: %+v", a)
	}
	in.Address = "192.168.1.10"
	if err := m.UpdateCluster(ctx, in); err == nil {
		t.Fatal("virtual IP accepted as the address of the node")
	}
	in.Address, in.VIP = "192.168.1.2", "192.168.1.2"
	if err := m.UpdateCluster(ctx, in); err == nil {
		t.Fatal("address of the node accepted as the virtual IP")
	}
}

// An address or a port the web interface could not listen on at the next
// start is refused: the node would not start any more.
func TestHTTPListenConflicts(t *testing.T) {
	ctx := context.Background()
	env := map[string]string{"LEAZONE_CLUSTER_KEY": "0123456789abcdef0123456789abcdef", "LEAZONE_ALLOW_PLAIN_SECRETS": "true",
		"LEAZONE_CLUSTER_ADDR": "https://192.168.1.2:7443", "LEAZONE_CLUSTER_PEERS": "https://192.168.1.3:7443",
		"LEAZONE_VIP": "192.168.1.10/24", "LEAZONE_VIP_INTERFACE": "eth0"}
	m := newManager(t, env, "192.168.1.2/24")
	ifs := append(m.Ifaces(), netif.Interface{Name: "eth0", Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("192.168.1.10/24")}}})
	m.Ifaces = func() []netif.Interface { return ifs } // primary: holds the virtual IP
	for listen, ok := range map[string]bool{"192.168.1.10:8443": false, ":7443": false, "7443": false, "192.168.1.2:7443": false,
		":8443": true, "192.168.1.2:9443": true} {
		if err := m.SetHTTPListen(ctx, listen); (err == nil) != ok {
			t.Errorf("%s: %v", listen, err)
		}
	}
	// Cluster created from the interface, in effect at the next start.
	m = newManager(t, nil, "192.168.1.2/24")
	if err := m.SetHTTPListen(ctx, ":7443"); err != nil {
		t.Fatalf("single node: %v", err)
	}
	if err := m.SetHTTPListen(ctx, ":8443"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateCluster(ctx, ClusterRequest{Address: "192.168.1.2", Peer: "192.168.1.3"}); err != nil {
		t.Fatal(err)
	}
	for listen, ok := range map[string]bool{":7443": false, "192.168.1.2:7443": false, "127.0.0.1:7443": true, ":9443": true} {
		if err := m.SetHTTPListen(ctx, listen); (err == nil) != ok {
			t.Errorf("cluster pending, %s: %v", listen, err)
		}
	}
}

// The reverse: a cluster that would listen where the web interface does is
// refused, whether it is created, joined or moved to another address.
func TestClusterOnWebPort(t *testing.T) {
	ctx := context.Background()
	in := ClusterRequest{Address: "192.168.1.2", Peer: "192.168.1.3"}
	for listen, ok := range map[string]bool{":7443": false, "0.0.0.0:7443": false, "[::]:7443": false, "192.168.1.2:7443": false,
		"127.0.0.1:7443": true, ":8443": true} {
		m := newManager(t, map[string]string{"LEAZONE_HTTP_LISTEN": listen}, "192.168.1.2/24")
		_, err := m.CreateCluster(ctx, in)
		if (err == nil) != ok {
			t.Errorf("create, web interface fixed on %s: %v", listen, err)
		}
		if mode, _ := m.Mode(ctx); (mode == ModeUI) != ok {
			t.Errorf("create, web interface fixed on %s: mode %s", listen, mode)
		}
	}

	first := newManager(t, nil, "192.168.1.3/24")
	cred, err := first.CreateCluster(ctx, ClusterRequest{Address: "192.168.1.3", Peer: "192.168.1.2"})
	if err != nil {
		t.Fatal(err)
	}
	m := newManager(t, nil, "192.168.1.2/24")
	if err := m.SetHTTPListen(ctx, ":7443"); err != nil {
		t.Fatal(err)
	}
	var ve ValidationError
	if _, err := m.JoinCluster(ctx, cred.JoinCode, "dns2"); !errors.As(err, &ve) || ve["joinCode"] == "" {
		t.Fatalf("join with the web interface on the cluster port: %v", err)
	}
	if err := m.SetHTTPListen(ctx, ":8443"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.JoinCluster(ctx, cred.JoinCode, "dns2"); err != nil {
		t.Fatal(err)
	}

	// The web interface has the port on another address of this server.
	m = newManager(t, nil, "192.168.1.2/24")
	ifs := append(m.Ifaces(), netif.Interface{Name: "eth1", Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("192.168.2.2/24")}}})
	m.Ifaces = func() []netif.Interface { return ifs }
	if err := m.SetHTTPListen(ctx, "192.168.2.2:7443"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateCluster(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.Address = "192.168.2.2"
	if err := m.UpdateCluster(ctx, in); !errors.As(err, &ve) || ve["address"] == "" {
		t.Fatalf("cluster moved to the address of the web interface: %v", err)
	}
}

// The cluster key and its change in progress are kept sealed, are in effect
// again after a restart, and survive a change of the other settings.
func TestSaveKeys(t *testing.T) {
	ctx := context.Background()
	m := newManager(t, nil, "192.168.1.2/24")
	in := ClusterRequest{Address: "192.168.1.2", Peer: "192.168.1.3"}
	if err := m.SaveKeys(ctx, "new cluster key 0123456789", nil, time.Time{}); err == nil {
		t.Fatal("saved without a cluster")
	}
	if _, err := m.CreateCluster(ctx, in); err != nil {
		t.Fatal(err)
	}
	key, other, at := "new cluster key 0123456789", "old cluster key 0123456789", time.Unix(1700000000, 0).UTC()
	if err := m.SaveKeys(ctx, key, &config.KeyChange{Other: other, Phase: "switched", StartedAt: at, WithoutPeer: true}, at); err != nil {
		t.Fatal(err)
	}
	if err := m.UpdateCluster(ctx, in); err != nil {
		t.Fatal(err)
	}
	raw, err := m.DB.Meta(ctx, nodeMeta)
	if err != nil || strings.Contains(raw, "cluster key 0123") {
		t.Fatalf("keys in clear: %s %v", raw, err)
	}
	if err := m.ApplyNode(ctx); err != nil {
		t.Fatal(err)
	}
	if c := m.Cfg; c.ClusterKey != key || !c.KeyChangedAt.Equal(at) || c.KeyChange == nil || c.KeyChange.Other != other ||
		c.KeyChange.Phase != "switched" || !c.KeyChange.WithoutPeer || !c.KeyChange.StartedAt.Equal(at) {
		t.Fatalf("%q %+v", c.ClusterKey, c.KeyChange)
	}
	// The codes for a new member carry the key this node shows.
	cred, err := m.Credentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := decodeJoinCode(cred.JoinCode); err != nil || p.Key != key || p.V != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	// Up to 1.13.1, a code of version 2 is refused: such a node would derive
	// other certificates from a new key, and never reach the cluster.
	key2 := pki.GenerateClusterKey()
	c2, err := credentials(key2, &Cluster{Address: "10.0.0.1", Peer: "10.0.0.2", Port: 7443})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := decodeJoinCode(c2.JoinCode); err != nil || p.Key != key2 || p.V != 2 {
		t.Fatalf("%+v %v", p, err)
	}
	if err := m.SaveKeys(ctx, key, nil, at); err != nil {
		t.Fatal(err)
	}
	if n, err := m.Node(ctx); err != nil || n.Cluster.KeyChange != nil {
		t.Fatalf("%+v %v", n.Cluster, err)
	}
}
