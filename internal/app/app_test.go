package app

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/control"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/sysconf"
)

// Before the cluster node sets its policy, a cluster node hands out no
// address and serves no client on its own initiative.
func TestHoldDHCPAllocatesNothing(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(t.TempDir(), "leazone.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	e, err := dhcpsrv.NewEngine(ctx, db, log)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Owns("s", 1) || !e.Serves(0) {
		t.Fatal("default policy changed: update this test")
	}
	holdDHCP(e)
	for b := 0; b < 256; b++ {
		if e.Serves(byte(b)) {
			t.Fatalf("bucket %d served", b)
		}
	}
	if e.Owns("s", 1) {
		t.Fatal("new addresses handed out before the cluster started")
	}
}

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "leazone.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return db
}

// The rescue commands follow the primary: refused (with its name) when
// another node has the role, local with a warning when there is none.
func TestRescueCommandsFollowPrimary(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db := openDB(t)
	if _, err := db.Exec(`INSERT INTO users(id, username, role, password_hash, webauthn_handle, disabled, created_at, updated_at, password_changed_at)
		VALUES ('u1', 'admin', 'admin', 'old', X'00', 0, 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	svc, err := auth.NewService(ctx, db, box, log)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{db: db, log: log, box: box, auth: svc, audit: audit.New(db, "n", log)}
	hash := func() (h string) {
		db.QueryRow(`SELECT password_hash FROM users`).Scan(&h)
		return h
	}
	cmds := []string{"reset-password", "reset-mfa", "reset-ui-allowlist"}
	run := func(cmd string) control.Response {
		return n.control(ctx, control.Request{Cmd: cmd, Args: map[string]string{"user": "admin"}})
	}

	n.writable = func() (func(), error) { return nil, cluster.NotPrimaryError{PrimaryName: "stale"} }
	n.otherPrimary = func() string { return "dns1" }
	for _, c := range cmds {
		if r := run(c); r.OK || !strings.Contains(r.Message, "sur le primaire (dns1)") {
			t.Fatalf("%s on a secondary: %+v", c, r)
		}
	}
	n.writable = func() (func(), error) { return nil, cluster.FrozenError{Msg: "gelé"} }
	for _, c := range cmds {
		if r := run(c); r.OK || r.Message != "gelé" {
			t.Fatalf("%s while frozen: %+v", c, r)
		}
	}
	if hash() != "old" {
		t.Fatal("password changed by a refused command")
	}

	n.writable = func() (func(), error) { return nil, cluster.NotPrimaryError{PrimaryName: "stale"} }
	n.otherPrimary = func() string { return "" }
	for _, c := range cmds {
		if r := run(c); !r.OK || !strings.Contains(r.Message, localOnly) {
			t.Fatalf("%s without a primary: %+v", c, r)
		}
	}
	local := hash()
	if local == "old" {
		t.Fatal("password not changed without a primary")
	}

	held, released := 0, 0
	n.writable = func() (func(), error) {
		held++
		return func() {
			if released == 0 && hash() == local {
				t.Error("write released before the change")
			}
			released++
		}, nil
	}
	for _, c := range cmds {
		if r := run(c); !r.OK || strings.Contains(r.Message, "Attention") {
			t.Fatalf("%s on the primary: %+v", c, r)
		}
	}
	if held != 3 || released != 3 {
		t.Fatalf("held %d, released %d", held, released)
	}
}

// A former secondary started alone writes under its own epoch: its entries
// are not taken for the ones of the former primary. The next starts go on
// with the same epoch.
func TestStandaloneOpensItsOwnEpoch(t *testing.T) {
	ctx := context.Background()
	adb, bdb := openDB(t), openDB(t)
	a, err := repl.Open(ctx, adb)
	if err != nil {
		t.Fatal(err)
	}
	b, err := repl.Open(ctx, bdb)
	if err != nil {
		t.Fatal(err)
	}
	vlan := func(db *store.DB, id string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES (?, 5, ?, 1, 1)`, id, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.BeginEpoch(ctx, 1, "A", "node1", "bootstrap"); err != nil {
		t.Fatal(err)
	}
	if err := startJournal(ctx, b, true, "B", "node2"); err != nil {
		t.Fatal(err)
	}
	snap, err := a.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ApplySnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}

	if err := startJournal(ctx, b, false, "B", "node2"); err != nil {
		t.Fatal(err)
	}
	vlan(bdb, "alone")
	vlan(adb, "a1")
	if _, err := adb.Exec(`UPDATE vlans SET name = 'a2'`); err != nil {
		t.Fatal(err)
	}
	epoch, seq, _ := b.Position(ctx)
	if epoch != 2 || a.HasFrom(ctx, seq, epoch, b.EpochNode(ctx, epoch)) {
		t.Fatalf("standalone change (%d, %d) taken for one of the primary", epoch, seq)
	}
	if err := startJournal(ctx, b, false, "B", "node2"); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := b.Position(ctx); again != epoch {
		t.Fatalf("new epoch at each start: %d", again)
	}
}

// A question of a type without a name is logged with its number.
func TestLogEntryType(t *testing.T) {
	for typ, want := range map[uint16]string{1: "A", 65: "HTTPS", 65280: "TYPE65280"} {
		if e := logEntry(&dnssrv.QueryInfo{Name: "Www.Example.", Type: typ}); e.Type != want || e.Name != "www.example" {
			t.Errorf("type %d: %+v", typ, e)
		}
	}
}

// "leazone cluster witness-key" gives the key of a cluster created in the
// interface, the same as the interface.
func TestWitnessKeyCommand(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db := openDB(t)
	master, _ := secrets.NewBox(secrets.NewDEK())
	cfg := &config.Config{}
	n := &Node{db: db, log: log, cfg: cfg, audit: audit.New(db, "n", log)}
	n.sys = &sysconf.Manager{DB: db, Master: master, Cfg: cfg, Log: log, Ifaces: func() []netif.Interface {
		return []netif.Interface{{Name: "eth0", Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("192.168.1.2/24")}}}}
	}}
	if r := n.control(ctx, control.Request{Cmd: "witness-key"}); r.OK || !strings.Contains(r.Message, "pas dans un cluster") {
		t.Fatalf("single node: %+v", r)
	}
	cred, err := n.sys.CreateCluster(ctx, sysconf.ClusterRequest{NodeName: "dns1", Address: "192.168.1.2", Peer: "192.168.1.3"})
	if err != nil {
		t.Fatal(err)
	}
	if r := n.control(ctx, control.Request{Cmd: "witness-key"}); !r.OK || r.Message != cred.WitnessKey {
		t.Fatalf("witness key: %+v", r)
	}
	var logged int
	db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'cluster.credentials.show'`).Scan(&logged)
	if logged != 1 {
		t.Fatal("not in the audit log")
	}
}
