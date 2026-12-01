package cluster

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

const testPeer = "https://192.0.2.2:7443"

// idleNode builds a node that is not started (no loops, no listener).
func idleNode(t *testing.T, db *store.DB) *Node {
	t.Helper()
	if db == nil {
		var err error
		if db, err = store.Open(filepath.Join(t.TempDir(), "n.db")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.Migrate(context.Background(), t.TempDir(), quiet); err != nil {
			t.Fatal(err)
		}
		addAdmin(t, db)
	}
	rs, err := repl.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := dhcpsrv.NewEngine(context.Background(), db, quiet)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	cfg := &config.Config{ClusterKey: testKey, NodeName: "node1", ClusterAddr: "https://192.0.2.1:7443",
		Peers: []string{testPeer}, Witness: "https://192.0.2.3:7443", PreferredRole: "primary"}
	n, err := New(Deps{Config: cfg, DB: db, Repl: rs, Box: box, NodeID: "id-b", Log: quiet, DHCP: eng,
		ConfigApplied: func(context.Context) {}})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The DHCP split only counts the configured nodes: a reinstalled peer (new
// node ID) replaces its old ID instead of adding a third share.
func TestPeerNodeIDReplaced(t *testing.T) {
	n := idleNode(t, nil)
	p := n.peers[testPeer]
	self := n.selfStatus(context.Background())
	n.mu.Lock()
	n.peerStatus(p, self, proto.NodeStatus{NodeID: "id-a", Addr: testPeer})
	n.peerStatus(p, self, proto.NodeStatus{NodeID: "id-c", Addr: testPeer}) // reinstalled
	n.mu.Unlock()
	if v, _ := n.d.DB.Meta(context.Background(), "cluster_nodes"); v != testPeer+"=id-c" {
		t.Fatalf("persisted %q", v)
	}
	// After a restart the split is known before the first heartbeat.
	n2 := idleNode(t, n.d.DB)
	if got := n2.peers[testPeer].nodeID; got != "id-c" {
		t.Fatalf("restored %q", got)
	}
	// Two shares only: "id-b" (index 0 of [id-b id-c]) owns even addresses.
	n2.mu.Lock()
	n2.role = proto.RoleSecondary
	n2.peers[testPeer].lastIn = time.Now()
	n2.heardRound, n2.peers[testPeer].needExchange = true, false // leases exchanged
	n2.mu.Unlock()
	n2.applyDHCPPolicy()
	if !n2.d.DHCP.Owns("s", 10) || n2.d.DHCP.Owns("s", 11) {
		t.Fatal("pool not split in two between the configured nodes")
	}
	// Older format (bare list of every ID ever seen): the one foreign ID is
	// the single peer; stale lists are ignored.
	_ = n.d.DB.SetMeta(context.Background(), "cluster_nodes", "id-a,id-b")
	if got := idleNode(t, n.d.DB).peers[testPeer].nodeID; got != "id-a" {
		t.Fatalf("legacy %q", got)
	}
	_ = n.d.DB.SetMeta(context.Background(), "cluster_nodes", "id-a,id-b,id-c")
	if got := idleNode(t, n.d.DB).peers[testPeer].nodeID; got != "" {
		t.Fatalf("ambiguous legacy list used: %q", got)
	}
}

// A node that is not primary and cannot see its peer (which may be primary
// in partner-down, serving the whole pool) hands out no new address.
func TestIsolatedNodeAllocatesNothing(t *testing.T) {
	n := idleNode(t, nil)
	n.mu.Lock()
	n.peers[testPeer].nodeID = "id-a"
	n.role = proto.RoleIsolated
	n.mu.Unlock()
	n.applyDHCPPolicy()
	for ip := uint32(0); ip < 8; ip++ {
		if n.d.DHCP.Owns("s", ip) {
			t.Fatalf("isolated node may allocate %d", ip)
		}
	}
	// Its own clients are still answered (renewals).
	served := 0
	for b := 0; b < 256; b++ {
		if n.d.DHCP.Serves(byte(b)) {
			served++
		}
	}
	if served != 128 {
		t.Fatalf("serves %d buckets", served)
	}
	// Peer visible again (leases exchanged): back to its own half.
	n.mu.Lock()
	n.peers[testPeer].lastIn = time.Now()
	n.heardRound, n.peers[testPeer].needExchange = true, false
	n.mu.Unlock()
	n.applyDHCPPolicy()
	if !n.d.DHCP.Owns("s", 1) && !n.d.DHCP.Owns("s", 0) {
		t.Fatal("no share with the peer back")
	}
}

// Lease changes made while the peer is down are kept for its return.
func TestOutboxKeptWhilePeerDown(t *testing.T) {
	n := idleNode(t, nil)
	n.d.DHCP.Requeue([]dhcpsrv.Lease{{ScopeID: "s", IP: netip.MustParseAddr("10.0.0.5"), MAC: "aa"}})
	n.shipLeases(context.Background())
	if got := n.d.DHCP.TakeOutbox(); len(got) != 1 {
		t.Fatalf("outbox dropped while the peer is down: %v", got)
	}
}

func TestLeaseUpdateIPv4Only(t *testing.T) {
	if _, ok := fromUpdate(proto.LeaseUpdate{ScopeID: "s", IP: "2001:db8::1"}); ok {
		t.Fatal("IPv6 lease accepted")
	}
	if _, ok := fromUpdate(proto.LeaseUpdate{ScopeID: "s", IP: "10.0.0.1"}); !ok {
		t.Fatal("IPv4 lease refused")
	}
}

// A config write that passed Writable on the primary is journaled even if
// the node loses its role meanwhile: the step-down waits for it.
func TestStepDownWaitsForWrites(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	if err := n.d.Repl.BeginEpoch(ctx, 1, "id-b", "node1", "test"); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.role, n.epoch = proto.RolePrimary, 1
	n.mu.Unlock()
	done, err := n.BeginWrite()
	if err != nil {
		t.Fatal(err)
	}
	stepped := make(chan struct{})
	go func() {
		n.becomeSecondary(ctx, "test")
		close(stepped)
	}()
	// The role is gone at once (no new write)...
	deadline := time.Now().Add(2 * time.Second)
	for n.Writable() == nil {
		if time.Now().After(deadline) {
			t.Fatal("still writable")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// ...but the write in progress is still journaled.
	_, before, _ := n.d.Repl.Position(ctx)
	if _, err := n.d.DB.Exec(`INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('v', 20, 'v', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	_, after, _ := n.d.Repl.Position(ctx)
	if after != before+1 {
		t.Fatal("write in progress during the step-down was not journaled")
	}
	select {
	case <-stepped:
		t.Fatal("step-down finished before the write")
	default:
	}
	done()
	<-stepped
	if _, err := n.d.DB.Exec(`INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('w', 21, 'w', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, last, _ := n.d.Repl.Position(ctx); last != after {
		t.Fatal("still journaling after the step-down")
	}
}

// A node whose peer is back online but whose full exchange is not done
// does not know the leases the peer gave meanwhile (possibly from our share,
// in partner-down): no new address until the exchange, renewals only.
func TestNoNewAddressBeforeExchange(t *testing.T) {
	n := idleNode(t, nil)
	owned := func() int {
		k := 0
		for ip := uint32(0); ip < 100; ip++ {
			if n.d.DHCP.Owns("s", ip) {
				k++
			}
		}
		return k
	}
	p := n.peers[testPeer]
	// Before the first heartbeat round, the peers are unknown.
	n.applyDHCPPolicy()
	if owned() != 0 || n.DHCPReady() {
		t.Fatal("new addresses before the first heartbeat round")
	}
	n.mu.Lock()
	n.heardRound = true
	n.role = proto.RoleSecondary
	p.nodeID, p.lastIn, p.compat = "id-a", time.Now(), compatibility{ok: true, config: true}
	p.needExchange = true
	n.mu.Unlock()
	n.applyDHCPPolicy()
	if k := owned(); k != 0 {
		t.Fatalf("%d new addresses offered before the full exchange", k)
	}
	served := 0
	for b := 0; b < 256; b++ {
		if n.d.DHCP.Serves(byte(b)) {
			served++
		}
	}
	if served != 128 {
		t.Fatalf("own clients not answered (renewals): %d buckets", served)
	}
	n.mu.Lock()
	p.needExchange, p.exchanging = false, true // exchange in progress
	n.mu.Unlock()
	n.applyDHCPPolicy()
	if owned() != 0 || n.DHCPReady() {
		t.Fatal("new addresses during the exchange")
	}
	n.mu.Lock()
	p.exchanging = false
	n.mu.Unlock()
	n.applyDHCPPolicy()
	if owned() != 50 || !n.DHCPReady() {
		t.Fatalf("own share not back after the exchange: %d", owned())
	}
}

// A witness lease within the margin the primary keeps before its end
// would make a single late renewal cost the role.
func TestLeaseAboveMargin(t *testing.T) {
	st := DefaultSettings()
	if errs := st.Validate(); len(errs) != 0 {
		t.Fatal(errs)
	}
	st.FailCount, st.LeaseMs = 2, 3000 // 3 heartbeats: the margin itself
	if st.Validate()["leaseMs"] == "" {
		t.Fatal("lease within the margin accepted")
	}
	// Saved by an older version: raised, the other settings are kept.
	n := idleNode(t, nil)
	st.FailbackDelaySec = 42
	if err := n.d.DB.PutSetting(context.Background(), SettingsKey, st); err != nil {
		t.Fatal(err)
	}
	n.loadSettings(context.Background())
	if got := n.Settings(); got.LeaseMs != 5000 || got.FailbackDelaySec != 42 {
		t.Fatalf("settings: %+v", got)
	}
}

// After losing its primary, a node waits long enough for that primary to
// have stepped down (if it held the role with us as only quorum) before
// asking the witness: never two primaries.
func TestElectionWaitsForFormerPrimary(t *testing.T) {
	n := idleNode(t, nil) // heartbeat 1 s, 3 failures, preferred primary
	var mu sync.Mutex
	calls := 0
	n.wclient.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return nil, errors.New("test: no witness")
	})
	n.mu.Lock()
	n.role, n.epoch = proto.RoleSecondary, 3
	n.lastPrimary = time.Now().Add(-3500 * time.Millisecond) // primary unseen for deadAfter + 0.5 s
	n.mu.Unlock()
	n.asFollower(context.Background())
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != 0 {
		t.Fatal("candidate before the former primary surely stepped down")
	}
	n.mu.Lock()
	n.lastPrimary = time.Now().Add(-4100 * time.Millisecond)
	n.mu.Unlock()
	n.asFollower(context.Background())
	mu.Lock()
	got = calls
	mu.Unlock()
	if got != 1 {
		t.Fatalf("no candidacy after the wait: %d", got)
	}
}

// A node that lost the primary role must stop journaling: a failure to
// turn it off is retried, not ignored.
func TestStepDownRetriesStopRecording(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	if err := n.d.Repl.BeginEpoch(ctx, 1, "id-b", "node1", "test"); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.role, n.epoch = proto.RolePrimary, 1
	n.mu.Unlock()
	if _, err := n.d.DB.Exec(`CREATE TRIGGER test_fail BEFORE UPDATE ON repl_state WHEN NEW.record = 0
		BEGIN SELECT RAISE(FAIL, 'disk error (test)'); END`); err != nil {
		t.Fatal(err)
	}
	n.becomeSecondary(ctx, "test")
	recording := func() bool {
		var r int
		n.d.DB.QueryRow(`SELECT record FROM repl_state`).Scan(&r)
		return r == 1
	}
	if !recording() {
		t.Fatal("test setup: the failure was not simulated")
	}
	if _, err := n.d.DB.Exec(`DROP TRIGGER test_fail`); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.lastPrimary = time.Now() // no election in this round
	n.mu.Unlock()
	n.asFollower(ctx)
	if recording() {
		t.Fatal("still journaling after losing the primary role")
	}
}

// A manual promotion waits for an election or a handoff in progress.
func TestPromoteSerializedWithElection(t *testing.T) {
	n := idleNode(t, nil)
	n.witnessM = "none"
	n.promoteMu.Lock() // election in progress
	done := make(chan error, 1)
	go func() { done <- n.Promote(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("promotion did not wait for the election: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	n.mu.Lock()
	n.role = proto.RolePrimary // the election won
	n.mu.Unlock()
	n.promoteMu.Unlock()
	if err := <-done; err == nil {
		t.Fatal("second promotion of a node already primary")
	}
	if eps, _ := n.d.Repl.Epochs(context.Background()); len(eps) != 0 {
		t.Fatalf("extra epoch: %+v", eps)
	}
}
