package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/dhcp6"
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

// A lease tells whether this node gave it its DNS name; a node before 1.9.5
// says nothing.
func TestLeaseUpdateNamed(t *testing.T) {
	ip4, ip6 := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("fd00::5")
	for _, name := range []string{"", "pc.lan."} {
		b4, _ := json.Marshal(toUpdate(dhcpsrv.Lease{ScopeID: "s", IP: ip4, DNSName: name}))
		b6, _ := json.Marshal(toUpdate6(dhcp6.Lease{ScopeID: "s", IP: ip6, DNSName: name}))
		var u4 proto.LeaseUpdate
		var u6 proto.LeaseUpdate6
		if json.Unmarshal(b4, &u4) != nil || json.Unmarshal(b6, &u6) != nil {
			t.Fatal(string(b4), string(b6))
		}
		l4, _ := fromUpdate(u4)
		l6, _ := fromUpdate6(u6)
		if want := name != ""; l4.Named == nil || *l4.Named != want || l6.Named == nil || *l6.Named != want {
			t.Fatalf("name %q: %s %s", name, b4, b6)
		}
	}
	l4, _ := fromUpdate(proto.LeaseUpdate{ScopeID: "s", IP: "10.0.0.5"})
	l6, _ := fromUpdate6(proto.LeaseUpdate6{ScopeID: "s", IP: "fd00::5"})
	if l4.Named != nil || l6.Named != nil {
		t.Fatal("an old node said something")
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

// The data key received with a snapshot is stored with the rows it encrypts:
// a snapshot that cannot be applied leaves the old key in use and in meta.
func TestFailedSnapshotKeepsDataKey(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	src, dst := h.add("node1", "primary"), h.add("node2", "secondary")
	from, err := repl.Open(ctx, src.db)
	if err != nil {
		t.Fatal(err)
	}
	to, err := repl.Open(ctx, dst.db)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(dst.dek)
	n := &Node{d: Deps{DB: dst.db, Repl: to, Box: box, Log: quiet, WrapDEK: func([]byte) string { return "new" }}}
	if err := dst.db.SetMeta(ctx, "dek", "old"); err != nil {
		t.Fatal(err)
	}
	snap, err := from.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The end of the transaction fails, after the key was written.
	if _, err := dst.db.Exec(`CREATE TRIGGER fail BEFORE UPDATE OF applying ON repl_state WHEN NEW.applying = 0 BEGIN SELECT RAISE(ABORT, 'disk'); END`); err != nil {
		t.Fatal(err)
	}
	if err := n.applySnapshot(ctx, snap, src.dek); err == nil {
		t.Fatal("snapshot applied")
	}
	if v, _ := dst.db.Meta(ctx, "dek"); v != "old" || !bytes.Equal(box.Key(), dst.dek) {
		t.Fatalf("key changed by a failed snapshot (meta %q)", v)
	}
	dst.db.Exec(`DROP TRIGGER fail`)
	if err := n.applySnapshot(ctx, snap, src.dek); err != nil {
		t.Fatal(err)
	}
	if v, _ := dst.db.Meta(ctx, "dek"); v != "new" || !bytes.Equal(box.Key(), src.dek) {
		t.Fatalf("key not adopted (meta %q)", v)
	}
}

// A forced resynchronization of a former primary keeps its unreplicated
// changes as conflicts, like the automatic one.
func TestForcedResyncKeepsConflicts(t *testing.T) {
	h := newHarness(t)
	n1, n2 := h.addWith("node1", 4000), h.addWith("node2", 4000)
	h.start(n1, "primary")
	h.start(n2, "secondary")
	h.waitRole(n1, proto.RolePrimary, 3*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 3*time.Second)
	h.waitSame(n1, n2, 3*time.Second)
	cut(n1, n2.addr, true)
	cut(n2, n1.addr, true)
	cut(n1, h.witnessHost(), true)
	time.Sleep(1200 * time.Millisecond) // end of the long poll in flight
	if _, err := n1.db.Exec(`INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('lost', 3999, 'lost', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	h.waitRole(n2, proto.RolePrimary, 15*time.Second)
	write(t, n2, "new")
	n1.node.Resync(context.Background())
	cut(n1, n2.addr, false)
	cut(n2, n1.addr, false)
	cut(n1, h.witnessHost(), false)
	h.waitRole(n1, proto.RolePrimary, 8*time.Second)
	h.waitSame(n1, n2, 3*time.Second)
	if cs, _ := n1.node.Conflicts(context.Background()); len(cs) != 1 || cs[0].PK != "lost" {
		t.Fatalf("conflicts: %+v", cs)
	}
}

// A resynchronization asked before the node became primary is forgotten.
func TestPromotionForgetsResync(t *testing.T) {
	h := newHarness(t)
	n1 := h.add("node1", "primary")
	h.start(n1, "primary")
	n1.node.mu.Lock()
	n1.node.forceResync = true
	n1.node.mu.Unlock()
	h.waitRole(n1, proto.RolePrimary, 3*time.Second)
	n1.node.mu.Lock()
	defer n1.node.mu.Unlock()
	if n1.node.forceResync {
		t.Fatal("still asked on the primary")
	}
}

// node2, used alone for a while (its own, newer epoch), misses a change
// committed on node1: the witness refuses it. node1 must not wait for it
// forever, and node2's change becomes a conflict.
func TestRejoinAfterStandalone(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	h.start(n1, "primary")
	h.start(n2, "secondary")
	h.waitRole(n1, proto.RolePrimary, 3*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 3*time.Second)
	h.waitSame(n1, n2, 3*time.Second)
	h.stop(n2)
	for _, id := range []string{"c1", "c2x", "c3xx", "c4xxx"} {
		write(t, n1, id)
	}
	time.Sleep(500 * time.Millisecond) // renewal: the witness knows them
	h.stop(n1)

	alone := n2.node.d.Repl
	last, err := alone.MaxEpoch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := alone.BeginEpoch(ctx, last+1, "id-node2", "node2", "alone"); err != nil {
		t.Fatal(err)
	}
	if _, err := n2.db.Exec(`INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('alone', 3998, 'alone', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	h.start(n1, "primary")
	h.start(n2, "secondary")
	h.waitRole(n1, proto.RolePrimary, 12*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 3*time.Second)
	h.waitSame(n1, n2, 5*time.Second)
	if hasVLAN(n2, "alone") || !hasVLAN(n2, "c4xxx") {
		t.Fatal("standalone change kept or committed change missing")
	}
	if cs, _ := n2.node.Conflicts(ctx); len(cs) != 1 || cs[0].PK != "alone" {
		t.Fatalf("conflicts: %+v", cs)
	}
	// A heartbeat that is late under load makes the primary unreachable for
	// a moment: wait for the next one.
	deadline := time.Now().Add(3 * time.Second)
	for n2.node.ReachablePrimary() != "node1" || n1.node.ReachablePrimary() != "" {
		if time.Now().After(deadline) {
			t.Fatalf("primary seen: %q %q", n2.node.ReachablePrimary(), n1.node.ReachablePrimary())
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.stop(n1)
	h.waitRole(n2, proto.RolePrimary, 5*time.Second)
}

// A heartbeat sent during a cut and delivered once the network is back does not
// replace what the peer said since then, nor prove that it is there.
func TestDelayedHeartbeatIgnored(t *testing.T) {
	n := idleNode(t, nil)
	started := time.Now().Add(-time.Hour)
	beat := func(role proto.Role, epoch uint64, up time.Duration, started time.Time) {
		t.Helper()
		body, _ := json.Marshal(proto.NodeStatus{NodeID: "id-a", Addr: testPeer, Role: role, Epoch: epoch, StartedAt: started, UpNs: int64(up)})
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: pki.NodePrefix + "id-a"}}}}
		if _, code := n.hHeartbeat(r); code != http.StatusOK {
			t.Fatalf("code %d", code)
		}
	}
	p := n.peers[testPeer]
	beat(proto.RolePrimary, 2, 20*time.Minute, started)
	seen := time.Now().Add(-time.Minute)
	p.lastIn = seen
	beat(proto.RoleSecondary, 1, 19*time.Minute, started)
	if p.status.Role != proto.RolePrimary || p.status.Epoch != 2 || !p.lastIn.Equal(seen) {
		t.Fatalf("old message taken: %s, epoch %d", p.status.Role, p.status.Epoch)
	}
	beat(proto.RoleSecondary, 2, 21*time.Minute, started)
	if p.status.Role != proto.RoleSecondary || p.lastIn.Equal(seen) {
		t.Fatal("new message ignored")
	}
	beat(proto.RolePrimary, 3, time.Second, time.Now()) // restarted
	if p.status.Epoch != 3 {
		t.Fatal("message of a restarted node ignored")
	}
	beat(proto.RoleSecondary, 4, 0, p.status.StartedAt) // older version: no order given
	if p.status.Epoch != 4 {
		t.Fatal("message of an older version ignored")
	}
}
