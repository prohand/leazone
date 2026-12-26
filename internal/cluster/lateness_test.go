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
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
)

// The preferred node is back and sees the other node, but not the witness: it
// could not confirm the role, so it does not get it until it can.
func TestFailbackNeedsTheWitnessOfTheTarget(t *testing.T) {
	defer func(d time.Duration) { failbackRetry = d }(failbackRetry)
	failbackRetry = time.Second
	h := newHarness(t)
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	h.start(n1, "primary")
	h.start(n2, "secondary")
	defer func() { h.stop(n1); h.stop(n2) }()
	h.waitRole(n1, proto.RolePrimary, 10*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 10*time.Second)
	h.waitSame(n1, n2, 10*time.Second)
	h.stop(n1)
	h.waitRole(n2, proto.RolePrimary, 15*time.Second)
	h.start(n1, "primary")
	cut(n1, h.witnessHost(), true)
	h.waitRole(n1, proto.RoleSecondary, 10*time.Second)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if !n2.node.IsPrimary() {
			t.Fatal("role given to a node that cannot confirm it")
		}
	}
	cut(n1, h.witnessHost(), false)
	h.waitRole(n1, proto.RolePrimary, 15*time.Second)
}

// A target of an older version does not know the question: as before. When it
// did not take the role, the next automatic try is much later.
func TestFailbackToAnOlderNode(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	_, seq := n.position(ctx)
	n.mu.Lock()
	p := n.peers[testPeer]
	p.nodeID, p.lastIn, p.acked, p.compat = "id-a", time.Now(), seq, compatibility{ok: true, config: true}
	p.status = proto.NodeStatus{NodeID: "id-a", Name: "node1", Role: proto.RoleSecondary, Preferred: "primary"}
	n.mu.Unlock()
	n.wclient.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
		return jsonResp(proto.LeaseResponse{Granted: true, Epoch: 2, PrimaryID: "id-a"}), nil
	})
	var asked []string
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.Path)
		resp := jsonResp(nil)
		resp.StatusCode = http.StatusNotFound
		if r.URL.Path == "/cluster/v1/handoff" {
			resp.StatusCode = http.StatusServiceUnavailable
		}
		return resp, nil
	})
	if err := n.failback(ctx, time.Second); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || n.IsPrimary() || time.Until(n.failbackAfter) < failbackLostRetry-time.Minute {
		t.Fatalf("asked %v, primary %v, next try in %v", asked, n.IsPrimary(), time.Until(n.failbackAfter))
	}
}

// The database of the primary answers no read for a while (one long write, the
// other connections wait for it): the role is given up before the other node
// takes it.
func TestNoTwoPrimariesWhenTheDatabaseIsBusy(t *testing.T) {
	for _, witness := range []string{"container", "ping"} {
		t.Run(witness, func(t *testing.T) {
			h := newHarness(t)
			n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
			if witness == "ping" {
				var p1, p2 switchPing
				p1.up.Store(true)
				p2.up.Store(true)
				startPing(h, n1, n2, &p1, &p2)
			} else {
				h.start(n1, "primary")
				h.start(n2, "secondary")
			}
			defer func() { h.stop(n1); h.stop(n2) }()
			h.waitRole(n1, proto.RolePrimary, 10*time.Second)
			h.waitRole(n2, proto.RoleSecondary, 10*time.Second)
			h.waitSame(n1, n2, 10*time.Second)
			if witness == "ping" {
				// Only delays rule out two primaries here: long enough for a
				// busy test machine not to eat them.
				st := n1.node.Settings()
				st.HeartbeatMs, st.LeaseMs = 500, 6000
				st2 := st
				n1.node.settings.Store(&st)
				n2.node.settings.Store(&st2)
				time.Sleep(time.Second) // two rounds at the new pace
			}
			tx, err := n1.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{}, 3)
			for range 3 {
				go func() {
					n1.db.Exec(`UPDATE meta SET value = value WHERE key = 'x'`)
					done <- struct{}{}
				}()
			}
			took := false
			for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				if primaries(n1, n2) == 2 {
					tx.Rollback()
					t.Fatal("two primaries")
				}
				took = took || n2.node.IsPrimary()
			}
			tx.Rollback()
			for range 3 {
				<-done
			}
			if !took {
				t.Fatal("the other node did not take the role")
			}
			// The database answers again: one primary, and node1 journals only as one.
			h.waitSame(n1, n2, 20*time.Second)
			for end := time.Now().Add(15 * time.Second); primaries(n1, n2) != 1; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) { // none for a moment, when the role goes back to node1
					t.Fatalf("%d primaries", primaries(n1, n2))
				}
			}
		})
	}
}

// The witness never forgets a position: it only gets those that are on the
// disk of the node.
func TestWitnessGetsOnlyWhatIsOnTheDisk(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	syncs := 0
	var fails error
	real := n.syncDB
	n.syncDB = func() error { syncs++; return errors.Join(fails, real()) }
	epoch, seq := n.durable(ctx)
	if e, s := n.position(ctx); epoch != e || seq != s || epoch != 1 || syncs != 1 {
		t.Fatalf("%d/%d after %d syncs, want %d/%d", epoch, seq, syncs, e, s)
	}
	if n.durable(ctx); syncs != 1 {
		t.Fatal("synced again without a change")
	}
	fails = errors.New("test: disk error")
	if _, err := n.d.DB.Exec(`INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('v', 7, 'v', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, s := n.durable(ctx); s != seq {
		t.Fatalf("change %d given to the witness before it is on the disk", s)
	}
	fails = nil
	if _, s := n.durable(ctx); s != seq+1 {
		t.Fatalf("position %d, want %d", s, seq+1)
	}
}

// The lease setting is raised just before a cut: the lease already granted does
// not get longer.
func TestRaisedLeaseCountsFromTheNextRenewal(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	away := false
	n.wclient.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
		if away {
			return nil, errors.New("test: no witness")
		}
		return jsonResp(proto.LeaseResponse{Granted: true, Epoch: 1, PrimaryID: "id-b"}), nil
	})
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	n.asPrimary(ctx)
	granted := n.leaseDur()
	st := n.Settings()
	st.LeaseMs = 60000
	if err := n.SetSettings(ctx, st); err != nil {
		t.Fatal(err)
	}
	away = true
	n.asPrimary(ctx)
	if !n.IsPrimary() {
		t.Fatal("role given up while the lease is valid")
	}
	n.mu.Lock()
	n.witness.lastOK = time.Now().Add(-granted)
	n.mu.Unlock()
	if n.overdue(0) == "" {
		t.Error("not seen as late")
	}
	if n.asPrimary(ctx); n.IsPrimary() {
		t.Fatal("still primary after the end of the lease")
	}
}

// A handoff made this node primary after the round of decisions read its role:
// the round does not undo it.
func TestHandoffDuringADecision(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	followerOf(n)
	if err := n.becomePrimary(ctx, 2, "test"); err != nil {
		t.Fatal(err)
	}
	if n.asFollower(ctx); !n.IsPrimary() {
		t.Fatalf("role lost: %s", n.Health().Role)
	}
}

// With a ping witness, a primary that wakes up after a long pause gives up the
// role at once if the other node was there before: it may have taken it.
func TestPausedPrimaryWithPingWitness(t *testing.T) {
	n := idleNode(t, nil)
	n.witnessM = "ping"
	if err := n.becomePrimary(context.Background(), 1, "test"); err != nil {
		t.Fatal(err)
	}
	pause := n.isolatedAfter() + time.Second
	seen := func(ago time.Duration) {
		n.mu.Lock()
		n.peers[testPeer].lastOK = time.Now().Add(-ago)
		n.mu.Unlock()
	}
	seen(pause)
	if n.overdue(0) != "" || n.overdue(n.interval()) != "" {
		t.Fatal("role given up without a pause")
	}
	if n.overdue(pause) == "" {
		t.Fatal("role kept after a pause")
	}
	seen(pause + time.Hour) // the other node was already down
	if n.overdue(pause) != "" {
		t.Fatal("role given up although nobody can have taken it")
	}
}

// With a ping witness, a primary whose database does not answer gives up the
// role a fixed time after the last contact, well before the other node takes
// it: whenever its round started.
func TestBusyPrimaryWithPingWitnessCountsFromTheLastContact(t *testing.T) {
	n := idleNode(t, nil)
	n.witnessM = "ping"
	if err := n.becomePrimary(context.Background(), 1, "test"); err != nil {
		t.Fatal(err)
	}
	i := n.interval()
	reason := func(contact, round time.Duration) string {
		n.mu.Lock()
		n.peers[testPeer].lastOK, n.peers[testPeer].lastIn = time.Now().Add(-contact), time.Time{}
		n.mu.Unlock()
		n.setRound(time.Now().Add(-round))
		return n.overdue(0)
	}
	silent := n.deadAfter() + i + i/10
	// The database stopped answering just after a round: the blocked one
	// started two intervals after the last contact.
	if reason(silent, silent-2*i) == "" {
		t.Error("role kept: the other node may take it soon")
	}
	if reason(n.deadAfter(), n.deadAfter()) != "" {
		t.Error("role given up although the other node was just heard")
	}
	if reason(silent, i/2) != "" {
		t.Error("role given up for the usual time of a round, the other node being down")
	}
	if reason(time.Hour, silent) != "" {
		t.Error("role given up although the other node was already down")
	}
	n.setRound(time.Time{}) // between two rounds, or pinging
	if n.overdue(0) != "" {
		t.Error("role given up without a late round")
	}
}

// With a ping witness, the preferred node that hears nothing any more leaves
// the other one the time to step aside before it takes the role.
func TestPreferredNodeWaitsWithPingWitness(t *testing.T) {
	n := idleNode(t, nil)
	n.witnessM = "ping"
	var up switchPing
	up.up.Store(true)
	n.d.Pinger = &up
	n.d.Config.Witness = "ping:192.0.2.1"
	silent := func(ago time.Duration) bool {
		n.mu.Lock()
		n.lastPrimary = time.Now().Add(-ago)
		n.mu.Unlock()
		n.asFollower(context.Background())
		return n.IsPrimary()
	}
	base := max(n.deadAfter(), n.leaseMargin()+n.interval())
	if silent(base + n.interval()) {
		t.Fatal("role taken while the other node may still have it")
	}
	if !silent(base + 2*n.interval()) {
		t.Fatalf("role not taken: %s", n.Health().Role)
	}
}

// With a ping witness, a primary that gave up the role because it was late
// listens to the other node before it takes it again: a ping that answers does
// not tell that the other one is not primary.
func TestLatePrimaryListensBeforeItTakesTheRoleAgain(t *testing.T) {
	n := idleNode(t, nil)
	n.witnessM = "ping"
	n.d.Config.Witness = "ping:192.0.2.1"
	var ping switchPing
	ping.up.Store(true)
	n.d.Pinger = &ping
	ctx := context.Background()
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	n.drop(proto.RoleIsolated) // as watch does
	n.mu.Lock()
	n.lastPrimary = time.Now().Add(-time.Hour)
	n.mu.Unlock()
	if n.asFollower(ctx); n.IsPrimary() {
		t.Fatal("role taken at the first ping")
	}
	n.mu.Lock()
	n.pingBack = time.Now().Add(-n.isolatedAfter())
	n.mu.Unlock()
	if n.asFollower(ctx); !n.IsPrimary() {
		t.Fatalf("role not taken although nobody was heard: %s", n.Health().Role)
	}
}

// Without a container witness, a handoff that arrives after a cut is refused:
// a node took the role since it was sent, or its sender was gone meanwhile.
func TestLateHandoffIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		epoch  uint64
		sender time.Duration // since its last heartbeat
		code   int
	}{
		{"in time", 6, 0, http.StatusOK},
		{"role taken since", 5, 0, http.StatusConflict},
		{"sender back from a cut", 6, time.Hour, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := idleNode(t, nil)
			n.witnessM = "ping"
			followerOf(n)
			_, seq := n.position(ctx)
			n.mu.Lock()
			p := n.peers[testPeer]
			n.epoch, p.status.Epoch = 5, 5
			p.lastOK, p.lastIn = time.Now().Add(-tc.sender), time.Time{}
			id := p.status.NodeID
			n.mu.Unlock()
			body, _ := json.Marshal(proto.Handoff{FromID: id, Epoch: tc.epoch, Seq: seq})
			r := httptest.NewRequest(http.MethodPost, "/cluster/v1/handoff", bytes.NewReader(body))
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: pki.NodePrefix + id}}}}
			if _, code := n.hHandoff(r); code != tc.code || n.IsPrimary() != (code == http.StatusOK) {
				t.Fatalf("code %d, primary %v", code, n.IsPrimary())
			}
		})
	}
}

// With a ping witness, two nodes that see each other without a primary do not
// take the role together: the one that is not first in line waits, but not for
// ever.
func TestPingWitnessOnlyOneTakesTheRole(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, mine, other, otherID string
		wait                       bool
	}{
		{"the other is preferred", "secondary", "primary", "zz", true},
		{"this one is preferred", "primary", "secondary", "00", false},
		{"both preferred, first ID", "primary", "primary", "zz", false},
		{"both preferred, last ID", "primary", "primary", "00", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ping switchPing
			ping.up.Store(true)
			n := idleNode(t, nil)
			n.witnessM, n.d.Pinger = "ping", &ping
			n.d.Config.Witness, n.d.Config.PreferredRole = "ping:192.0.2.1", tc.mine
			n.started = time.Now().Add(-time.Hour)
			_, seq := n.position(ctx)
			n.mu.Lock()
			p := n.peers[testPeer]
			p.lastOK, p.compat = time.Now().Add(time.Hour), compatibility{ok: true, config: true}
			p.status = proto.NodeStatus{NodeID: tc.otherID, Role: proto.RoleIsolated, Preferred: tc.other, Epoch: n.epoch, Seq: seq}
			n.mu.Unlock()
			if n.asFollower(ctx); n.IsPrimary() == tc.wait {
				t.Fatalf("primary: %v", n.IsPrimary())
			}
			if !tc.wait {
				return
			}
			n.mu.Lock()
			n.yieldSince = time.Now().Add(-time.Hour)
			n.mu.Unlock()
			if n.asFollower(ctx); !n.IsPrimary() {
				t.Fatal("never primary although the other node does not take the role")
			}
		})
	}
}
