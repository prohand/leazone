package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/secrets"
)

// A node that lists its own address in its peers (the same .env on both
// nodes) must not take its own answers for a live peer: cut from the other
// node and from the witness, it gives up its role like any other.
func TestOwnAddressIsNotAPeer(t *testing.T) {
	for name, own := range map[string]func(addr string) string{
		"same spelling": func(addr string) string { return "https://" + addr },
		"another name":  func(addr string) string { return "https://" + strings.Replace(addr, "127.0.0.1", "localhost", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
			for _, n := range []struct {
				tn   *testNode
				role string
				want proto.Role
			}{{n1, "primary", proto.RolePrimary}, {n2, "secondary", proto.RoleSecondary}} {
				h.startWith(n.tn, n.role, func(c *config.Config, _ *Deps) { c.Peers = append(c.Peers, own(n.tn.addr)) })
				defer h.stop(n.tn)
				h.waitRole(n.tn, n.want, 10*time.Second)
			}
			h.waitSame(n1, n2, 10*time.Second)
			cut(n1, n2.addr, true)
			cut(n2, n1.addr, true)
			cut(n1, h.witnessHost(), true)
			h.waitRole(n1, proto.RoleIsolated, 10*time.Second)
			h.waitRole(n2, proto.RolePrimary, 15*time.Second)
			if primaries(n1, n2) != 1 {
				t.Fatal("two primaries")
			}
		})
	}
}

// A preferred primary whose only listed peer is itself, without a witness,
// started as primary: it still does.
func TestOwnAddressAsOnlyPeer(t *testing.T) {
	h := newHarness(t)
	n1 := h.add("node1", "primary")
	h.startWith(n1, "primary", func(c *config.Config, _ *Deps) { c.Peers, c.Witness = []string{c.ClusterAddr}, "" })
	defer h.stop(n1)
	h.waitRole(n1, proto.RolePrimary, 10*time.Second)
}

// followerOf makes n a secondary of testPeer, primary in epoch 1.
func followerOf(n *Node) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.peers[testPeer]
	p.nodeID, p.lastIn, p.compat = "id-a", time.Now(), compatibility{ok: true, config: true}
	p.status = proto.NodeStatus{NodeID: "id-a", Name: "node2", Role: proto.RolePrimary, Epoch: 1}
	n.role, n.epoch, n.primaryID = proto.RoleSecondary, 1, "id-a"
}

// The primary dies while this node downloads a snapshot from it: the
// failover does not wait for the download, and what was downloaded is not
// applied, whether this node is still primary at the end or no longer.
func TestFailoverDuringSnapshot(t *testing.T) {
	for _, back := range []bool{false, true} {
		n := idleNode(t, nil)
		ctx := context.Background()
		snap, _ := n.d.Repl.Snapshot(ctx)
		snap.Epoch, snap.Seq = 1, 50
		key, _ := secrets.NewBox(n.keys.Load().active.kek)
		snap.DEK = key.Seal(n.d.Box.Key(), "cluster-dek")
		asked, answer := make(chan struct{}), make(chan struct{})
		n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
			if !strings.HasSuffix(r.URL.Path, "/snapshot") {
				return nil, errors.New("test: unexpected " + r.URL.Path)
			}
			close(asked)
			<-answer
			return jsonResp(snap), nil
		})
		followerOf(n)
		pulled := make(chan error, 1)
		go func() { pulled <- n.pull(ctx, pullTarget{addr: testPeer}, true) }()
		<-asked
		promoted := make(chan error, 1)
		go func() { promoted <- n.becomePrimary(ctx, 2, "test") }()
		select {
		case err := <-promoted:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			close(answer)
			t.Fatal("failover blocked by the download")
		}
		if back { // the former primary came back and took the role again
			n.becomeSecondary(ctx, "test")
			followerOf(n)
			n.mu.Lock()
			n.epoch = 3
			n.mu.Unlock()
		}
		close(answer)
		if err := <-pulled; err != nil {
			t.Fatal(err)
		}
		if base, _ := n.d.DB.Meta(ctx, "repl_base_seq"); base != "" {
			t.Fatalf("snapshot applied after the promotion (secondary again: %v)", back)
		}
		if eps, _ := n.d.Repl.Epochs(ctx); len(eps) != 1 {
			t.Fatalf("epochs: %+v", eps)
		}
	}
}

// The witness lease counts from the time it was asked, for an election and
// for a manual promotion: a first renewal that fails does not cost the role.
func TestLeaseTimeRecorded(t *testing.T) {
	for name, promote := range map[string]func(*Node){
		"election": func(n *Node) { n.asFollower(context.Background()) },
		"manual": func(n *Node) {
			if err := n.Promote(context.Background()); err != nil {
				t.Error(err)
			}
		},
	} {
		n := idleNode(t, nil)
		var asked time.Time
		n.wclient.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
			if !strings.HasSuffix(r.URL.Path, "/acquire") {
				return nil, errors.New("test: no witness")
			}
			asked = time.Now()
			time.Sleep(100 * time.Millisecond)
			return jsonResp(proto.LeaseResponse{Granted: true, Epoch: 1, PrimaryID: "id-b"}), nil
		})
		n.mu.Lock()
		n.lastPrimary = time.Now().Add(-time.Minute)
		n.mu.Unlock()
		promote(n)
		n.mu.Lock()
		at := n.witness.lastOK
		n.mu.Unlock()
		if at.IsZero() || at.After(asked) {
			t.Errorf("%s: lease counted from %v, asked at %v", name, at, asked)
		}
		n.asPrimary(context.Background())
		if !n.IsPrimary() {
			t.Errorf("%s: role lost at the first late renewal", name)
		}
	}
}

// An automatic failback to a node that stopped pulling gives up before the
// end of the witness lease, which is not renewed meanwhile.
func TestFailbackWithinLease(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	n.d.Config.PreferredRole = "secondary"
	st := DefaultSettings()
	st.HeartbeatMs, st.FailbackMode, st.FailbackDelaySec = 1000, "auto", 0
	n.settings.Store(&st)
	n.wclient.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
		return jsonResp(proto.LeaseResponse{Granted: true, Epoch: 1, PrimaryID: "id-b"}), nil
	})
	n.client.Transport = rtFunc(func(*http.Request) (*http.Response, error) { // it reaches the witness
		return jsonResp(proto.WitnessCheck{OK: true}), nil
	})
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	_, seq := n.position(ctx)
	_, hash, _ := n.d.Repl.Hashes(ctx)
	n.mu.Lock()
	p := n.peers[testPeer]
	p.nodeID, p.lastIn, p.compat = "id-a", time.Now(), compatibility{ok: true, config: true}
	p.status = proto.NodeStatus{NodeID: "id-a", Name: "node2", Role: proto.RoleSecondary, Preferred: "primary", Seq: seq, ConfigHash: hash}
	n.mu.Unlock()
	start := time.Now()
	n.asPrimary(ctx)
	if d := time.Since(start); d < 500*time.Millisecond || d > n.leaseDur()-n.interval() {
		t.Fatalf("decision round of %v with a lease of %v", d, n.leaseDur())
	}
	if err := n.Writable(); err != nil || !n.IsPrimary() {
		t.Fatalf("not a primary as before: %v", err)
	}
}

// The DHCP servers read the synchronization hooks without a lock: they are
// set by New, before the servers start.
func TestLeaseHooksSetBeforeStart(t *testing.T) {
	d := node6(t).d
	d.DHCP.Sync, d.DHCP6.Sync = nil, nil
	if _, err := New(d); err != nil {
		t.Fatal(err)
	}
	if d.DHCP.Sync == nil || d.DHCP6.Sync == nil {
		t.Fatal("hooks not set")
	}
}

// AfterState returns once the peer has the rows written before, and does not
// wait for a peer that is down.
func TestAfterStateWaitsForPeer(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	write := func(id string) {
		t.Helper()
		if _, err := n.d.DB.Exec(`INSERT INTO tsig_used(id, expires_at) VALUES (?, 1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	wait := func() time.Duration {
		start := time.Now()
		n.AfterState(ctx)
		return time.Since(start)
	}
	write("a")
	if d := wait(); d > 500*time.Millisecond {
		t.Errorf("waited %v for a peer that is down", d)
	}
	followerOf(n)
	if d := wait(); d < time.Second {
		t.Errorf("waited %v for a peer that gets nothing", d)
	}
	n.client.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	followerOf(n)
	write("b")
	go func() { time.Sleep(100 * time.Millisecond); n.shipState(ctx) }()
	if d := wait(); d > 900*time.Millisecond || d < 100*time.Millisecond {
		t.Errorf("waited %v", d)
	}
	if _, rows, _ := n.d.Repl.Outbox(ctx, 10); len(rows) != 0 {
		t.Errorf("left: %v", rows)
	}
}

// State that the peer refuses is reported, once in a while.
func TestShipStateErrorLogged(t *testing.T) {
	n := idleNode(t, nil)
	var out bytes.Buffer
	n.d.Log = slog.New(slog.NewTextHandler(&out, nil))
	n.client.Transport = rtFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("refused (test)") })
	followerOf(n)
	if _, err := n.d.DB.Exec(`INSERT INTO login_guard(key, failures, locked_until, updated_at) VALUES ('ip:1', 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		n.shipState(context.Background())
	}
	if got := strings.Count(out.String(), "refused (test)"); got != 1 {
		t.Fatalf("%d messages:\n%s", got, out.String())
	}
	if _, rows, _ := n.d.Repl.Outbox(context.Background(), 10); len(rows) != 1 {
		t.Fatal("row not kept for the next try")
	}
}

// A configuration that changes often (dynamic DNS updates, serials of the
// zones) leaves the last heartbeat of the original primary a little behind:
// it still gets its role back. One that no longer follows does not.
func TestFailbackWithFrequentChanges(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	n.d.Config.PreferredRole = "secondary"
	st := DefaultSettings()
	st.FailbackMode, st.FailbackDelaySec = "auto", 60
	n.settings.Store(&st)
	asked := 0
	n.wclient.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
		asked++
		return jsonResp(proto.LeaseResponse{Granted: true, Epoch: 2, PrimaryID: "id-a"}), nil
	})
	n.client.Transport = rtFunc(func(*http.Request) (*http.Response, error) { return jsonResp(map[string]bool{"ok": true}), nil })
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	p := n.peers[testPeer]
	// round adds a change, then checks with a peer that had seen seq-behind in
	// its last heartbeat and confirmed seq-unacked since.
	round := func(change bool, behind, unacked uint64) time.Time {
		t.Helper()
		if change {
			if err := n.d.DB.PutSetting(ctx, "test", time.Now().UnixNano()); err != nil {
				t.Fatal(err)
			}
		}
		_, seq := n.position(ctx)
		_, hash, _ := n.d.Repl.Hashes(ctx)
		if behind > 0 {
			hash = "older"
		}
		n.mu.Lock()
		p.nodeID, p.lastIn, p.compat = "id-a", time.Now(), compatibility{ok: true, config: true}
		p.status = proto.NodeStatus{NodeID: "id-a", Name: "node1", Role: proto.RoleSecondary, Preferred: "primary", Seq: seq - behind, ConfigHash: hash}
		p.acked = seq - unacked
		n.mu.Unlock()
		n.maybeFailback(ctx, seq)
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.inSyncSince
	}
	age := func(f *time.Time, d time.Duration) {
		n.mu.Lock()
		*f = time.Now().Add(-d)
		n.mu.Unlock()
	}
	since := round(true, 0, 0)
	if since.IsZero() {
		t.Fatal("not seen in sync")
	}
	for range 5 { // a change at each round, however long it lasts
		age(&n.lagSince, 5*time.Second)
		if got := round(true, 1, 1); !got.Equal(since) {
			t.Fatal("the delay starts again at each change")
		}
	}
	// It no longer follows.
	age(&n.lagSince, time.Minute)
	if got := round(true, 3, 3); !got.IsZero() {
		t.Fatal("a node that no longer follows still counts as in sync")
	}
	// Same position, another content: not in sync either.
	since = round(false, 0, 0)
	n.mu.Lock()
	p.status.ConfigHash = "other"
	n.mu.Unlock()
	age(&n.lagSince, time.Minute)
	_, seq := n.position(ctx)
	n.maybeFailback(ctx, seq)
	if n.mu.Lock(); since.IsZero() || !n.inSyncSince.IsZero() {
		t.Fatal("another content counts as in sync")
	}
	n.mu.Unlock()
	// The delay is over: the role goes back once the last change is there.
	round(false, 0, 0)
	age(&n.inSyncSince, 2*time.Minute)
	round(true, 1, 1)
	if asked != 0 || !n.IsPrimary() {
		t.Fatal("handoff started to a node that lacks the last change")
	}
	round(true, 1, 0)
	if asked != 1 || n.IsPrimary() {
		t.Fatal("role not handed back")
	}
}
