package cluster

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/config"
)

type pingSet map[string]bool

func (p pingSet) InUse(_ context.Context, ip netip.Addr) bool { return p[ip.String()] }

// A ping witness with several addresses: the node is connected while at
// least one of them answers.
func TestPingWitnessSeveralAddresses(t *testing.T) {
	if got := WitnessPingAddrs("ping:192.168.1.1,192.168.1.254"); len(got) != 2 {
		t.Fatalf("addresses: %v", got)
	}
	if WitnessPingAddrs("ping:192.168.1.1,nope") != nil || WitnessPingAddrs("https://x") != nil {
		t.Fatal("invalid list accepted")
	}
	n := &Node{d: Deps{Config: &config.Config{Witness: "ping:192.168.1.1,192.168.1.254"}}}
	for _, c := range []struct {
		up   pingSet
		want bool
	}{
		{pingSet{"192.168.1.1": true, "192.168.1.254": true}, true},
		{pingSet{"192.168.1.254": true}, true}, // gateway down: still connected
		{pingSet{}, false},                     // nothing answers: isolated
	} {
		n.d.Pinger = c.up
		if got := n.pingWitness(context.Background()); got != c.want {
			t.Errorf("%v: got %v, want %v", c.up, got, c.want)
		}
	}
}

// switchPing answers for every address, or for none.
type switchPing struct{ up atomic.Bool }

func (p *switchPing) InUse(context.Context, netip.Addr) bool { return p.up.Load() }

// startPing starts both nodes with a ping witness, seen through p1 and p2.
func startPing(h *harness, n1, n2 *testNode, p1, p2 *switchPing) {
	h.witness = "ping:192.0.2.1"
	h.startWith(n1, "primary", func(_ *config.Config, d *Deps) { d.Pinger = p1 })
	h.startWith(n2, "secondary", func(_ *config.Config, d *Deps) { d.Pinger = p2 })
}

// A primary that is cut from everything (the other node and every pinged
// address) steps aside, before the other node takes the role, and follows it
// when the network is back.
func TestPingWitnessIsolatedPrimary(t *testing.T) {
	h := newHarness(t)
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	var p1, p2 switchPing
	p1.up.Store(true)
	p2.up.Store(true)
	startPing(h, n1, n2, &p1, &p2)
	defer func() { h.stop(n1); h.stop(n2) }()
	h.waitRole(n1, proto.RolePrimary, 10*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 10*time.Second)
	h.waitSame(n1, n2, 10*time.Second)
	manual := n2.node.Settings()
	manual.FailbackMode = "manual" // the return is not what is tested here
	n2.node.settings.Store(&manual)

	p1.up.Store(false)
	cut(n1, n2.addr, true)
	cut(n2, n1.addr, true)
	h.waitRole(n1, proto.RoleIsolated, 10*time.Second)
	if n1.node.Writable() == nil {
		t.Fatal("isolated node accepts config writes")
	}
	h.waitRole(n2, proto.RolePrimary, 15*time.Second)

	// The pinged address answers again a little before the other node does.
	p1.up.Store(true)
	time.Sleep(2 * testHeartbeatMs * time.Millisecond)
	cut(n1, n2.addr, false)
	cut(n2, n1.addr, false)
	end := time.Now().Add(15 * time.Second)
	for n1.node.Health().Role != proto.RoleSecondary {
		if n1.node.IsPrimary() {
			t.Fatal("two primaries when the network is back")
		}
		if time.Now().After(end) {
			t.Fatal("node1 does not follow the new primary")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !n2.node.IsPrimary() {
		t.Fatal("node2 lost the role")
	}
}

// The pinged addresses are down, not the network: the nodes see each other.
// The primary stays, and both nodes restarted together elect one.
func TestPingWitnessDownWithBothNodes(t *testing.T) {
	h := newHarness(t)
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	var p1, p2 switchPing
	p1.up.Store(true)
	p2.up.Store(true)
	startPing(h, n1, n2, &p1, &p2)
	h.waitRole(n1, proto.RolePrimary, 10*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 10*time.Second)
	h.waitSame(n1, n2, 10*time.Second)
	p1.up.Store(false)
	p2.up.Store(false)
	for end := time.Now().Add(3 * n1.node.isolatedAfter()); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if !n1.node.IsPrimary() || n2.node.IsPrimary() {
			t.Fatal("the primary gave up its role although the other node is there")
		}
	}
	h.stop(n1)
	h.stop(n2)
	startPing(h, n1, n2, &p1, &p2)
	defer func() { h.stop(n1); h.stop(n2) }()
	h.waitRole(n1, proto.RolePrimary, 15*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 10*time.Second)
}

// When a primary with a ping witness steps aside, round by round.
func TestPingWitnessStepAside(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		before func(*Node)
		rounds int
		keeps  bool
	}{
		"one lost ping":         {rounds: 1, keeps: true},
		"nobody answers":        {rounds: 3},
		"taken by hand so":      {before: func(n *Node) { n.pingSeen = false }, rounds: 5, keeps: true},
		"no other node":         {before: func(n *Node) { n.peers = map[string]*peer{} }, rounds: 5, keeps: true},
		"answered a moment ago": {before: func(n *Node) { n.witness.lastOK = time.Now() }, rounds: 5, keeps: true},
	} {
		n := idleNode(t, nil)
		n.d.Config.Witness, n.witnessM, n.d.Pinger = "ping:192.0.2.1", "ping", &switchPing{}
		if err := n.becomePrimary(ctx, 1, "test"); err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		n.pingSeen, n.witness.lastOK = true, time.Now().Add(-time.Hour)
		if c.before != nil {
			c.before(n)
		}
		n.mu.Unlock()
		for range c.rounds {
			if n.IsPrimary() {
				n.asPrimary(ctx)
			}
		}
		if n.IsPrimary() != c.keeps {
			t.Errorf("%s: primary %v", name, n.IsPrimary())
		}
	}
}

// A node cut from the network right after it took the role, before its first
// ping as primary, steps aside like any other.
func TestPingWitnessCutRightAfterTheElection(t *testing.T) {
	n := idleNode(t, nil)
	n.witnessM = "ping"
	n.d.Config.Witness = "ping:192.0.2.1"
	var ping switchPing
	ping.up.Store(true)
	n.d.Pinger = &ping
	ctx := context.Background()
	n.mu.Lock()
	n.lastPrimary = time.Now().Add(-time.Hour)
	n.mu.Unlock()
	if n.asFollower(ctx); !n.IsPrimary() {
		t.Fatalf("role not taken: %s", n.Health().Role)
	}
	ping.up.Store(false)
	n.mu.Lock()
	n.witness.lastOK = time.Now().Add(-n.isolatedAfter())
	n.mu.Unlock()
	for range 3 {
		n.asPrimary(ctx)
	}
	if n.IsPrimary() {
		t.Fatal("still primary although nobody answers")
	}
}
