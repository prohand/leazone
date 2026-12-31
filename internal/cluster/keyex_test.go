package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/keyex"
)

// The nodes and the witness agree on post-quantum keys, and the Cluster page
// says so on both sides.
func TestLinksArePostQuantum(t *testing.T) {
	h := newHarness(t)
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	h.start(n1, "primary")
	h.start(n2, "secondary")
	h.waitRole(n1, proto.RolePrimary, 3*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 3*time.Second)
	for _, tn := range []*testNode{n1, n2} {
		for _, v := range tn.node.Status(context.Background()).Nodes {
			if v.Self && v.KeyExchange != nil {
				t.Fatalf("%s: a key exchange with itself", tn.name)
			}
			if !v.Self && (v.KeyExchange == nil || !v.KeyExchange.PostQuantum) {
				t.Fatalf("%s -> %s: %+v", tn.name, v.Name, v.KeyExchange)
			}
		}
	}
	if k := n1.node.Status(context.Background()).Witness.KeyExchange; k == nil || !k.PostQuantum {
		t.Fatalf("witness: %+v", k)
	}
}

// Each node dials the other: one classic direction is enough to say so.
func TestWeakerDirectionShown(t *testing.T) {
	pq, old := &keyex.Info{Name: "X25519MLKEM768", PostQuantum: true}, &keyex.Info{Name: "X25519"}
	for _, c := range []struct{ out, in, want *keyex.Info }{
		{nil, nil, nil}, {pq, nil, pq}, {nil, pq, pq}, {pq, pq, pq}, {old, pq, old}, {pq, old, old}, {old, nil, old},
	} {
		if got := (&peer{keyexOut: c.out, keyexIn: c.in}).keyex(); got != c.want {
			t.Errorf("out %v, in %v: %v", c.out, c.in, got)
		}
	}
}
