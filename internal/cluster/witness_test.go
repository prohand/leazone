package cluster

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/witness"
)

// A failover with a witness that only serves the nodes; the primary shows
// that it is protected, and that one with the key of 1.8.0 is not.
func TestFailoverWithAProtectedWitness(t *testing.T) {
	h := newHarness(t)
	keys, err := pki.DeriveKeys(testKey)
	if err != nil {
		t.Fatal(err)
	}
	install, err := keys.WitnessInstallKey()
	if err != nil {
		t.Fatal(err)
	}
	w, err := witness.New(t.TempDir(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := w.Server(install)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.Config, ts.TLS = srv, srv.TLSConfig
	ts.StartTLS()
	t.Cleanup(ts.Close)
	old := h.witness
	h.witness = ts.URL
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	h.start(n1, "primary")
	h.start(n2, "secondary")
	h.waitRole(n1, proto.RolePrimary, 3*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 3*time.Second)
	write(t, n1, "before")
	h.waitSame(n1, n2, 3*time.Second)
	if v := n1.node.Status(context.Background()).Witness; v.Protected == nil || !*v.Protected || v.Version == "" {
		t.Fatalf("witness: %+v", v)
	}
	h.stop(n1)
	h.waitRole(n2, proto.RolePrimary, 5*time.Second)
	h.stop(n2)

	h.witness = old
	n3 := h.add("node3", "primary")
	delete(h.nodes, "node1")
	delete(h.nodes, "node2")
	h.start(n3, "primary")
	h.waitRole(n3, proto.RolePrimary, 5*time.Second)
	if v := n3.node.Status(context.Background()).Witness; v.Protected == nil || *v.Protected {
		t.Fatalf("witness with the key of 1.8.0: %+v", v)
	}
}

// A witness that can no longer write its state (disk full or read-only)
// refuses to extend the lease, but gave the role to nobody else: the primary
// keeps it while the other node is there, as with a witness that does not
// answer. Alone, it gives it up at the end of its lease.
func TestWitnessThatCannotWrite(t *testing.T) {
	h := newHarness(t)
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	h.start(n1, "primary")
	h.start(n2, "secondary")
	defer h.stop(n1)
	h.waitRole(n1, proto.RolePrimary, 10*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 10*time.Second)
	h.waitSame(n1, n2, 10*time.Second)
	epoch := n1.node.Status(context.Background()).Epoch

	moved := h.wdir + ".gone" // every write fails, also for root
	if err := os.Rename(h.wdir, moved); err != nil {
		t.Fatal(err)
	}
	write(t, n1, "unsaved")
	end := time.Now().Add(4 * time.Second) // twice the lease
	refused := false
	for time.Now().Before(end) {
		if !n1.node.IsPrimary() || n2.node.IsPrimary() {
			t.Fatal("the primary lost its role although the other node is there")
		}
		refused = refused || n1.node.Health().WitnessRefusal != ""
		time.Sleep(20 * time.Millisecond)
	}
	v := n1.node.Status(context.Background()).Witness
	if !refused || v.Reachable || !v.Refused || !strings.Contains(v.Error, "écriture impossible") {
		t.Fatalf("the reason is not shown: %+v", v)
	}
	h.waitSame(n1, n2, 10*time.Second)

	// Without the other node, nothing proves any more that it may stay.
	h.stop(n2)
	h.waitRole(n1, proto.RoleIsolated, 15*time.Second)
	// The disk works again: the role comes back by itself.
	if err := os.Rename(moved, h.wdir); err != nil {
		t.Fatal(err)
	}
	h.waitRole(n1, proto.RolePrimary, 15*time.Second)
	v = n1.node.Status(context.Background()).Witness
	if now := n1.node.Status(context.Background()).Epoch; now <= epoch || v.Error != "" || v.Refused {
		t.Fatalf("epoch %d after %d, witness %+v", now, epoch, v)
	}
}

// Only the refusal of a witness that still names this node, with its epoch,
// is not a loss of the role.
func TestWitnessRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		resp   proto.LeaseResponse
		keeps  bool
		reason string
	}{
		"cannot write":  {proto.LeaseResponse{PrimaryID: "id-b", Epoch: 1, Reason: "écriture impossible"}, true, ""},
		"other primary": {proto.LeaseResponse{PrimaryID: "id-a", Epoch: 1}, false, "un autre nœud"},
		"other epoch":   {proto.LeaseResponse{PrimaryID: "id-b", Epoch: 2, Reason: "x"}, false, "ne reconnaît plus"},
		"lost state":    {proto.LeaseResponse{Reason: "x"}, false, "ne reconnaît plus"},
	} {
		n := idleNode(t, nil)
		ctx := context.Background()
		var out bytes.Buffer
		n.d.Log = slog.New(slog.NewTextHandler(&out, nil))
		n.wclient.Transport = rtFunc(func(*http.Request) (*http.Response, error) { return jsonResp(c.resp), nil })
		if err := n.becomePrimary(ctx, 1, "test"); err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		n.witness.lastOK = time.Now().Add(-time.Hour) // the lease has long expired
		p := n.peers[testPeer]
		p.nodeID, p.lastIn, p.compat = "id-a", time.Now(), compatibility{ok: true, config: true}
		p.status = proto.NodeStatus{NodeID: "id-a", Name: "node2", Role: proto.RoleSecondary}
		n.mu.Unlock()
		n.asPrimary(ctx)
		if n.IsPrimary() != c.keeps || !strings.Contains(out.String(), c.reason) {
			t.Errorf("%s: primary %v, log:\n%s", name, n.IsPrimary(), out.String())
		}
	}
}
