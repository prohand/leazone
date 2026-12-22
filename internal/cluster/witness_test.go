package cluster

import (
	"context"
	"net/http/httptest"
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
