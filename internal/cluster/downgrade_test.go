package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
)

// The secondary goes back to an older version ("leazone migrate down", see the
// README) then is updated again: what the older schema could not hold is gone
// from its database. It must take the configuration of the primary again, not
// believe it is up to date.
func TestDowngradedNodeTakesTheConfigurationAgain(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	n1, n2 := h.add("node1", "primary"), h.add("node2", "secondary")
	h.start(n1, "primary")
	h.start(n2, "secondary")
	h.waitRole(n1, proto.RolePrimary, 3*time.Second)
	h.waitRole(n2, proto.RoleSecondary, 3*time.Second)
	if _, err := n1.db.Exec(`INSERT INTO dns_views(id, name, networks, created_at, updated_at) VALUES ('v', 'invites', '["10.0.9.0/24"]', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	n1.node.AfterWrite(ctx)
	h.waitSame(n1, n2, 3*time.Second)

	h.stop(n2)
	n2.dek = n1.node.d.Box.Key()                                           // as saved in its database when it joined
	if err := n2.db.MigrateDown(ctx, 12, t.TempDir(), quiet); err != nil { // before dns_views
		t.Fatal(err)
	}
	if err := n2.db.Migrate(ctx, t.TempDir(), quiet); err != nil {
		t.Fatal(err)
	}
	h.start(n2, "secondary")
	h.waitRole(n2, proto.RoleSecondary, 3*time.Second)
	time.Sleep(3 * time.Second) // 15 heartbeats
	write(t, n1, "later")
	for end := time.Now().Add(3 * time.Second); !hasVLAN(n2, "later") && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	if !hasVLAN(n2, "later") {
		t.Fatal("node2 does not follow")
	}
	views := func(tn *testNode) (k int) {
		_ = tn.db.QueryRow(`SELECT COUNT(*) FROM dns_views`).Scan(&k)
		return k
	}
	if views(n2) != 1 {
		t.Errorf("DNS view missing on the secondary, which follows the primary as if it had everything")
	}
	h.stop(n1)
	h.waitRole(n2, proto.RolePrimary, 6*time.Second)
	if views(n2) != 1 {
		t.Errorf("node2 became primary without the DNS view of the cluster")
	}
}
