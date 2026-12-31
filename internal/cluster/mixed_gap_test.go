package cluster

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/store"
)

// During an update (the other node still has the previous schema) the same
// configuration has another hash: it is not a difference to repair, and the
// configuration is not replaced until both nodes have the same version.
func TestMixedVersionsAreNotAConfigGap(t *testing.T) {
	ctx := context.Background()
	open := func(name string) *store.DB {
		db, err := store.Open(filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.Migrate(ctx, t.TempDir(), quiet); err != nil {
			t.Fatal(err)
		}
		addAdmin(t, db)
		if _, err := db.Exec(`INSERT INTO api_tokens(id, user_id, name, prefix, secret_hash, scope, created_at) VALUES ('t', 'u-admin', 'script', 'p', 'h', 'read', 1)`); err != nil {
			t.Fatal(err)
		}
		return db
	}
	old := open("old.db")
	if err := old.MigrateDown(ctx, store.LatestSchema()-1, t.TempDir(), quiet); err != nil {
		t.Fatal(err)
	}
	ors, err := repl.Open(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	_, oldHash, err := ors.Hashes(ctx)
	if err != nil {
		t.Fatal(err)
	}

	n := idleNode(t, open("new.db"))
	self := n.selfStatus(ctx)
	st := self
	st.NodeID, st.Name, st.Role, st.Schema, st.ConfigHash = "id-a", "dns1", proto.RolePrimary, self.Schema-1, oldHash
	p := n.peers[testPeer]
	n.mu.Lock()
	n.role, n.primaryID = proto.RoleSecondary, "id-a"
	p.lastOK, p.lastIn = time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	p.status, p.compat = st, compare(self, st)
	n.mu.Unlock()
	if !p.compat.ok || p.compat.config {
		t.Fatalf("not a mixed version: %+v", p.compat)
	}

	t.Run("gap", func(t *testing.T) {
		for _, g := range n.Status(ctx).Gaps {
			if g.Kind == "config" {
				t.Errorf("same configuration, other schema, shown as a gap: %s", g.Detail)
			}
		}
	})
	t.Run("resync", func(t *testing.T) {
		asked := make(chan string, 100)
		n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
			asked <- r.URL.Path
			if strings.HasSuffix(r.URL.Path, "/changes") {
				return jsonResp(proto.ChangesResponse{Frozen: true}), nil
			}
			return &http.Response{StatusCode: 500, Body: http.NoBody, Header: http.Header{}}, nil
		})
		if err := n.Resync(ctx); err != nil {
			return // refused: fine too
		}
		c, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		n.follow(c)
		close(asked)
		for a := range asked {
			if strings.HasSuffix(a, "/snapshot") {
				t.Fatal("whole configuration taken from a primary of another version while the configuration is frozen")
			}
		}
	})
}
