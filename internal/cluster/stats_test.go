package cluster

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/stats"
)

// Each node serves its hourly statistics to its peers (cluster-wide view).
func TestPeerStats(t *testing.T) {
	h := newHarness(t)
	n1 := h.add("n1", "primary")
	n2 := h.add("n2", "secondary")
	h.start(n1, "primary")
	h.startWith(n2, "secondary", func(_ *config.Config, d *Deps) {
		d.StatsHours = func(_ context.Context, from, to int64) ([]stats.Hour, error) {
			return []stats.Hour{{Start: from, Queries: 42}}, nil
		}
	})
	h.waitRole(n1, proto.RolePrimary, 10*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := n1.node.PeerStats(context.Background(), 3600, 7200)
		if len(got) == 1 && got[0].Err == "" {
			if got[0].Name != "n2" || got[0].ID != "id-n2" || len(got[0].Hours) != 1 || got[0].Hours[0].Queries != 42 || got[0].Hours[0].Start != 3600 {
				t.Fatalf("peer stats %+v", got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer stats not read: %+v", got)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// A node without statistics answers an empty list; a peer that is down
	// is reported, not fatal.
	// n2 may not have heard from n1 yet (n1 reached n2 first): wait for it.
	deadline = time.Now().Add(10 * time.Second)
	for {
		got := n2.node.PeerStats(context.Background(), 3600, 7200)
		if len(got) == 1 && got[0].Err == "" {
			if len(got[0].Hours) != 0 {
				t.Fatalf("n1 seen from n2: %+v", got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("n1 seen from n2: %+v", got)
		}
		time.Sleep(100 * time.Millisecond)
	}
	h.stop(n2)
	deadline = time.Now().Add(10 * time.Second)
	for {
		got := n1.node.PeerStats(context.Background(), 3600, 7200)
		if len(got) == 1 && got[0].Err != "" {
			if !strings.Contains(got[0].Err, "injoignable") && !strings.Contains(got[0].Err, "non lues") {
				t.Fatalf("error %q", got[0].Err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("down peer not reported: %+v", got)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
