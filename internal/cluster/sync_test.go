package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dhcpconf"
)

// rtFunc is a fake transport for the requests of a node to its peer.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}}
}

func addScope(t *testing.T, n *Node, id string) {
	t.Helper()
	if _, err := n.d.DB.Exec(`INSERT INTO dhcp_scopes(id, name, network, range_start, range_end, lease_time, created_at, updated_at)
		VALUES (?, ?, '10.0.0.0/24', '10.0.0.100', '10.0.0.200', 3600, 1, 1)`, id, id); err != nil {
		t.Fatal(err)
	}
	n.d.DHCP.SetConfig([]*dhcpconf.Scope{{ID: id, Name: id, Enabled: true, Network: "10.0.0.0/24",
		RangeStart: "10.0.0.100", RangeEnd: "10.0.0.200", LeaseTime: 3600}}, nil)
}

// The full exchange is not done while the peer has leases of a scope that
// is not loaded here yet (configuration behind): they would be dropped.
func TestFullExchangeWaitsForScopes(t *testing.T) {
	n := idleNode(t, nil)
	lease := proto.LeaseUpdate{ScopeID: "new", IP: "10.0.0.150", MAC: "aa:bb:cc:dd:ee:ff", State: "bound",
		Starts: time.Now(), Ends: time.Now().Add(time.Hour), HLC: 5, Owner: "id-a"}
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/leases") {
			return jsonResp([]proto.LeaseUpdate{lease}), nil
		}
		return jsonResp([]proto.StateRow{}), nil
	})
	p := n.peers[testPeer]
	if err := n.fullExchange(context.Background(), p); !errors.Is(err, errUnknownScopes) {
		t.Fatalf("exchange done although the scope is unknown here: %v", err)
	}
	addScope(t, n, "new")
	if err := n.fullExchange(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if len(n.d.DHCP.Leases()) != 1 {
		t.Fatal("lease of the new scope not applied")
	}
}

// A lease pushed for a scope unknown here is refused (the sender keeps it).
func TestPushedLeaseOfUnknownScopeRefused(t *testing.T) {
	n := idleNode(t, nil)
	body, _ := json.Marshal([]proto.LeaseUpdate{{ScopeID: "new", IP: "10.0.0.150", MAC: "aa", State: "bound",
		Starts: time.Now(), Ends: time.Now().Add(time.Hour), HLC: 5, Owner: "id-a"}})
	post := func() int {
		_, code := n.hLeases(httptest.NewRequest(http.MethodPost, "/cluster/v1/leases", bytes.NewReader(body)))
		return code
	}
	if code := post(); code == http.StatusOK {
		t.Fatal("lease of an unknown scope acknowledged (lost)")
	}
	addScope(t, n, "new")
	if code := post(); code != http.StatusOK {
		t.Fatalf("code %d", code)
	}
	if len(n.d.DHCP.Leases()) != 1 {
		t.Fatal("lease not applied")
	}
}

// With mixed versions (config frozen) the follower asks the primary once
// per heartbeat interval, not in a tight loop, and is not shown as synced.
func TestFrozenFollowerPaces(t *testing.T) {
	n := idleNode(t, nil)
	var mu sync.Mutex
	calls := 0
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return jsonResp(proto.ChangesResponse{Frozen: true}), nil
	})
	p := n.peers[testPeer]
	n.mu.Lock()
	n.role, n.primaryID = proto.RoleSecondary, "id-a"
	p.lastIn, p.compat = time.Now().Add(time.Hour), compatibility{ok: true, message: "mise à jour en cours"}
	p.status = proto.NodeStatus{NodeID: "id-a", Role: proto.RolePrimary}
	n.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	n.follow(ctx)
	mu.Lock()
	got := calls
	mu.Unlock()
	if got > 3 {
		t.Fatalf("%d requests in 1.5 s with a 1 s heartbeat", got)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.lastApplied.IsZero() {
		t.Fatal("frozen follower marked as synchronized")
	}
	if n.frozen == "" {
		t.Fatal("frozen state not shown")
	}
}

// The DHCPACK path waits 500 ms at most, even while the background
// shipment holds the outbox for a slow peer.
func TestSyncLeasesNowBounded(t *testing.T) {
	n := idleNode(t, nil)
	n.shipSem <- struct{}{} // a 3 s shipment in progress
	defer func() { <-n.shipSem }()
	start := time.Now()
	n.syncLeasesNow(context.Background())
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Fatalf("DHCPACK delayed %v", d)
	}
}
