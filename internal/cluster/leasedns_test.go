package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
)

// slowDNS holds the DNS registration until free is closed.
type slowDNS struct {
	free chan struct{}
	done chan error // state of the context of each call
}

func newSlowDNS() *slowDNS { return &slowDNS{free: make(chan struct{}), done: make(chan error, 10)} }

func (s *slowDNS) call(ctx context.Context) {
	<-s.free
	s.done <- ctx.Err()
}

type slowDNS6 struct{ *slowDNS }

func (s *slowDNS) Bound(ctx context.Context, _ *dhcpconf.Scope, _ dhcpsrv.Lease) string {
	s.call(ctx)
	return "pc.lan."
}
func (s *slowDNS) Ended(ctx context.Context, _ *dhcpconf.Scope, _ dhcpsrv.Lease) { s.call(ctx) }
func (s slowDNS6) Bound(ctx context.Context, _ *dhcp6.Scope, _ dhcp6.Lease) string {
	s.call(ctx)
	return "pc.lan."
}
func (s slowDNS6) Ended(ctx context.Context, _ *dhcp6.Scope, _ dhcp6.Lease) { s.call(ctx) }

// The answer to a peer that sends leases does not wait for the DNS (the peer
// holds a DHCPACK, 500 ms at most), and a peer that gave up does not cancel
// the registration: the lease is known, it is not done again.
func TestPushedLeasesDNSAfterAnswer(t *testing.T) {
	n := node6(t)
	addScope(t, n, "s4")
	id6 := addScope6(t, n).ID
	h, h6 := newSlowDNS(), newSlowDNS()
	n.d.DHCP.Hooks, n.d.DHCP6.Hooks = h, slowDNS6{h6}
	push := func(v any, handle func(*http.Request) (any, int)) {
		t.Helper()
		body, _ := json.Marshal(v)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel() // the end of the request
		code := make(chan int, 1)
		go func() {
			_, c := handle(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)).WithContext(ctx))
			code <- c
		}()
		select {
		case c := <-code:
			if c != http.StatusOK {
				t.Fatalf("code %d", c)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the answer waits for the DNS")
		}
	}
	push([]proto.LeaseUpdate{{ScopeID: "s4", IP: "10.0.0.150", MAC: "aa:bb:cc:dd:ee:ff", State: "bound", Starts: time.Now(),
		Ends: time.Now().Add(time.Hour), HLC: 5, Owner: "id-a"}}, n.hLeases)
	push([]proto.LeaseUpdate6{update6(id6, "fd00::123")}, n.hLeases6)
	close(h.free)
	close(h6.free)
	n.d.DHCP.WaitHooks(context.Background())
	n.d.DHCP6.WaitHooks(context.Background())
	for _, x := range []*slowDNS{h, h6} {
		if len(x.done) != 1 {
			t.Fatalf("%d registrations", len(x.done))
		}
		if err := <-x.done; err != nil {
			t.Fatalf("registration cancelled with the request: %v", err)
		}
	}
	if l := n.d.DHCP.Leases(); len(l) != 1 || l[0].DNSName != "pc.lan." {
		t.Fatalf("leases %+v", l)
	}
}

// The DHCPACK path knows whether the peer has the leases.
func TestSyncLeasesNowConfirmed(t *testing.T) {
	n := idleNode(t, nil)
	addScope(t, n, "s")
	p := n.peers[testPeer]
	n.mu.Lock()
	p.lastIn, p.compat = time.Now().Add(time.Hour), compatibility{ok: true}
	n.mu.Unlock()
	ok := true
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		if !ok && strings.HasSuffix(r.URL.Path, "/leases") {
			return nil, context.DeadlineExceeded
		}
		return jsonResp(map[string]bool{"ok": true}), nil
	})
	ctx := context.Background()
	add := func() {
		n.d.DHCP.Requeue([]dhcpsrv.Lease{{ScopeID: "s", MAC: "aa"}})
	}
	add()
	if !n.syncLeasesNow(ctx) || !n.syncLeasesNow(ctx) {
		t.Fatal("not confirmed by a peer that answered")
	}
	add()
	ok = false
	if n.syncLeasesNow(ctx) {
		t.Fatal("confirmed by a peer that did not answer")
	}
	ok = true
	n.mu.Lock()
	p.lastIn = time.Time{}
	n.mu.Unlock()
	if n.syncLeasesNow(ctx) {
		t.Fatal("confirmed without a peer")
	}
	if len(n.d.DHCP.TakeOutbox()) != 1 {
		t.Fatal("unconfirmed lease not kept")
	}
}
