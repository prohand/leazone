package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/netif"
)

// node6 is an idle node with a DHCPv6 engine whose peer is alive.
func node6(t *testing.T) *Node {
	t.Helper()
	n := idleNode(t, nil)
	e, err := dhcp6.NewEngine(context.Background(), n.d.DB, quiet)
	if err != nil {
		t.Fatal(err)
	}
	e.NodeID = "id-b"
	n.d.DHCP6 = e
	p := n.peers[testPeer]
	n.mu.Lock()
	p.lastIn, p.compat = time.Now().Add(time.Hour), compatibility{ok: true}
	n.mu.Unlock()
	return n
}

func addScope6(t *testing.T, n *Node) *dhcp6.Scope {
	t.Helper()
	ctx := context.Background()
	st := &dhcp6.ConfStore{DB: n.d.DB}
	sc, err := st.SaveScope(ctx, "", dhcp6.ScopeInput{Name: "s6", Network: "fd00::/64", RangeStart: "fd00::100", RangeEnd: "fd00::1ff", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	n.d.DHCP6.SetConfig(ctx, []*dhcp6.Scope{sc}, nil)
	n.d.DHCP6.SetInterfaces([]netif.Interface{{Name: "lan0", Index: 7, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("fd00::1/64")}}}})
	return sc
}

func update6(scope, ip string) proto.LeaseUpdate6 {
	return proto.LeaseUpdate6{ScopeID: scope, IP: ip, DUID: "00:04:01", IAID: "00:00:00:01", State: "bound", Starts: time.Now(),
		Ends: time.Now().Add(time.Hour), HLC: 5, Owner: "id-a"}
}

// newLease makes a client get an address from the engine of n.
func newLease(t *testing.T, n *Node) {
	t.Helper()
	m, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatal(err)
	}
	m.MessageType = dhcpv6.MessageTypeRequest
	server := dhcp6.NodeDUID("id-b")
	m.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDOpaque{Type: 9, Data: []byte{1, 2, 3, 4}}))
	m.AddOption(dhcpv6.OptServerID(server))
	m.AddOption(&dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 2}})
	req, ok := dhcp6.NewRequest(m, 7, netip.MustParseAddr("fe80::9"))
	if !ok {
		t.Fatal("request refused")
	}
	if res := n.d.DHCP6.Handle(context.Background(), req, server, dhcp6.Info{}); res.Reply == nil {
		t.Fatal("no answer")
	}
}

// Leases of a scope unknown here are not lost: the exchange is done again,
// and a pushed one is refused.
func TestLeases6WaitForScopes(t *testing.T) {
	n := node6(t)
	id := "new"
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/leases6") {
			return jsonResp([]proto.LeaseUpdate6{update6(id, "fd00::123"), update6(id, "10.0.0.1"), update6(id, "x")}), nil
		}
		return jsonResp([]proto.StateRow{}), nil
	})
	push := func() int {
		body, _ := json.Marshal([]proto.LeaseUpdate6{update6(id, "fd00::124")})
		_, code := n.hLeases6(httptest.NewRequest(http.MethodPost, "/cluster/v1/leases6", bytes.NewReader(body)))
		return code
	}
	p := n.peers[testPeer]
	if err := n.fullExchange(context.Background(), p); !errors.Is(err, errUnknownScopes) {
		t.Fatalf("exchange done although the scope is unknown here: %v", err)
	}
	if code := push(); code != http.StatusConflict {
		t.Fatalf("lease of an unknown scope: %d", code)
	}
	id = addScope6(t, n).ID
	if err := n.fullExchange(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if code := push(); code != http.StatusOK {
		t.Fatalf("code %d", code)
	}
	if l := n.d.DHCP6.Leases(); len(l) != 2 {
		t.Fatalf("leases %+v", l)
	}
	out, _ := n.hAllLeases6(httptest.NewRequest(http.MethodGet, "/cluster/v1/leases6", nil))
	if got := out.([]proto.LeaseUpdate6); len(got) != 2 || got[0].Owner != "id-a" || got[0].HLC != 5 {
		t.Fatalf("leases sent %+v", got)
	}
}

// A new lease is sent before the client gets its answer. A failed shipment
// is kept, and a peer of an older version does not block anything.
func TestShipLeases6(t *testing.T) {
	n := node6(t)
	addScope6(t, n)
	var got []proto.LeaseUpdate6
	code := http.StatusOK
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(r.URL.Path, "/leases6") {
			return jsonResp([]proto.LeaseUpdate{}), nil
		}
		if code != http.StatusOK {
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("no")), Header: http.Header{}}, nil
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		return jsonResp(map[string]bool{"ok": true}), nil
	})
	ctx := context.Background()
	code = http.StatusInternalServerError
	newLease(t, n)
	if n.syncLeases6Now(ctx) {
		t.Fatal("refused shipment reported as done")
	}
	code = http.StatusOK
	if !n.syncLeases6Now(ctx) || len(got) != 1 || got[0].DUID != "00:09:01:02:03:04" || got[0].Owner != "id-b" {
		t.Fatalf("sent %+v", got)
	}
	code = http.StatusNotFound
	newLease(t, n)
	if !n.syncLeases6Now(ctx) {
		t.Fatal("peer without DHCPv6 leases blocks the answers")
	}
	if _, err := n.pullLeases6(ctx, n.peers[testPeer]); err != nil {
		t.Fatalf("exchange with an older peer: %v", err)
	}
	// Nobody to tell: not confirmed.
	n.mu.Lock()
	n.peers[testPeer].lastIn = time.Time{}
	n.mu.Unlock()
	if n.syncLeases6Now(ctx) {
		t.Fatal("confirmed without a peer")
	}
}
