package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dhcp6"
)

// The DHCPv6 leases are exchanged like the DHCPv4 ones (see sync.go), with
// messages of their own: a node of an older version does not know them.

func toUpdate6(l dhcp6.Lease) proto.LeaseUpdate6 {
	return proto.LeaseUpdate6{ScopeID: l.ScopeID, IP: l.IP.String(), DUID: l.DUID, IAID: l.IAID, MAC: l.MAC, Hostname: l.Hostname,
		State: l.State, Starts: l.Starts, Ends: l.Ends, Relay: l.Relay, Owner: l.Owner, HLC: l.HLC,
		Named: named(l.DNSName)}
}

func fromUpdate6(u proto.LeaseUpdate6) (dhcp6.Lease, bool) {
	ip, err := netip.ParseAddr(u.IP)
	if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
		return dhcp6.Lease{}, false
	}
	return dhcp6.Lease{ScopeID: u.ScopeID, IP: ip, DUID: u.DUID, IAID: u.IAID, MAC: u.MAC, Hostname: u.Hostname, State: u.State,
		Starts: u.Starts, Ends: u.Ends, Relay: u.Relay, Owner: u.Owner, HLC: u.HLC, Named: u.Named}, true
}

// applyLeases6 merges leases of a peer and returns the scopes unknown here.
func (n *Node) applyLeases6(ctx context.Context, ups []proto.LeaseUpdate6) []string {
	list := make([]dhcp6.Lease, 0, len(ups))
	for _, u := range ups {
		if l, ok := fromUpdate6(u); ok {
			list = append(list, l)
		}
	}
	list, unknown := n.knownScopes6(list)
	n.d.DHCP6.MergeRemote(ctx, list) // the peer does not wait for our DNS
	return unknown
}

func (n *Node) knownScopes6(list []dhcp6.Lease) ([]dhcp6.Lease, []string) {
	known := list[:0:0]
	seen := map[string]bool{}
	var unknown []string
	for _, l := range list {
		if n.d.DHCP6.Scope(l.ScopeID) != nil {
			known = append(known, l)
		} else if !seen[l.ScopeID] {
			seen[l.ScopeID] = true
			unknown = append(unknown, l.ScopeID)
		}
	}
	return known, unknown
}

func (n *Node) hLeases6(r *http.Request) (any, int) {
	var ups []proto.LeaseUpdate6
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&ups); err != nil {
		return map[string]string{"error": "bad request"}, http.StatusBadRequest
	}
	if n.d.DHCP6 == nil {
		return map[string]bool{"ok": true}, http.StatusOK
	}
	if unknown := n.applyLeases6(r.Context(), ups); len(unknown) > 0 {
		return map[string]any{"error": "étendue inconnue sur ce nœud (configuration pas encore à jour)", "unknownScopes": unknown},
			http.StatusConflict
	}
	return map[string]bool{"ok": true}, http.StatusOK
}

func (n *Node) hAllLeases6(r *http.Request) (any, int) {
	var all []dhcp6.Lease
	if n.d.DHCP6 != nil {
		all = n.d.DHCP6.Leases()
	}
	return leasePage(r, all, v6Key, toUpdate6)
}

// notKnown reports whether the peer has no such address: an older version,
// without DHCPv6 leases. It gives no address, there is nothing to agree on.
func notKnown(err error) bool {
	var s *statusError
	return errors.As(err, &s) && s.code == http.StatusNotFound
}

// pullLeases6 merges all the leases of a peer that just came back.
func (n *Node) pullLeases6(ctx context.Context, p *peer) ([]string, error) {
	if n.d.DHCP6 == nil {
		return nil, nil
	}
	var unknown []string
	err := pull(ctx, n, p, "/cluster/v1/leases6", func(ctx context.Context, ups []proto.LeaseUpdate6) error {
		unknown = append(unknown, n.applyLeases6(ctx, ups)...)
		return nil
	})
	if notKnown(err) {
		return nil, nil
	}
	return unknown, err
}

// syncLeases6Now sends the pending changes before a Reply (500 ms at most)
// and reports whether the other node has them.
func (n *Node) syncLeases6Now(ctx context.Context) bool {
	cctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	return n.shipLeases6(cctx)
}

// shipLeases6 sends the pending changes; true when every peer has them.
func (n *Node) shipLeases6(ctx context.Context) bool {
	if n.d.DHCP6 == nil {
		return false
	}
	select {
	case n.shipSem6 <- struct{}{}:
		defer func() { <-n.shipSem6 }()
	case <-ctx.Done():
		return false
	}
	peers := n.alivePeers()
	if len(peers) == 0 {
		return false // kept: sent when the peer is back
	}
	list, _ := n.knownScopes6(n.d.DHCP6.TakeOutbox())
	if len(list) == 0 {
		return true // sent with a shipment already in progress
	}
	if left := ship(ctx, n, peers, "/cluster/v1/leases6", batches(latest(list, v6Key), toUpdate6), notKnown); len(left) > 0 {
		n.d.DHCP6.Requeue(left)
		return false
	}
	return true
}
