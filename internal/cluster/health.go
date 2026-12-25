package cluster

import "github.com/prohand/leazone/internal/cluster/proto"

// Health is a light view of the cluster state, read often by the alerts
// (no database access, unlike Status).
type Health struct {
	Role  proto.Role
	Peers []PeerHealth
	// Witness: mode (container | ping | none) and whether it answered at
	// the last check. Only the primary checks the witness: on another
	// node WitnessReachable is stale.
	WitnessMode      string
	WitnessReachable bool
	// WitnessRefusal: why a witness that answers no longer confirms the role
	// of this primary (counted as not reachable), "" otherwise.
	WitnessRefusal string
}

// PeerHealth is a peer as seen from this node.
type PeerHealth struct {
	Addr   string
	Name   string // "" until its first heartbeat
	Online bool
}

// Health returns the role of this node, its peers and the witness state.
func (n *Node) Health() Health {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := Health{Role: n.role, WitnessMode: n.witnessM, WitnessReachable: n.witness.reachable,
		WitnessRefusal: n.witness.refusal}
	for _, p := range n.peers {
		h.Peers = append(h.Peers, PeerHealth{Addr: p.addr, Name: p.status.Name, Online: p.alive(n.deadAfter())})
	}
	return h
}
