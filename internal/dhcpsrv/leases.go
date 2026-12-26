// Package dhcpsrv is the DHCPv4 server: scope selection (direct per
// interface, or by relay giaddr), address allocation, lease life cycle and
// persistence. DHCPv6 is the sibling package dhcp6, with the same lease
// store design.
package dhcpsrv

import (
	"context"
	"database/sql"
	"net/netip"
	"time"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/store"
)

// Lease states.
const (
	StateOffered  = "offered"
	StateBound    = "bound"
	StateReleased = "released"
	StateExpired  = "expired"
	StateDeclined = "declined"
)

// Lease is one address of one scope.
type Lease struct {
	ScopeID   string     `json:"scopeId"`
	IP        netip.Addr `json:"ip"`
	MAC       string     `json:"mac"`
	ClientID  string     `json:"clientId"`
	Hostname  string     `json:"hostname"`
	State     string     `json:"state"`
	Starts    time.Time  `json:"starts"`
	Ends      time.Time  `json:"ends"`
	CircuitID string     `json:"circuitId"`
	RemoteID  string     `json:"remoteId"`
	GIAddr    string     `json:"giaddr"`
	DNSName   string     `json:"dnsName"`
	Owner     string     `json:"-"`
	HLC       int64      `json:"-"`

	// via: MAC address of the frames of the client, when this node knows it.
	// It is not always MAC: a Wi-Fi repeater sends with its own.
	via string
	// until: end that a lease released since had (see peerMayRenew). Not kept over a
	// restart: this node then gives no address before it exchanged its leases.
	until time.Time
	// NameFrom: this node gave the DNS name of another lease of the device to
	// this one, once nobody answered at the old address: "scope|address" of
	// that lease. Sent to the peer, which does the same (see tellMove); not
	// kept over a restart.
	NameFrom string `json:"-"`
	// Named: whether the peer gave this lease its DNS name, nil when it did not
	// tell. When this node gave the name to another one, both must keep the
	// same (see ddns.EngineSettle).
	Named *bool `json:"-"`
}

// fromHolder reports whether a packet of a directly served network comes from
// the machine that has the lease. Its MAC address in the packet is written by
// the sender; the one of the frame is not (without a frame, there is nothing
// to check).
func (l *Lease) fromHolder(p Packet) bool {
	if p.FrameMAC == "" {
		return !p.Hidden
	}
	return l.holds(p.FrameMAC) || l.MAC == "" && l.via == ""
}

// holds reports whether mac is one of the machine that has the lease.
func (l *Lease) holds(mac string) bool { return mac == l.MAC || mac == l.via }

// seenFrom notes the MAC address of the frames of the client. The first one is
// kept, unless the client itself is seen.
func (l *Lease) seenFrom(p Packet, prev *Lease) {
	if prev != nil {
		l.via = prev.via
	}
	if p.FrameMAC != "" && direct(p) && (l.via == "" || p.FrameMAC == l.MAC) {
		l.via = p.FrameMAC
	}
}

// Active reports whether the address is in use at time now.
func (l *Lease) Active(now time.Time) bool {
	switch l.State {
	case StateOffered, StateBound, StateDeclined:
		return now.Before(l.Ends)
	}
	return false
}

// Key identifies the client: client identifier if present, else MAC.
func (l *Lease) Key() string {
	if l.ClientID != "" {
		return "id:" + l.ClientID
	}
	return "mac:" + l.MAC
}

func (l *Lease) sameClient(mac, clientID string) bool {
	if clientID != "" && l.ClientID != "" {
		return l.ClientID == clientID
	}
	// Never two empty identities: a declined lease has none, and clients
	// without a hardware address are not the same client.
	return mac != "" && l.MAC == mac
}

// leaseDB persists leases in SQLite (write-through, memory is the source).
type leaseDB struct {
	db *store.DB
}

func (d *leaseDB) load(ctx context.Context) (map[string]map[uint32]*Lease, error) {
	out := map[string]map[uint32]*Lease{}
	rows, err := d.db.QueryContext(ctx, `SELECT scope_id, ip, mac, client_id, hostname, state, starts, ends, circuit_id,
		remote_id, giaddr, dns_name, owner_node, hlc FROM dhcp_leases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var l Lease
		var ip string
		var st, en int64
		if err := rows.Scan(&l.ScopeID, &ip, &l.MAC, &l.ClientID, &l.Hostname, &l.State, &st, &en, &l.CircuitID,
			&l.RemoteID, &l.GIAddr, &l.DNSName, &l.Owner, &l.HLC); err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() {
			continue
		}
		l.IP, l.Starts, l.Ends = a, time.UnixMilli(st), time.UnixMilli(en)
		if out[l.ScopeID] == nil {
			out[l.ScopeID] = map[uint32]*Lease{}
		}
		out[l.ScopeID][dhcpconf.U32(a)] = &l
	}
	return out, rows.Err()
}

// Execer is a database or a transaction.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func putLease(ctx context.Context, x Execer, l *Lease) error {
	_, err := x.ExecContext(ctx, `INSERT INTO dhcp_leases(scope_id, ip, mac, client_id, hostname, state, starts, ends,
		circuit_id, remote_id, giaddr, dns_name, owner_node, hlc, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(scope_id, ip) DO UPDATE SET mac = excluded.mac, client_id = excluded.client_id, hostname = excluded.hostname,
		state = excluded.state, starts = excluded.starts, ends = excluded.ends, circuit_id = excluded.circuit_id,
		remote_id = excluded.remote_id, giaddr = excluded.giaddr, dns_name = excluded.dns_name,
		owner_node = excluded.owner_node, hlc = excluded.hlc, updated_by = excluded.updated_by`,
		l.ScopeID, l.IP.String(), l.MAC, l.ClientID, l.Hostname, l.State, l.Starts.UnixMilli(), l.Ends.UnixMilli(),
		l.CircuitID, l.RemoteID, l.GIAddr, l.DNSName, l.Owner, l.HLC, l.Owner)
	return err
}

func deleteLease(ctx context.Context, x Execer, scopeID string, ip netip.Addr) error {
	_, err := x.ExecContext(ctx, `DELETE FROM dhcp_leases WHERE scope_id = ? AND ip = ?`, scopeID, ip.String())
	return err
}
