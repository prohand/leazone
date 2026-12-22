package dhcp6

import (
	"context"
	"hash/fnv"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/store"
)

// Lease states (the words of the DHCPv4 leases). An advertised address is
// not a lease: nothing is stored before the client's Request.
const (
	StateBound    = dhcpsrv.StateBound
	StateReleased = dhcpsrv.StateReleased
	StateExpired  = dhcpsrv.StateExpired
	StateDeclined = dhcpsrv.StateDeclined
)

// Lease is one address of one scope. The client is known by its DUID and
// the IAID of the interface that asked (RFC 8415 §12).
type Lease struct {
	ScopeID  string
	IP       netip.Addr
	DUID     string // hexadecimal, "00:01:…"
	IAID     string // hexadecimal
	MAC      string // from the DUID or the relay, "" when unknown
	Hostname string
	State    string
	Starts   time.Time
	Ends     time.Time // end of the valid lifetime
	Relay    string
	DNSName  string
	Owner    string // node that gave or renewed it last
	HLC      int64
}

// Active reports whether the address is in use at time now.
func (l *Lease) Active(now time.Time) bool {
	return (l.State == StateBound || l.State == StateDeclined) && now.Before(l.Ends)
}

// Key identifies the client.
func (l *Lease) Key() string { return l.DUID + "/" + l.IAID }

func (l *Lease) sameClient(o *Lease) bool {
	return l.DUID != "" && l.DUID == o.DUID && l.IAID == o.IAID
}

// Hooks are called after lease changes (DNS registration).
type Hooks interface {
	Bound(ctx context.Context, sc *Scope, l Lease) (dnsName string)
	Ended(ctx context.Context, sc *Scope, l Lease)
}

const (
	// declineHold keeps an address flagged as in use after a conflict.
	declineHold = time.Hour
	// keepEnded: ended leases are remembered so that a device finds its
	// address again.
	keepEnded = 30 * 24 * time.Hour
	outboxMax = 100000
)

// scopeRT is a scope with its precomputed runtime data.
type scopeRT struct {
	*Scope
	prefix   netip.Prefix
	hi       uint64 // high half of every address of the scope
	from, to uint64 // range (low halves)
	excl     [][2]uint64
	reserved map[netip.Addr]*Reservation
	byDUID   map[string]*Reservation
	byMAC    map[string]*Reservation
}

func (s *scopeRT) excluded(lo uint64) bool {
	for _, x := range s.excl {
		if lo >= x[0] && lo <= x[1] {
			return true
		}
	}
	return false
}

// reservedName is the host name of the reservation of ip ("" if none).
func (s *scopeRT) reservedName(ip netip.Addr) string {
	if r := s.reserved[ip]; r != nil {
		return r.Hostname
	}
	return ""
}

func (s *scopeRT) reservationFor(l *Lease) *Reservation {
	if r := s.byDUID[l.DUID]; r != nil && l.DUID != "" {
		return r
	}
	if l.MAC != "" {
		return s.byMAC[l.MAC]
	}
	return nil
}

// Engine assigns addresses: configuration snapshot and leases. The rules
// of a cluster are those of DHCPv4 (see dhcpsrv.Engine).
type Engine struct {
	log    *slog.Logger
	db     *store.DB
	w      *dhcpsrv.Writer
	Hooks  Hooks
	Now    func() time.Time
	NodeID string
	// Sync, when set, sends the pending lease changes to the other node and
	// reports whether it has them. Called before a Reply leaves.
	Sync func(ctx context.Context) bool
	// OnEvent, when set, receives each event (logs). It must not block.
	OnEvent func(dhcpsrv.Event)

	version atomic.Uint64
	hooks   dhcpsrv.HookQueue // DNS registrations nobody waits for

	mu      sync.Mutex
	owns    func(scopeID string, ip uint32) bool
	serves  func(bucket byte) bool
	hlc     int64
	scopes  map[string]*scopeRT
	ordered []*scopeRT // by network
	ifaces  map[int]netif.Interface
	own     map[netip.Addr]bool
	fixed   map[netip.Addr]bool
	leases  map[string]map[netip.Addr]*Lease
	outbox  []Lease
	noted   map[string]time.Time // DUID -> last "ignored" event
}

// NewEngine loads the leases from the database.
func NewEngine(ctx context.Context, db *store.DB, log *slog.Logger) (*Engine, error) {
	e := &Engine{log: log, db: db, Now: time.Now, scopes: map[string]*scopeRT{}, ifaces: map[int]netif.Interface{},
		leases: map[string]map[netip.Addr]*Lease{}, noted: map[string]time.Time{},
		owns: func(string, uint32) bool { return true }, serves: func(byte) bool { return true }}
	if err := e.load(ctx); err != nil {
		return nil, err
	}
	e.w = dhcpsrv.NewWriter(db, log)
	return e, nil
}

func (e *Engine) load(ctx context.Context) error {
	rows, err := e.db.QueryContext(ctx, `SELECT scope_id, ip, duid, iaid, mac, hostname, state, starts, ends, relay, dns_name,
		owner_node, hlc FROM dhcp6_leases`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var l Lease
		var ip string
		var st, en int64
		if err := rows.Scan(&l.ScopeID, &ip, &l.DUID, &l.IAID, &l.MAC, &l.Hostname, &l.State, &st, &en, &l.Relay, &l.DNSName,
			&l.Owner, &l.HLC); err != nil {
			return err
		}
		if l.IP, err = netip.ParseAddr(ip); err != nil || !l.IP.Is6() {
			continue
		}
		l.Starts, l.Ends = time.UnixMilli(st), time.UnixMilli(en)
		e.hlc = max(e.hlc, l.HLC)
		e.set(&l)
	}
	return rows.Err()
}

// SetConfig replaces scopes and reservations. The leases of a scope that is
// gone end (the database dropped them with it). Those whose DNS name changes
// (reservation renamed, DNS settings of the scope) are registered again, in
// the background.
func (e *Engine) SetConfig(ctx context.Context, scopes []*Scope, res []*Reservation) {
	rt := map[string]*scopeRT{}
	ordered := make([]*scopeRT, 0, len(scopes))
	for _, sc := range scopes {
		s := &scopeRT{Scope: sc, prefix: sc.Prefix(), reserved: map[netip.Addr]*Reservation{}, byDUID: map[string]*Reservation{},
			byMAC: map[string]*Reservation{}}
		a, err1 := netip.ParseAddr(sc.RangeStart)
		b, err2 := netip.ParseAddr(sc.RangeEnd)
		if err1 != nil || err2 != nil || !s.prefix.IsValid() {
			continue // checked when saved
		}
		s.hi, s.from = split(a)
		_, s.to = split(b)
		for _, x := range sc.Exclusions {
			a, e1 := netip.ParseAddr(x.Start)
			b, e2 := netip.ParseAddr(x.End)
			if e1 == nil && e2 == nil {
				_, lo := split(a)
				_, hi := split(b)
				s.excl = append(s.excl, [2]uint64{lo, hi})
			}
		}
		rt[sc.ID] = s
		ordered = append(ordered, s)
	}
	for _, r := range res {
		s := rt[r.ScopeID]
		a, err := netip.ParseAddr(r.IP)
		if s == nil || err != nil {
			continue
		}
		s.reserved[a] = r
		if r.DUID != "" {
			s.byDUID[r.DUID] = r
		}
		if r.MAC != "" {
			s.byMAC[r.MAC] = r
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].prefix.Addr().Less(ordered[j].prefix.Addr()) })
	var ended []hookCall
	e.mu.Lock()
	for id, m := range e.leases {
		if rt[id] != nil {
			continue
		}
		if old := e.scopes[id]; old != nil {
			for _, l := range m {
				ended = append(ended, hookCall{old.Scope, *l})
			}
		}
		delete(e.leases, id)
		e.version.Add(1)
	}
	for id, s := range rt {
		old := e.scopes[id]
		if old == nil {
			continue
		}
		dns := old.DDNSEnabled != s.DDNSEnabled || s.DDNSEnabled && old.DDNSDomain != s.DDNSDomain
		for ip, l := range e.leases[id] {
			if l.State == StateBound && (dns || old.reservedName(ip) != s.reservedName(ip)) {
				e.queueBound(*l)
			}
		}
	}
	e.scopes, e.ordered = rt, ordered
	e.mu.Unlock()
	e.callEnded(ctx, ended)
}

// SetInterfaces replaces the snapshot of the host interfaces.
func (e *Engine) SetInterfaces(list []netif.Interface) {
	m, own := map[int]netif.Interface{}, map[netip.Addr]bool{}
	for _, it := range list {
		m[it.Index] = it
		for _, a := range it.Addresses {
			own[a.Prefix.Addr().WithZone("")] = true
		}
	}
	e.mu.Lock()
	e.ifaces, e.own = m, own
	e.mu.Unlock()
}

// SetHostAddresses sets other addresses never given: virtual IP, nodes.
func (e *Engine) SetHostAddresses(list []netip.Addr) {
	m := map[netip.Addr]bool{}
	for _, a := range list {
		m[a.WithZone("")] = true
	}
	e.mu.Lock()
	e.fixed = m
	e.mu.Unlock()
}

// SetPolicy sets the HA rules: owns, the free addresses this node may give
// (by the last 32 bits of the address); serves, the clients it answers.
func (e *Engine) SetPolicy(owns func(string, uint32) bool, serves func(byte) bool) {
	e.mu.Lock()
	e.owns, e.serves = owns, serves
	e.mu.Unlock()
}

// Enabled reports whether a scope gives addresses.
func (e *Engine) Enabled() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.ordered {
		if s.Enabled {
			return true
		}
	}
	return false
}

// relayAllowed: a relay is on one of our networks, on a network served by a
// scope, or has a private address. Anybody on the Internet could otherwise
// use up the addresses of a scope by pretending to be a relay.
func (e *Engine) relayAllowed(a netip.Addr) bool {
	if a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback() {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.ordered {
		if s.prefix.Contains(a) {
			return true
		}
	}
	for _, it := range e.ifaces {
		for _, x := range it.Addresses {
			if x.Prefix.Masked().Contains(a) {
				return true
			}
		}
	}
	return false
}

// Version changes each time a lease changes.
func (e *Engine) Version() uint64 { return e.version.Load() }

// Scope returns the scope loaded with this ID, nil if none.
func (e *Engine) Scope(id string) *Scope {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.scopes[id]; s != nil {
		return s.Scope
	}
	return nil
}

// LinkOf returns the interface of this node on the network of a scope.
func (e *Engine) LinkOf(sc *Scope) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, best := sc.Prefix(), ""
	for _, it := range e.ifaces {
		for _, a := range it.Addresses {
			if p.Contains(a.Prefix.Addr()) && (best == "" || it.Name < best) {
				best = it.Name
			}
		}
	}
	return best
}

// ---- leases (e.mu held) ----

// set puts a lease in memory.
func (e *Engine) set(l *Lease) {
	if e.leases[l.ScopeID] == nil {
		e.leases[l.ScopeID] = map[netip.Addr]*Lease{}
	}
	e.leases[l.ScopeID][l.IP] = l
	e.version.Add(1)
}

func (e *Engine) persist(l *Lease) {
	c := *l
	e.w.Queue(l.IP, func(ctx context.Context, x dhcpsrv.Execer) error {
		_, err := x.ExecContext(ctx, `INSERT INTO dhcp6_leases(scope_id, ip, duid, iaid, mac, hostname, state, starts, ends, relay,
			dns_name, owner_node, hlc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(scope_id, ip) DO UPDATE SET duid = excluded.duid, iaid = excluded.iaid, mac = excluded.mac,
			hostname = excluded.hostname, state = excluded.state, starts = excluded.starts, ends = excluded.ends, relay = excluded.relay,
			dns_name = excluded.dns_name, owner_node = excluded.owner_node, hlc = excluded.hlc`,
			c.ScopeID, c.IP.String(), c.DUID, c.IAID, c.MAC, c.Hostname, c.State, c.Starts.UnixMilli(), c.Ends.UnixMilli(), c.Relay,
			c.DNSName, c.Owner, c.HLC)
		return err
	})
}

// store records a change made by this node: clock, database, other node.
func (e *Engine) store(l *Lease) {
	var prev int64
	if cur := e.leases[l.ScopeID][l.IP]; cur != nil {
		prev = cur.HLC
	}
	// Hybrid logical clock: never behind a change already seen, so the
	// other node always accepts this one.
	e.hlc = max(e.Now().UnixMilli(), e.hlc+1, prev+1)
	l.HLC, l.Owner = e.hlc, e.NodeID
	e.set(l)
	e.persist(l)
	if len(e.outbox) < outboxMax {
		e.outbox = append(e.outbox, *l)
	}
}

// ownsAddr reports whether this node may give the address, when free, to
// any client.
func (e *Engine) ownsAddr(s *scopeRT, ip netip.Addr) bool {
	_, lo := split(ip)
	return e.owns(s.ID, uint32(lo))
}

// allocatable reports whether the configuration lets the client have ip:
// its reservation, or an address of the range that is not excluded, ours,
// nor reserved for another device.
func (e *Engine) allocatable(s *scopeRT, ip netip.Addr, c *Lease) bool {
	if e.own[ip] || e.fixed[ip] {
		return false
	}
	if r := s.reserved[ip]; r != nil {
		return r.matches(c.DUID, c.MAC)
	}
	hi, lo := split(ip)
	return hi == s.hi && lo >= s.from && lo <= s.to && !s.excluded(lo)
}

// free reports whether nobody else uses ip.
func (e *Engine) free(s *scopeRT, ip netip.Addr, c *Lease, now time.Time) bool {
	l := e.leases[s.ID][ip]
	return l == nil || !l.Active(now) || l.sameClient(c)
}

// lookup returns the most recent lease of the client in a scope.
func (e *Engine) lookup(s *scopeRT, c *Lease) *Lease {
	var best *Lease
	for _, l := range e.leases[s.ID] {
		if l.State != StateDeclined && l.sameClient(c) && (best == nil || l.Ends.After(best.Ends)) {
			best = l
		}
	}
	return best
}

// knowMAC completes a client whose MAC address was not found this time (not
// in its DUID, forgotten by the kernel, never seen by this node) with the one
// of its lease: its reservation may depend on it.
func (e *Engine) knowMAC(s *scopeRT, c *Lease) {
	if c.MAC != "" {
		return
	}
	if l := e.lookup(s, c); l != nil {
		c.MAC = l.MAC
	}
}

// pick chooses an address: reservation, current or last address, address
// asked for, else a free address of the range. The search starts at a place
// drawn from the client's identity: the same client is offered the same
// address each time, two clients asking together rarely the same one, and
// nothing has to be remembered between the Advertise and the Request.
func (e *Engine) pick(s *scopeRT, c *Lease, hint netip.Addr, now time.Time, taken map[netip.Addr]bool) (netip.Addr, bool) {
	if r := s.reservationFor(c); r != nil {
		ip, _ := netip.ParseAddr(r.IP)
		l := e.leases[s.ID][ip]
		switch {
		case e.own[ip] || e.fixed[ip]:
		case taken[ip] || (l != nil && l.Active(now) && l.DUID == c.DUID && l.IAID != c.IAID && c.DUID != ""):
			// Another interface identity of the same device has it: this one
			// gets an ordinary address.
		case l == nil || !l.Active(now) || l.sameClient(c) || (l.State == StateBound && r.matches(l.DUID, l.MAC)):
			return ip, true
		default:
			e.log.Warn("DHCPv6: reserved address in use or in conflict", "ip", ip, "reservedFor", r.label(), "heldBy", l.DUID, "scope", s.Name)
			return netip.Addr{}, false
		}
	}
	ok := func(ip netip.Addr) bool { return !taken[ip] && e.allocatable(s, ip, c) && e.free(s, ip, c, now) }
	// An ended lease is reused only on an address of this node: the other
	// one may have given it away since.
	if l := e.lookup(s, c); l != nil && ok(l.IP) && (l.Active(now) || e.ownsAddr(s, l.IP)) {
		return l.IP, true
	}
	if hint.IsValid() && s.prefix.Contains(hint) && ok(hint) && e.ownsAddr(s, hint) {
		if l := e.leases[s.ID][hint]; l == nil || l.sameClient(c) {
			return hint, true
		}
	}
	h := fnv.New64a()
	h.Write([]byte(c.Key()))
	size := s.to - s.from + 1
	start := h.Sum64() % size
	var oldest *Lease
	for i := uint64(0); i < size; i++ {
		ip := join(s.hi, s.from+(start+i)%size)
		if !e.ownsAddr(s, ip) || !ok(ip) || s.reserved[ip] != nil {
			continue
		}
		l := e.leases[s.ID][ip]
		if l == nil {
			return ip, true
		}
		if oldest == nil || l.Ends.Before(oldest.Ends) {
			oldest = l
		}
	}
	if oldest != nil {
		return oldest.IP, true
	}
	return netip.Addr{}, false
}

// ---- changes from outside: other node, interface, time ----

type hookCall struct {
	sc *Scope
	l  Lease
}

func (e *Engine) callEnded(ctx context.Context, list []hookCall) {
	if e.Hooks == nil {
		return
	}
	for _, h := range list {
		if h.l.State == StateBound {
			e.Hooks.Ended(ctx, h.sc, h.l)
		}
	}
}

// callBound registers the lease in DNS and keeps the name.
func (e *Engine) callBound(ctx context.Context, sc *Scope, l Lease) {
	if e.Hooks == nil {
		return
	}
	name := e.Hooks.Bound(ctx, sc, l)
	e.mu.Lock()
	defer e.mu.Unlock()
	// Derived on each node: not a change to send.
	if cur := e.leases[l.ScopeID][l.IP]; cur != nil && cur.sameClient(&l) && cur.State == StateBound && cur.DNSName != name {
		c := *cur
		c.DNSName = name
		e.set(&c)
		e.persist(&c)
	}
}

// queueEnded removes the DNS records of a bound lease that ended, in the
// background (e.mu held).
func (e *Engine) queueEnded(h hookCall) {
	if e.Hooks == nil {
		return
	}
	e.hooks.Add(func(ctx context.Context) {
		// Bound again since: the records are those of the new lease.
		if _, bound := e.boundNow(h.l); !bound {
			e.Hooks.Ended(ctx, h.sc, h.l)
		}
	})
}

// queueBound registers a bound lease in DNS, in the background, as it is
// when its turn comes (e.mu held).
func (e *Engine) queueBound(l Lease) {
	if e.Hooks == nil {
		return
	}
	e.hooks.Add(func(ctx context.Context) {
		cur, bound := e.boundNow(l)
		if !bound || cur.sc == nil {
			return // whoever ended it removes the records
		}
		e.callBound(ctx, cur.sc, cur.l)
		if _, bound = e.boundNow(cur.l); !bound {
			e.Hooks.Ended(ctx, cur.sc, cur.l) // ended meanwhile
		}
	})
}

// boundNow returns the lease the client of l holds now on the same address,
// and its scope. bound is false when it has none.
func (e *Engine) boundNow(l Lease) (cur hookCall, bound bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.leases[l.ScopeID][l.IP]
	if c == nil || c.State != StateBound || !c.sameClient(&l) {
		return hookCall{}, false
	}
	cur.l = *c
	if s := e.scopes[l.ScopeID]; s != nil {
		cur.sc = s.Scope
	}
	return cur, true
}

// WaitHooks returns once the DNS registrations queued so far are done (or
// ctx ends): before the database is closed.
func (e *Engine) WaitHooks(ctx context.Context) { e.hooks.Wait(ctx) }

// TakeOutbox returns and clears the changes not yet sent to the other node.
func (e *Engine) TakeOutbox() []Lease {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.outbox
	e.outbox = nil
	return out
}

// Requeue puts back changes that could not be sent.
func (e *Engine) Requeue(list []Lease) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.outbox)+len(list) < outboxMax {
		e.outbox = append(list, e.outbox...)
	}
}

// ApplyRemote merges leases received from the other node: the most recent
// change (hybrid logical clock, then node ID) wins. DNS follows.
func (e *Engine) ApplyRemote(ctx context.Context, list []Lease) {
	e.MergeRemote(ctx, list)
	e.WaitHooks(ctx)
}

// MergeRemote is ApplyRemote without waiting for the DNS registration: it
// goes on in the background, whatever becomes of ctx.
func (e *Engine) MergeRemote(ctx context.Context, list []Lease) {
	now := e.Now()
	e.mu.Lock()
	for _, r := range list {
		s := e.scopes[r.ScopeID]
		if s == nil || !s.prefix.Contains(r.IP) {
			continue
		}
		e.hlc = max(e.hlc, r.HLC)
		cur := e.leases[r.ScopeID][r.IP]
		if cur != nil && (cur.HLC > r.HLC || (cur.HLC == r.HLC && cur.Owner >= r.Owner)) {
			continue
		}
		n := r
		n.DNSName = "" // derived here
		isBound := n.State == StateBound && n.Active(now)
		same := cur != nil && cur.State == StateBound && cur.sameClient(&n)
		if same && n.State == StateBound {
			n.DNSName = cur.DNSName
		}
		e.set(&n)
		e.persist(&n)
		switch {
		case cur != nil && cur.State == StateBound && (!same || n.State != StateBound):
			e.queueEnded(hookCall{s.Scope, *cur})
			if isBound {
				e.queueBound(n)
			}
		case isBound && (!same || cur.Hostname != n.Hostname || cur.MAC != n.MAC || n.DNSName == ""):
			e.queueBound(n)
		}
	}
	e.mu.Unlock()
	e.w.Wait(ctx)
}

// Leases returns a copy of all known leases.
func (e *Engine) Leases() []Lease {
	e.mu.Lock()
	var out []Lease
	for _, m := range e.leases {
		for _, l := range m {
			out = append(out, *l)
		}
	}
	e.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].ScopeID != out[j].ScopeID {
			return out[i].ScopeID < out[j].ScopeID
		}
		return out[i].IP.Less(out[j].IP)
	})
	return out
}

// Holder returns a copy of the bound lease of the client key (see Lease.Key)
// in a scope, nil if it has none.
func (e *Engine) Holder(scopeID, key string) *Lease {
	duid, iaid, _ := strings.Cut(key, "/")
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	for _, l := range e.leases[scopeID] {
		if l.State == StateBound && l.DUID == duid && l.IAID == iaid && l.Active(now) {
			c := *l
			return &c
		}
	}
	return nil
}

// Release ends a lease from the interface: at its next renewal the client
// is told that it has none, and asks again.
func (e *Engine) Release(ctx context.Context, scopeID string, ip netip.Addr) (Lease, error) {
	e.mu.Lock()
	cur, s := e.leases[scopeID][ip], e.scopes[scopeID]
	if cur == nil {
		e.mu.Unlock()
		return Lease{}, store.ErrNotFound
	}
	was, n := *cur, *cur
	n.State, n.Ends, n.DNSName = StateReleased, e.Now(), ""
	e.store(&n)
	e.mu.Unlock()
	e.w.Wait(ctx)
	if s != nil {
		e.callEnded(ctx, []hookCall{{s.Scope, was}})
	}
	return was, nil
}

// Sweep ends the leases whose time is over and forgets old ones.
func (e *Engine) Sweep(ctx context.Context) {
	now := e.Now()
	var ended []hookCall
	e.mu.Lock()
	for id, m := range e.leases {
		s := e.scopes[id]
		for ip, l := range m {
			switch {
			case l.State == StateBound && !now.Before(l.Ends):
				// Not a new change (same clock, not sent): each node ends its own
				// copy, and a renewal made by the other one still wins.
				n := *l
				n.State, n.DNSName = StateExpired, ""
				e.set(&n)
				e.persist(&n)
				if s != nil {
					ended = append(ended, hookCall{s.Scope, *l})
					e.event("expire", s, &n, "", "")
				}
			case l.State != StateBound && now.Sub(l.Ends) > keepEnded:
				delete(m, ip)
				e.version.Add(1)
				e.w.Queue(ip, func(ctx context.Context, x dhcpsrv.Execer) error {
					_, err := x.ExecContext(ctx, `DELETE FROM dhcp6_leases WHERE scope_id = ? AND ip = ?`, id, ip.String())
					return err
				})
			}
		}
	}
	for k, at := range e.noted {
		if now.Sub(at) > time.Minute {
			delete(e.noted, k)
		}
	}
	e.mu.Unlock()
	e.w.Wait(ctx)
	e.callEnded(ctx, ended)
}

// Usage computes the fill level of every scope.
func (e *Engine) Usage() map[string]dhcpsrv.Usage {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	out := map[string]dhcpsrv.Usage{}
	for id, s := range e.scopes {
		inPool := func(ip netip.Addr) bool {
			_, lo := split(ip)
			return lo >= s.from && lo <= s.to && !s.excluded(lo) && !e.own[ip] && !e.fixed[ip]
		}
		var u dhcpsrv.Usage
		for lo := s.from; ; lo++ {
			if inPool(join(s.hi, lo)) {
				u.Size++
			}
			if lo == s.to { // also right when the range ends at the last address
				break
			}
		}
		for ip, l := range e.leases[id] {
			if !l.Active(now) {
				continue
			}
			if l.State == StateBound {
				u.Active++
			}
			if inPool(ip) && s.reserved[ip] == nil {
				u.Used++
			}
		}
		for ip := range s.reserved {
			if inPool(ip) {
				u.Used++
			}
		}
		out[id] = u
	}
	return out
}

// event reports what happened to a lease.
func (e *Engine) event(kind string, s *scopeRT, l *Lease, iface, detail string) {
	if e.OnEvent == nil {
		return
	}
	ev := dhcpsrv.Event{Time: e.Now(), Kind: kind, MAC: l.MAC, Hostname: l.Hostname, Relay: l.Relay, Interface: iface, Detail: "DUID " + l.DUID}
	if detail != "" {
		ev.Detail = detail + " (" + ev.Detail + ")"
	}
	if l.IP.IsValid() {
		ev.IP = l.IP.String()
	}
	if s != nil {
		ev.ScopeID, ev.ScopeName = s.ID, s.Name
	}
	e.OnEvent(ev)
}

// hashBucket is the RFC 3074 bucket of a client.
func hashBucket(duid []byte) byte {
	// The hash reads 16 bytes at most and the DUIDs of a brand often start
	// alike: the last bytes tell the devices apart.
	if len(duid) > 16 {
		duid = duid[len(duid)-16:]
	}
	return dhcpsrv.LoadbHash(duid)
}
