package dhcp6

import (
	"cmp"
	"context"
	"hash/fnv"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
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
	MAC      string // seen by this node or its relay, "" when unknown (see DeviceMAC)
	Hostname string
	State    string
	Starts   time.Time
	Ends     time.Time // end of the valid lifetime
	Relay    string
	DNSName  string
	Owner    string // node that gave or renewed it last
	HLC      int64
	Named    *bool     // see dhcpsrv.Lease
	until    time.Time // end that a released lease had (see peerMayRenew)
}

// Active reports whether the address is in use at time now.
func (l *Lease) Active(now time.Time) bool {
	return (l.State == StateBound || l.State == StateDeclined) && now.Before(l.Ends)
}

// Key identifies the client.
func (l *Lease) Key() string { return l.DUID + "/" + l.IAID }

// ClaimedMAC is the MAC address to show for the lease: MAC, else the one the
// client wrote in its DUID.
func (l *Lease) ClaimedMAC() string {
	if l.MAC != "" {
		return l.MAC
	}
	return macInDUID(l.DUID)
}

// DeviceMAC is the MAC address that tells which device has the lease. Any
// client can write the address of another one in its DUID: it only counts
// behind a relay that does not give the real one, as this node cannot know
// better.
func (l *Lease) DeviceMAC() string {
	if l.MAC == "" && l.Relay == "" {
		return ""
	}
	return l.ClaimedMAC()
}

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
	// reservedHold is declineHold for an address declined by the client it
	// is reserved for.
	reservedHold = 5 * time.Minute
	// declineWindow is how long after its lease began a client may decline
	// its address: it checks it before using it.
	declineWindow = 10 * time.Minute
	// keepEnded: ended leases are remembered so that a device finds its
	// address again.
	keepEnded = 30 * 24 * time.Hour
)

// scopeRT is a scope with its precomputed runtime data.
type scopeRT struct {
	*Scope
	prefix   netip.Prefix
	hi       uint64      // high half of every address of the scope
	from, to uint64      // range (low halves)
	excl     [][2]uint64 // exclusions inside the range, sorted, apart from each other
	free     dhcpsrv.FreeList[netip.Addr]
	reserved map[netip.Addr]*Reservation
	byDUID   map[string]*Reservation
	byMAC    map[string]*Reservation
}

func (s *scopeRT) excluded(lo uint64) bool {
	_, ok := s.exclusionEnd(lo)
	return ok
}

// exclusionEnd returns the last address of the exclusion that holds lo.
func (s *scopeRT) exclusionEnd(lo uint64) (uint64, bool) {
	i := sort.Search(len(s.excl), func(i int) bool { return s.excl[i][1] >= lo })
	if i < len(s.excl) && s.excl[i][0] <= lo {
		return s.excl[i][1], true
	}
	return 0, false
}

// reservedName is the host name of the reservation of ip ("" if none).
func (s *scopeRT) reservedName(ip netip.Addr) string {
	if r := s.reserved[ip]; r != nil {
		return r.Hostname
	}
	return ""
}

// nameFor returns the name that a reservation gives to the holder of a lease.
func (s *scopeRT) nameFor(l *Lease) string {
	if r := s.reserved[l.IP]; r != nil && r.Holds(l) {
		return r.Hostname
	}
	return ""
}

// reservationFor returns the reservation of a client: by its DUID, its MAC
// address, or the one written in its DUID. The last one gives the address
// only (see Reservation.Holds).
func (s *scopeRT) reservationFor(l *Lease) *Reservation {
	if r := s.byDUID[l.DUID]; r != nil && l.DUID != "" {
		return r
	}
	for _, m := range []string{l.MAC, macInDUID(l.DUID)} {
		if r := s.byMAC[m]; r != nil && m != "" {
			return r
		}
	}
	return nil
}

// Engine assigns addresses: configuration snapshot and leases. The rules
// of a cluster are those of DHCPv4 (see dhcpsrv.Engine).
type Engine struct {
	log    *slog.Logger
	logs   *dhcpsrv.LogLimit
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
	// Paths to the networks of the scopes (nil: the interface a relayed
	// message comes in on is not checked).
	Paths *dhcpsrv.Paths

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
	clients map[string]map[string]map[netip.Addr]struct{} // scope -> client (Lease.Key) -> addresses
	gone    map[string]map[netip.Addr]*Lease              // leases of deleted scopes, until they end (the deletion may be undone)
	sending map[outKey]Lease                              // taken from outbox, maybe not received yet (see SendOutbox)
	outbox  map[outKey]Lease                              // last change of each address
	noted   map[string]time.Time                          // DUID or relay -> last "ignored" event
	relays  map[netip.Addr]bool                           // relays listed by the administrator
	gen     uint64                                        // bumped when what may be given changes
	usage   usageCache

	enabled atomic.Bool // a scope gives addresses
}

// outKey is an address of a scope in the outbox.
type outKey struct {
	scope string
	ip    netip.Addr
}

// logSome logs a message caused by a request (see dhcpsrv.LogLimit).
func (e *Engine) logSome(level slog.Level, msg string, args ...any) { e.logs.Log(level, msg, args...) }

// NewEngine loads the leases from the database.
func NewEngine(ctx context.Context, db *store.DB, log *slog.Logger) (*Engine, error) {
	e := &Engine{log: log, logs: dhcpsrv.NewLogLimit(log), db: db, Now: time.Now, scopes: map[string]*scopeRT{}, ifaces: map[int]netif.Interface{},
		leases: map[string]map[netip.Addr]*Lease{}, clients: map[string]map[string]map[netip.Addr]struct{}{},
		gone: map[string]map[netip.Addr]*Lease{}, outbox: map[outKey]Lease{}, noted: map[string]time.Time{},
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
// gone end (the database dropped them with it), and come back with it. Those whose DNS name changes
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
		s.excl = mergeRanges(s.excl, s.from, s.to)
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
		delete(e.clients, id)
		e.gone[id] = m
		e.version.Add(1)
	}
	freed := freedNames(e.scopes, rt)
	var changed, refused []*Lease // refused: may have the name they were refused
	for id, s := range rt {
		old := e.scopes[id]
		if old == nil {
			e.restoreLeases(id)
			continue
		}
		dns := old.DDNSEnabled != s.DDNSEnabled || s.DDNSEnabled && old.DDNSDomain != s.DDNSDomain
		for ip, l := range e.leases[id] {
			switch {
			case l.State != StateBound:
			case dns || old.reservedName(ip) != s.reservedName(ip) || old.nameFor(l) != s.nameFor(l):
				changed = append(changed, l)
			case l.DNSName == "" && freed[l.Hostname]:
				refused = append(refused, l)
			}
		}
	}
	e.queueInOrder(changed)
	e.queueInOrder(refused) // once the device of the reservation left it
	e.scopes, e.ordered = rt, ordered
	e.gen++
	e.enabled.Store(slices.ContainsFunc(ordered, func(s *scopeRT) bool { return s.Enabled }))
	e.mu.Unlock()
	var keys []netip.Addr
	for _, s := range ordered {
		if s.Enabled {
			keys = append(keys, s.pathKey())
		}
	}
	e.Paths.Watch(keys)
	e.callEnded(ctx, ended)
}

// restoreLeases puts back the leases of a scope whose deletion was undone: its
// clients still use their addresses. The database lost them with the scope, and
// their DNS names were removed (e.mu held).
func (e *Engine) restoreLeases(id string) {
	m := e.gone[id]
	delete(e.gone, id)
	var bound []*Lease
	for _, was := range m {
		l := *was
		l.DNSName = ""
		e.set(&l)
		e.persist(&l)
		if l.State == StateBound {
			bound = append(bound, &l)
		}
	}
	e.queueInOrder(bound)
}

// freedNames returns the names that no reservation has any more: a client that
// was refused one of them, or lost it to the reservation, may have it now.
func freedNames(old, new map[string]*scopeRT) map[string]bool {
	freed := map[string]bool{}
	for _, s := range old {
		for _, r := range s.reserved {
			if r.Hostname != "" && s.DDNSEnabled {
				freed[r.Hostname] = true
			}
		}
	}
	for _, s := range new {
		for _, r := range s.reserved {
			if s.DDNSEnabled { // else it does not keep the name for its device
				delete(freed, r.Hostname)
			}
		}
	}
	return freed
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
	e.resetFree()
	e.mu.Unlock()
	e.Paths.Refresh()
}

// SetHostAddresses sets other addresses never given: virtual IP, nodes.
func (e *Engine) SetHostAddresses(list []netip.Addr) {
	m := map[netip.Addr]bool{}
	for _, a := range list {
		m[a.WithZone("")] = true
	}
	e.mu.Lock()
	e.fixed = m
	e.resetFree()
	e.mu.Unlock()
}

// HostAddress reports whether ip is one of this host or of the cluster.
func (e *Engine) HostAddress(ip netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.own[ip] || e.fixed[ip]
}

// SetPolicy sets the HA rules: owns, the free addresses this node may give
// (by the last 32 bits of the address); serves, the clients it answers.
func (e *Engine) SetPolicy(owns func(string, uint32) bool, serves func(byte) bool) {
	e.mu.Lock()
	e.owns, e.serves = owns, serves
	e.resetFree()
	e.mu.Unlock()
}

// Enabled reports whether a scope gives addresses.
func (e *Engine) Enabled() bool {
	return e != nil && e.enabled.Load()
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
	if cur := e.leases[l.ScopeID][l.IP]; cur != nil {
		e.unlist(cur)
	}
	e.leases[l.ScopeID][l.IP] = l
	if l.DUID != "" {
		if e.clients[l.ScopeID] == nil {
			e.clients[l.ScopeID] = map[string]map[netip.Addr]struct{}{}
		}
		m, k := e.clients[l.ScopeID], l.Key()
		if m[k] == nil {
			m[k] = map[netip.Addr]struct{}{}
		}
		m[k][l.IP] = struct{}{}
	}
	if s := e.scopes[l.ScopeID]; s != nil {
		if l.Active(e.Now()) {
			s.free.Take(l.IP)
		} else {
			s.free.Push(l.IP)
		}
	}
	e.version.Add(1)
}

// unlist removes a lease from those of its client.
func (e *Engine) unlist(l *Lease) {
	m, k := e.clients[l.ScopeID], l.Key()
	delete(m[k], l.IP)
	if len(m[k]) == 0 {
		delete(m, k)
	}
}

// clientLeases returns the leases of a client in a scope.
func (e *Engine) clientLeases(s *scopeRT, c *Lease) []*Lease {
	var out []*Lease
	for ip := range e.clients[s.ID][c.Key()] {
		if l := e.leases[s.ID][ip]; l != nil && l.sameClient(c) {
			out = append(out, l)
		}
	}
	return out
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
		if l.State == StateReleased && cur.State == StateBound {
			l.until = cur.Ends
		}
	}
	// Hybrid logical clock: never behind a change already seen, so the
	// other node always accepts this one.
	e.hlc = max(e.Now().UnixMilli(), e.hlc+1, prev+1)
	l.HLC, l.Owner = e.hlc, e.NodeID
	e.set(l)
	e.persist(l)
	e.outbox[outKey{l.ScopeID, l.IP}] = *l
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
		return r.matches(c)
	}
	hi, lo := split(ip)
	return hi == s.hi && lo >= s.from && lo <= s.to && !s.excluded(lo)
}

// free reports whether nobody else uses ip.
func (e *Engine) free(s *scopeRT, ip netip.Addr, c *Lease, now time.Time) bool {
	l := e.leases[s.ID][ip]
	return l == nil || l.sameClient(c) || !l.Active(now) && !e.peerMayRenew(l, now)
}

// peerMayRenew reports whether a released lease goes on for the other node,
// which did not get the release yet (see dhcpsrv; e.mu held).
func (e *Engine) peerMayRenew(l *Lease, now time.Time) bool {
	if l.State != StateReleased || e.Sync == nil || !now.Before(l.until) {
		return false
	}
	k := outKey{l.ScopeID, l.IP}
	return (e.outbox[k].HLC == l.HLC || e.sending[k].HLC == l.HLC) && !dhcpsrv.OwnsAll(e.owns)
}

// lookup returns the most recent lease of the client in a scope.
func (e *Engine) lookup(s *scopeRT, c *Lease) *Lease {
	var best *Lease
	for _, l := range e.clientLeases(s, c) {
		if l.State != StateDeclined && (best == nil || l.Ends.After(best.Ends)) {
			best = l
		}
	}
	return best
}

// knowMAC completes a client whose MAC address was not found this time
// (forgotten by the kernel, never seen by this node) with the one of its
// lease: its reservation may depend on it.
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
		case l == nil || !l.Active(now) || l.sameClient(c) || (l.State == StateBound && r.Holds(c) && r.matches(l)):
			// Free, or held by the same device under another identity. One that
			// only wrote the MAC address of the reservation in its DUID gives
			// way to the real one, never the other way round.
			return ip, true
		default:
			// An ordinary address meanwhile: the client moves to its reservation
			// when it renews.
			e.logSome(slog.LevelWarn, "DHCPv6: reserved address in use or in conflict", "ip", ip, "reservedFor", r.label(), "heldBy", l.DUID, "scope", s.Name)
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
	usable := func(ip netip.Addr) bool {
		return s.reserved[ip] == nil && e.ownsAddr(s, ip) && e.allocatable(s, ip, c) && e.free(s, ip, c, now)
	}
	for i := range min(size, probeMax) {
		if ip := join(s.hi, s.from+(start+i)%size); !taken[ip] && e.leases[s.ID][ip] == nil && usable(ip) {
			return ip, true
		}
	}
	// Crowded range: the addresses left, found once for many clients.
	for range 2 {
		if ip, ok := s.free.First(usable, func(ip netip.Addr) bool { return !taken[ip] }); ok {
			return ip, true
		}
		e.fill(s, now)
	}
	return netip.Addr{}, false
}

// probeMax bounds the addresses tried from the place drawn for a client.
const probeMax = 256

// fill searches the free addresses of a scope.
func (e *Engine) fill(s *scopeRT, now time.Time) {
	if !s.free.Search(now) {
		return
	}
	leases := e.leases[s.ID]
	give := func(ip netip.Addr) bool {
		return s.reserved[ip] == nil && e.ownsAddr(s, ip) && e.allocatable(s, ip, &Lease{})
	}
	for lo := s.from; ; lo++ {
		if end, ok := s.exclusionEnd(lo); ok {
			lo = min(end, s.to)
		} else if ip := join(s.hi, lo); leases[ip] == nil && give(ip) && !s.free.Add(ip) {
			return
		}
		if lo == s.to { // also right when the range ends at the last address
			break
		}
	}
	var ended []*Lease
	for ip, l := range leases {
		if !l.Active(now) && give(ip) {
			ended = append(ended, l)
		}
	}
	slices.SortFunc(ended, func(a, b *Lease) int {
		if c := a.Ends.Compare(b.Ends); c != 0 {
			return c
		}
		return a.IP.Compare(b.IP)
	})
	for _, l := range ended {
		s.free.Push(l.IP)
	}
}

// resetFree forgets the free addresses found: the configuration or the
// share of this node changed.
func (e *Engine) resetFree() {
	e.gen++
	for _, s := range e.scopes {
		s.free = dhcpsrv.FreeList[netip.Addr]{}
	}
}

// mergeRanges cuts ranges to from-to, sorts them and joins those that
// overlap.
func mergeRanges(in [][2]uint64, from, to uint64) [][2]uint64 {
	slices.SortFunc(in, func(a, b [2]uint64) int { return cmp.Compare(a[0], b[0]) })
	var out [][2]uint64
	for _, r := range in {
		r = [2]uint64{max(r[0], from), min(r[1], to)}
		if r[1] < r[0] {
			continue
		}
		if n := len(out); n > 0 && r[0] <= out[n-1][1] {
			out[n-1][1] = max(out[n-1][1], r[1])
			continue
		}
		out = append(out, r)
	}
	return out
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
	if _, bound := e.boundNow(l); !bound {
		e.Hooks.Ended(ctx, sc, l)
		// The client may have moved to another address then, and its records
		// were replaced by those just removed (see dhcpsrv).
		e.mu.Lock()
		defer e.mu.Unlock()
		if s := e.scopes[l.ScopeID]; s != nil {
			for _, o := range e.clientLeases(s, &l) {
				if o.IP != l.IP && o.State == StateBound {
					e.queueBound(*o)
				}
			}
		}
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	// Derived on each node: not a change to send.
	if cur := e.leases[l.ScopeID][l.IP]; cur != nil && cur.sameClient(&l) && cur.State == StateBound && (cur.DNSName != name || cur.Named != nil) {
		c := *cur
		c.DNSName, c.Named = name, nil // Named: only for the registration just done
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
	})
}

// Register registers again in DNS, in the background, the bound leases for
// which need is true (see dhcpsrv.Engine.Register).
func (e *Engine) Register(need func(sc *Scope, l Lease) bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	var list []*Lease
	for id, m := range e.leases {
		s := e.scopes[id]
		if s == nil {
			continue
		}
		for _, l := range m {
			if l.State == StateBound && l.Active(now) && need(s.Scope, *l) {
				list = append(list, l)
			}
		}
	}
	e.queueInOrder(list)
}

// queueInOrder registers bound leases in DNS in the same order on both nodes,
// those that have a name first (see dhcpsrv; e.mu held).
func (e *Engine) queueInOrder(list []*Lease) {
	slices.SortFunc(list, func(a, b *Lease) int {
		if x, y := a.DNSName == "", b.DNSName == ""; x != y {
			if y {
				return -1
			}
			return 1
		}
		return cmp.Or(a.IP.Compare(b.IP), cmp.Compare(a.ScopeID, b.ScopeID))
	})
	for _, l := range list {
		e.queueBound(*l)
	}
}

// PassName takes the DNS name of a lease, then calls next. The lease is given
// by its scope and Lease.Key.
func (e *Engine) PassName(scope, key string, next func()) {
	e.hooks.Add(func(ctx context.Context) {
		if l := e.Holder(scope, key); l != nil && e.Hooks != nil {
			if cur, bound := e.boundNow(*l); bound && cur.sc != nil {
				e.Hooks.Ended(ctx, cur.sc, cur.l)
				e.mu.Lock()
				if x := e.leases[l.ScopeID][l.IP]; x != nil && x.sameClient(l) {
					c := *x
					c.DNSName = ""
					e.set(&c)
					e.persist(&c)
				}
				e.mu.Unlock()
			}
		}
		next()
	})
}

// NameAgain registers a lease again in DNS, in the background.
func (e *Engine) NameAgain(scope, key string) {
	if l := e.Holder(scope, key); l != nil {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.queueBound(*l)
	}
}

// TellName sends a lease again, for the other node to know that it has its
// name.
func (e *Engine) TellName(scope, key string) {
	l := e.Holder(scope, key)
	if l == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if c := e.leases[l.ScopeID][l.IP]; c != nil && c.State == StateBound && c.sameClient(l) && c.DNSName != "" {
		e.outbox[outKey{c.ScopeID, c.IP}] = *c
	}
}

// AfterHooks runs a job once the DNS registrations queued so far are done.
func (e *Engine) AfterHooks(job func(ctx context.Context)) { e.hooks.Add(job) }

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

// SendOutbox gives the changes not yet sent to send, which returns those that
// did not arrive: they stay for the next time. It reports whether all did.
// Meanwhile the other node may not know them (see peerMayRenew). One call at a
// time.
func (e *Engine) SendOutbox(send func([]Lease) (left []Lease)) bool {
	e.mu.Lock()
	e.sending = e.outbox // TakeOutbox makes a new one
	list := e.takeOutbox()
	e.mu.Unlock()
	left := send(list)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.requeue(left)
	e.sending = nil
	return len(left) == 0
}

// TakeOutbox returns and clears the changes not yet sent to the other node.
func (e *Engine) TakeOutbox() []Lease {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.takeOutbox()
}

func (e *Engine) takeOutbox() []Lease {
	if len(e.outbox) == 0 {
		return nil
	}
	out := slices.Collect(maps.Values(e.outbox))
	e.outbox = map[outKey]Lease{}
	// In the order of the changes.
	slices.SortFunc(out, func(a, b Lease) int { return cmp.Compare(a.HLC, b.HLC) })
	return out
}

// Requeue puts back changes that could not be sent, unless the lease changed
// again meanwhile.
func (e *Engine) Requeue(list []Lease) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.requeue(list)
}

func (e *Engine) requeue(list []Lease) {
	for _, l := range list {
		k := outKey{l.ScopeID, l.IP}
		if cur, ok := e.outbox[k]; !ok || cur.HLC < l.HLC {
			e.outbox[k] = l
		}
	}
}

// ApplyRemote merges leases received from the other node: the most recent
// change (hybrid logical clock, then node ID) wins. DNS follows.
func (e *Engine) ApplyRemote(ctx context.Context, list []Lease) {
	e.MergeRemote(ctx, list)
	e.WaitHooks(ctx)
}

// staysOver reports whether lease a stays although b, of the same client and
// address, looks more recent (see dhcpsrv: nothing is stored for an offer here).
func staysOver(a, b *Lease, now time.Time) bool {
	return a.State == StateBound && a.Active(now) && (b.State == StateBound || b.State == StateExpired) &&
		a.Ends.UnixMilli() > b.Ends.UnixMilli() && b.Starts.Before(a.Starts.Add(dhcpsrv.SameAnswer))
}

func isTrue(b *bool) bool { return b != nil && *b }

// laterChange reports whether a is a more recent change than b.
func laterChange(a, b *Lease) bool {
	return a.HLC > b.HLC || a.HLC == b.HLC && a.Owner > b.Owner
}

// wins reports whether the lease r received from the other node replaces cur.
func wins(r, cur *Lease, now time.Time) bool {
	if r.HLC == cur.HLC && r.Owner == cur.Owner {
		return false
	}
	if r.sameClient(cur) {
		if staysOver(cur, r, now) {
			return false
		}
		if staysOver(r, cur, now) {
			return true
		}
	}
	return laterChange(r, cur)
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
		if cur != nil && !wins(&r, cur, now) {
			if laterChange(&r, cur) {
				// The other node has the other one: send ours as a new change,
				// that any version takes.
				c := *cur
				e.store(&c)
			} else if isTrue(r.Named) && cur.HLC == r.HLC && cur.State == StateBound && cur.DNSName == "" {
				cur.Named = r.Named // sent again only for this
				e.queueBound(*cur)
			}
			continue
		}
		again := cur != nil && !laterChange(&r, cur)
		n := r
		n.DNSName = "" // derived here
		isBound := n.State == StateBound && n.Active(now)
		same := cur != nil && cur.State == StateBound && cur.sameClient(&n)
		if same && n.State == StateBound {
			n.DNSName = cur.DNSName
		}
		if n.DNSName != "" {
			n.Named = nil
		}
		if again {
			e.store(&n) // the other node may have taken ours meanwhile
		} else {
			e.set(&n)
			e.persist(&n)
		}
		if isBound && n.DNSName != "" && r.Named != nil && !*r.Named {
			e.outbox[outKey{n.ScopeID, n.IP}] = n // the other node did not give it the name
		}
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
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	for ip := range e.clients[scopeID][key] {
		if l := e.leases[scopeID][ip]; l.State == StateBound && l.Active(now) {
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
				e.unlist(l)
				delete(m, ip)
				e.version.Add(1)
				e.w.Queue(ip, func(ctx context.Context, x dhcpsrv.Execer) error {
					_, err := x.ExecContext(ctx, `DELETE FROM dhcp6_leases WHERE scope_id = ? AND ip = ?`, id, ip.String())
					return err
				})
			}
		}
	}
	for id, m := range e.gone {
		for ip, l := range m {
			if !l.Active(now) {
				delete(m, ip)
			}
		}
		if len(m) == 0 {
			delete(e.gone, id)
		}
	}
	for k, at := range e.noted {
		if now.Sub(at) > time.Minute {
			delete(e.noted, k)
		}
	}
	e.mu.Unlock()
	e.w.Wait(ctx)
	for _, h := range ended {
		if _, bound := e.boundNow(h.l); !bound { // else its device came back meanwhile
			e.callEnded(ctx, []hookCall{h})
		}
	}
}

// usageCache is the last fill level computed.
type usageCache struct {
	version, gen uint64
	at           time.Time
	m            map[string]dhcpsrv.Usage
}

// Usage computes the fill level of every scope.
func (e *Engine) Usage() map[string]dhcpsrv.Usage {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	if c := &e.usage; c.m == nil || c.version != e.version.Load() || c.gen != e.gen || now.Before(c.at) || now.Sub(c.at) >= time.Second {
		*c = usageCache{version: e.version.Load(), gen: e.gen, at: now, m: map[string]dhcpsrv.Usage{}}
		for id, s := range e.scopes {
			c.m[id] = e.scopeUsage(s, now)
		}
	}
	return maps.Clone(e.usage.m)
}

// scopeUsage counts from the leases and the reservations, without reading
// the range (e.mu held).
func (e *Engine) scopeUsage(s *scopeRT, now time.Time) (u dhcpsrv.Usage) {
	inRange := func(ip netip.Addr) bool {
		hi, lo := split(ip)
		return hi == s.hi && lo >= s.from && lo <= s.to && !s.excluded(lo)
	}
	inPool := func(ip netip.Addr) bool { return inRange(ip) && !e.own[ip] && !e.fixed[ip] }
	u.Size = int(s.to-s.from) + 1
	for _, x := range s.excl {
		u.Size -= int(x[1]-x[0]) + 1
	}
	for ip := range e.own {
		if ip.Is6() && inRange(ip) {
			u.Size--
		}
	}
	for ip := range e.fixed {
		if ip.Is6() && !e.own[ip] && inRange(ip) {
			u.Size--
		}
	}
	for ip, l := range e.leases[s.ID] {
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
	return u
}

// event reports what happened to a lease.
func (e *Engine) event(kind string, s *scopeRT, l *Lease, iface, detail string) {
	if e.OnEvent == nil {
		return
	}
	ev := dhcpsrv.Event{Time: e.Now(), Kind: kind, MAC: l.ClaimedMAC(), Hostname: l.Hostname, Relay: l.Relay, Interface: iface, Detail: "DUID " + l.DUID}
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
