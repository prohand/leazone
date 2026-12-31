package dhcpsrv

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/store"
)

// Hooks are called after lease changes (DNS registration).
type Hooks interface {
	Bound(ctx context.Context, sc *dhcpconf.Scope, l Lease) (dnsName string)
	Ended(ctx context.Context, sc *dhcpconf.Scope, l Lease)
}

// Pinger checks whether an address answers before it is offered.
type Pinger interface {
	InUse(ctx context.Context, ip netip.Addr) bool
}

// scopeRT is a scope with its precomputed runtime data.
type scopeRT struct {
	*dhcpconf.Scope
	prefix   netip.Prefix
	start    uint32
	end      uint32
	excl     [][2]uint32 // exclusions, sorted, apart from each other
	gateway  netip.Addr
	byMAC    map[string]*dhcpconf.Reservation
	byCID    map[string]*dhcpconf.Reservation
	reserved map[uint32]*dhcpconf.Reservation
	cursor   uint32
	free     FreeList[uint32]
}

// excluded reports whether ip is in one of the scope exclusions.
func (s *scopeRT) excluded(ip uint32) bool {
	_, ok := s.exclusionEnd(ip)
	return ok
}

// exclusionEnd returns the last address of the exclusion that holds ip.
func (s *scopeRT) exclusionEnd(ip uint32) (uint32, bool) {
	i := sort.Search(len(s.excl), func(i int) bool { return s.excl[i][1] >= ip })
	if i < len(s.excl) && s.excl[i][0] <= ip {
		return s.excl[i][1], true
	}
	return 0, false
}

// reservedName is the host name of the reservation of ip ("" if none).
func (s *scopeRT) reservedName(ip uint32) string {
	if r := s.reserved[ip]; r != nil {
		return r.Hostname
	}
	return ""
}

// nameFor returns the name that a reservation gives to the holder of a lease.
func (s *scopeRT) nameFor(l *Lease) string {
	if r := s.reserved[dhcpconf.U32(l.IP)]; r != nil && reservationMatches(r, l.MAC, l.ClientID) {
		return r.Hostname
	}
	return ""
}

// Engine holds the configuration snapshot and the leases.
type Engine struct {
	log    *slog.Logger
	db     leaseDB
	w      *leaseWriter
	Hooks  Hooks
	Pinger Pinger
	// Who asks a link which machines have an address (nil: not asked).
	Who func(ctx context.Context, ifIndex int, ip netip.Addr) []string
	// CanAsk reports whether Who can ask for this address: its silence means
	// something only then (nil: never).
	CanAsk func(ifIndex int, ip netip.Addr) bool
	// Paths to the relayed networks (nil: unknown, only the relays whose
	// address is in the configuration are accepted).
	Paths  *Paths
	Now    func() time.Time
	NodeID string

	// Owns reports whether this node may hand out a new address (HA: each
	// node only allocates its own share of the pool). Default: everything.
	Owns func(scopeID string, ip uint32) bool
	// Serves reports whether this node answers a client (HA load
	// balancing: RFC 3074 hash bucket). Default: every client.
	Serves func(bucket byte) bool
	// Sync, when set, sends pending lease changes to the peer and reports
	// whether they are acknowledged (it has its own timeout). It is called
	// before a DHCPACK leaves, so a lease is known by both nodes first.
	Sync func(ctx context.Context) bool
	// OnEvent, when set, receives each DHCP event (logs). It must not block.
	OnEvent func(Event)

	version atomic.Uint64 // bumped on every lease change
	logs    *LogLimit
	ignored sync.Map // MAC -> last "ignored" event time (rate limit)

	outbox  map[outKey]Lease // last change of each address
	sending map[outKey]Lease // taken from outbox, maybe not received yet (see SendOutbox)
	hooks   HookQueue        // DNS registrations nobody waits for
	checks  checks           // addresses said to be free, checked before they are
	moves   checks           // addresses left by a device, checked before its name follows it
	olds    checks           // older leases of a client that takes another address of its network

	mu      sync.Mutex
	hlc     int64 // highest lease clock seen (local or from the peer)
	scopes  map[string]*scopeRT
	ordered []*scopeRT              // scopes sorted by ID (deterministic selection)
	ifaces  map[int]netif.Interface // by index
	dhcpOn  map[string]bool         // interface name -> DHCP enabled
	own     map[netip.Addr]bool     // our interface addresses (never handed out)
	fixed   map[netip.Addr]bool     // other host addresses never handed out (VIP, cluster nodes)
	leases  map[string]map[uint32]*Lease
	index   map[string]*clientIndex // the clients of leases, by scope
	gen     uint64                  // bumped when what may be handed out changes (see resetFree)
	usage   usageCache
	chosen  map[string][]chosen          // requests for another server, by scope (see others.go)
	others  map[string]OtherServer       // other DHCP servers seen, by scope
	gone    map[string]map[uint32]*Lease // leases of deleted scopes, until they end (the deletion may be undone)
	pending map[string]map[uint32]bool   // addresses being ping-checked
}

// outKey is an address of a scope in the outbox.
type outKey struct {
	scope string
	ip    netip.Addr
}

// Offer hold time: an offered address stays reserved for the client.
const offerHold = 60 * time.Second

// declineHold keeps an address flagged as in use after a conflict.
const declineHold = time.Hour

// reservedHold is declineHold for an address in conflict when the client it is
// reserved for asks for it: that client gets no other address meanwhile.
const reservedHold = 5 * time.Minute

// conflictHold is how long an address in conflict is kept aside, when the
// conflict was found for this client.
func (s *scopeRT) conflictHold(ip uint32, mac, cid string) time.Duration {
	if r := s.reserved[ip]; r != nil && reservationMatches(r, mac, cid) {
		return reservedHold
	}
	return declineHold
}

// declineWindow is how long after its lease began a client may decline its
// address: it checks it before using it.
const declineWindow = 10 * time.Minute

// NewEngine loads the leases from the database.
func NewEngine(ctx context.Context, db *store.DB, log *slog.Logger) (*Engine, error) {
	e := &Engine{log: log, db: leaseDB{db: db}, Now: time.Now, scopes: map[string]*scopeRT{},
		ifaces: map[int]netif.Interface{}, dhcpOn: map[string]bool{}, pending: map[string]map[uint32]bool{},
		gone: map[string]map[uint32]*Lease{}, index: map[string]*clientIndex{}, outbox: map[outKey]Lease{},
		Owns: func(string, uint32) bool { return true }, Serves: func(byte) bool { return true },
		logs: NewLogLimit(log)}
	var err error
	if e.leases, err = e.db.load(ctx); err != nil {
		return nil, err
	}
	e.w = newLeaseWriter(e.db, log)
	for id, m := range e.leases {
		for _, l := range m {
			e.hlc = max(e.hlc, l.HLC)
		}
		e.reindex(id)
	}
	return e, nil
}

// SetConfig replaces scopes and reservations. The DNS records of the leases
// follow, in the background: removed with their scope, registered again when
// the name of their reservation or the DNS settings of their scope changed.
func (e *Engine) SetConfig(scopes []*dhcpconf.Scope, res []*dhcpconf.Reservation) {
	rt := map[string]*scopeRT{}
	for _, sc := range scopes {
		s := &scopeRT{Scope: sc, prefix: sc.Prefix(), byMAC: map[string]*dhcpconf.Reservation{},
			byCID: map[string]*dhcpconf.Reservation{}, reserved: map[uint32]*dhcpconf.Reservation{}}
		a, _ := netip.ParseAddr(sc.RangeStart)
		b, _ := netip.ParseAddr(sc.RangeEnd)
		s.start, s.end = dhcpconf.U32(a), dhcpconf.U32(b)
		s.gateway, _ = netip.ParseAddr(sc.Gateway)
		for _, x := range sc.Exclusions {
			from, err1 := netip.ParseAddr(x.Start)
			to, err2 := netip.ParseAddr(x.End)
			if err1 == nil && err2 == nil {
				s.excl = append(s.excl, [2]uint32{dhcpconf.U32(from), dhcpconf.U32(to)})
			}
		}
		s.excl = mergeRanges(s.excl)
		rt[sc.ID] = s
	}
	for _, r := range res {
		s := rt[r.ScopeID]
		if s == nil {
			continue
		}
		a, _ := netip.ParseAddr(r.IP)
		s.reserved[dhcpconf.U32(a)] = r
		if r.MAC != "" {
			s.byMAC[r.MAC] = r
		}
		if r.ClientID != "" {
			s.byCID[r.ClientID] = r
		}
	}
	ordered := make([]*scopeRT, 0, len(rt))
	for _, s := range rt {
		ordered = append(ordered, s)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	defer e.Paths.Watch(pathKeys(ordered)) // after e.mu
	e.mu.Lock()
	defer e.mu.Unlock()
	freed := freedNames(e.scopes, rt)
	var changed, refused []*Lease // refused: may have the name they were refused
	for id, s := range rt {
		old := e.scopes[id]
		if old == nil {
			e.restoreLeases(id)
			continue
		}
		s.cursor = old.cursor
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
	for id := range e.leases {
		if rt[id] == nil {
			e.dropLeases(id, e.scopes[id])
		}
	}
	e.scopes, e.ordered = rt, ordered
	e.gen++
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

// dropLeases sets aside the leases of a deleted scope and ends their DNS
// records: on the node that did not delete it itself (replication, restore),
// nobody else does (e.mu held).
func (e *Engine) dropLeases(id string, sc *scopeRT) {
	m := e.leases[id]
	delete(e.leases, id)
	delete(e.index, id)
	e.version.Add(1)
	for ip, l := range m {
		if sc != nil && l.State == StateBound {
			e.queueEnded(sc.Scope, *l)
		}
		nl := *l
		nl.DNSName = ""
		m[ip] = &nl
	}
	e.gone[id] = m
}

// restoreLeases puts back the leases of a scope whose deletion was undone:
// its clients still use their addresses. The database lost them with the
// scope (e.mu held).
func (e *Engine) restoreLeases(id string) {
	m := e.gone[id]
	if m == nil {
		return
	}
	delete(e.gone, id)
	e.leases[id] = m
	e.reindex(id)
	e.version.Add(1)
	var bound []*Lease
	for _, l := range m {
		e.w.put(l)
		if l.State == StateBound {
			bound = append(bound, l)
		}
	}
	e.queueInOrder(bound)
}

// queueInOrder registers bound leases in DNS in an order that is the same on
// both nodes: when two devices want one name, they must give it to the same
// one. Those that have a name go first, they keep it (e.mu held).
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

// queueEnded removes the DNS records of a lease that ended, in the
// background (e.mu held).
func (e *Engine) queueEnded(sc *dhcpconf.Scope, l Lease) {
	if e.Hooks == nil {
		return
	}
	e.hooks.Add(func(ctx context.Context) {
		// Bound again since: the records are those of the new lease.
		if _, _, bound := e.boundNow(l); !bound {
			e.Hooks.Ended(ctx, sc, l)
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
		sc, cur, bound := e.boundNow(l)
		if !bound || sc == nil {
			return // whoever ended it removes the records
		}
		e.mu.Lock()
		wait := e.nameWaits(&cur)
		e.mu.Unlock()
		if wait {
			return // see setLease
		}
		name := e.Hooks.Bound(ctx, sc, cur)
		if _, _, bound = e.boundNow(cur); !bound {
			e.endedMeanwhile(ctx, sc, cur)
			return
		}
		e.setDNSName(ctx, cur, name)
	})
}

// endedMeanwhile removes the DNS records just written for a lease that ended
// while they were. The client may have moved to another address of the scope
// then, and its records were replaced by these: they are written again.
func (e *Engine) endedMeanwhile(ctx context.Context, sc *dhcpconf.Scope, l Lease) {
	e.Hooks.Ended(ctx, sc, l)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, o := range e.otherLeases(&l) {
		e.queueBound(*o)
	}
}

// nameWaits reports whether the DNS name of the client stays with another
// lease that it has in the scope: that one may be in use, and the request for
// this one written by another machine. The name follows when it ends (e.mu held).
func (e *Engine) nameWaits(l *Lease) bool {
	return l.DNSName == "" && slices.ContainsFunc(e.otherLeases(l), func(o *Lease) bool { return o.DNSName != "" })
}

// otherLeases returns the other leases in use of the client of l in its scope
// (e.mu held).
func (e *Engine) otherLeases(l *Lease) []*Lease {
	now := e.Now()
	return slices.DeleteFunc(e.clientLeases(l.ScopeID, l.MAC, l.ClientID), func(o *Lease) bool {
		return o.IP == l.IP || o.State != StateBound || !o.Active(now)
	})
}

// Register registers again in DNS, in the background, the bound leases for
// which need is true: their records are gone although nothing changed for the
// client. need is called with the engine locked, in no particular order.
func (e *Engine) Register(need func(sc *dhcpconf.Scope, l Lease) bool) {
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

// AfterHooks runs a job once the DNS registrations queued so far are done.
func (e *Engine) AfterHooks(job func(ctx context.Context)) { e.hooks.Add(job) }

// boundNow returns the lease the client of l holds now on the same address,
// and its scope. bound is false when it has none.
func (e *Engine) boundNow(l Lease) (sc *dhcpconf.Scope, cur Lease, bound bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.leaseAt(l.ScopeID, dhcpconf.U32(l.IP))
	if c == nil || c.State != StateBound || c.Key() != l.Key() {
		return nil, Lease{}, false
	}
	if s := e.scopes[l.ScopeID]; s != nil {
		sc = s.Scope
	}
	return sc, *c, true
}

// WaitHooks returns once the DNS registrations queued so far are done (or
// ctx ends): before the database is closed.
func (e *Engine) WaitHooks(ctx context.Context) { e.hooks.Wait(ctx) }

// SetHostAddresses sets addresses that belong to the cluster and are never
// handed out even when this node does not hold them: the virtual IP and the
// addresses of every node (the peer's interface addresses are not in this
// node's interface snapshot).
func (e *Engine) SetHostAddresses(list []netip.Addr) {
	m := map[netip.Addr]bool{}
	for _, a := range list {
		if a.IsValid() {
			m[a.Unmap()] = true
		}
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

// SetInterfaces replaces the interface snapshot and the DHCP-enabled set.
func (e *Engine) SetInterfaces(list []netif.Interface, enabled map[string]bool) {
	m := map[int]netif.Interface{}
	own := map[netip.Addr]bool{}
	for _, it := range list {
		m[it.Index] = it
		for _, a := range it.Addresses {
			own[a.Prefix.Addr()] = true
		}
	}
	e.mu.Lock()
	e.ifaces, e.dhcpOn, e.own = m, enabled, own
	e.resetFree()
	e.mu.Unlock()
	e.Paths.Refresh()
}

// EnabledInterfaces lists interface names with DHCP enabled.
func (e *Engine) EnabledInterfaces() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for n, on := range e.dhcpOn {
		if on {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// HasActiveScopes tells whether the socket needs to be open.
func (e *Engine) HasActiveScopes() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.scopes {
		if s.Enabled && s.Mode() != "none" {
			return true
		}
	}
	return false
}

// lease helpers (e.mu held)

func (e *Engine) leaseAt(scopeID string, ip uint32) *Lease {
	return e.leases[scopeID][ip]
}

func (e *Engine) clientLease(scopeID, mac, cid string) *Lease {
	var best *Lease
	for _, l := range e.clientLeases(scopeID, mac, cid) {
		if best == nil || l.Ends.After(best.Ends) {
			best = l
		}
	}
	return best
}

func (e *Engine) store(_ context.Context, l *Lease) {
	u := dhcpconf.U32(l.IP)
	l.Owner = e.NodeID
	// Hybrid logical clock: never behind a change already seen (the peer's
	// clock may be ahead of ours), so the peer always accepts this change.
	var prev int64
	if cur := e.leases[l.ScopeID][u]; cur != nil {
		prev = cur.HLC
		switch {
		case l.State == StateReleased && cur.State == StateBound:
			l.until = cur.Ends
		case l.State != StateBound:
			l.until = cur.until // offered again, then not taken
		}
	}
	e.hlc = max(e.Now().UnixMilli(), e.hlc+1, prev+1)
	l.HLC = e.hlc
	e.setLease(l)
	// Written by the lease writer, outside the lock (see persisted).
	e.w.put(l)
	e.outbox[outKey{l.ScopeID, l.IP}] = *l
}

// persisted returns once the lease changes made so far are written to the
// database (or ctx ends). Call it without e.mu.
func (e *Engine) persisted(ctx context.Context) { e.w.Wait(ctx) }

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

// TakeOutbox returns and clears the lease changes not yet sent to the peer.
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

// SetPolicy sets the HA allocation and answering rules.
func (e *Engine) SetPolicy(owns func(string, uint32) bool, serves func(byte) bool) {
	e.mu.Lock()
	e.Owns, e.Serves = owns, serves
	e.resetFree()
	e.mu.Unlock()
}

// ApplyRemote merges leases received from the peer: the most recent change
// (hybrid logical clock, then node name) wins. DNS registration follows.
func (e *Engine) ApplyRemote(ctx context.Context, list []Lease) {
	e.MergeRemote(ctx, list)
	e.WaitHooks(ctx)
}

// SameAnswer is how far apart two leases of a client may begin and still answer
// the same request, read by both nodes (their clocks may differ).
const SameAnswer = 10 * time.Second

func isTrue(b *bool) bool { return b != nil && *b }

// laterChange reports whether a is a more recent change than b.
func laterChange(a, b *Lease) bool {
	return a.HLC > b.HLC || a.HLC == b.HLC && a.Owner > b.Owner
}

// staysOver reports whether lease a stays although b, of the same client and
// address, looks more recent. Both nodes may answer a client at once, and their
// clocks do not tell which answer it took: what it was given wins over what it
// was only offered, and the longer of two leases over the other. Both nodes
// find the same answer, whichever of a and b they had.
func staysOver(a, b *Lease, now time.Time) bool {
	if a.State != StateBound || !a.Active(now) {
		return false
	}
	switch b.State {
	case StateOffered:
		return true
	case StateReleased:
		// A node before 1.9.5 releases its offer when the client takes the
		// other one, even for the same address. The release of a lease has the
		// beginning of that lease, which this node knows, or began later: a
		// renewal that this node did not learn.
		return b.Owner != a.Owner && b.Starts.UnixMilli() != a.Starts.UnixMilli() && b.Ends.Sub(b.Starts) <= offerHold &&
			b.Starts.Before(a.Starts.Add(SameAnswer))
	case StateBound, StateExpired:
		// The node that could not confirm the lease kept its old end (see
		// shorten). One that began later is a renewal: it may be shorter.
		return a.Ends.UnixMilli() > b.Ends.UnixMilli() && b.Starts.Before(a.Starts.Add(SameAnswer))
	}
	return false
}

// wins reports whether the lease r received from the peer replaces cur.
func wins(r, cur *Lease, now time.Time) bool {
	if r.HLC == cur.HLC && r.Owner == cur.Owner {
		return false
	}
	if r.sameClient(cur.MAC, cur.ClientID) {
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
	func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, r := range list {
			sc := e.scopes[r.ScopeID]
			if sc == nil || !r.IP.Is4() {
				continue
			}
			e.hlc = max(e.hlc, r.HLC)
			e.givenByPeer(&r)
			u := dhcpconf.U32(r.IP)
			cur := e.leaseAt(r.ScopeID, u)
			if cur != nil && !wins(&r, cur, now) {
				if laterChange(&r, cur) {
					// The peer has the other one: send ours as a new change, that
					// any version takes.
					c := *cur
					e.store(ctx, &c)
				}
				if r.NameFrom != "" { // sent again only for this
					e.followPeer(r)
				}
				// Sent again only to say that it has its name.
				if cur = e.leaseAt(r.ScopeID, u); isTrue(r.Named) && cur.HLC == r.HLC && cur.State == StateBound && cur.DNSName == "" && !e.nameMoved(*cur) {
					cur.Named = r.Named
					e.queueBound(*cur)
				}
				continue
			}
			again := cur != nil && !laterChange(&r, cur)
			var old Lease
			if cur != nil {
				old = *cur
			}
			nl := r
			nl.NameFrom = ""
			if cur != nil && cur.sameClient(r.MAC, r.ClientID) && r.State == StateBound {
				nl.DNSName, nl.via = cur.DNSName, cur.via // DNS names are derived locally
			} else {
				nl.DNSName = ""
			}
			if nl.DNSName != "" {
				nl.Named = nil
			}
			if again {
				e.store(ctx, &nl) // the peer may have taken ours meanwhile
			} else {
				e.setLease(&nl)
				e.w.put(&nl)
			}
			if nl.DNSName != "" && r.Named != nil && !*r.Named {
				e.outbox[outKey{nl.ScopeID, nl.IP}] = nl // the peer did not give it the name
			}
			e.remoteHooks(sc.Scope, old, nl, now)
			if r.NameFrom != "" {
				e.followPeer(r)
			}
		}
	}()
	e.persisted(ctx)
}

// remoteHooks queues the DNS changes that follow a lease of the peer
// (e.mu held).
func (e *Engine) remoteHooks(sc *dhcpconf.Scope, was, l Lease, now time.Time) {
	// A bound lease past its end but not swept yet still has its DNS
	// records: it counts as bound, or nobody would ever remove them.
	wasBound := was.State == StateBound
	isBound := l.State == StateBound && l.Active(now)
	// A new owner key (client identifier added or dropped) moves the DNS
	// records: the old key's are ended, the new key registers.
	same := was.sameClient(l.MAC, l.ClientID) && was.Key() == l.Key()
	switch {
	case wasBound && (!isBound || !same):
		// The same client's lease still bound but past its end: Sweep
		// expires it and calls Hooks.Ended (only once).
		if !isBound && same && l.State == StateBound {
			break
		}
		e.queueEnded(sc, was)
		if isBound {
			e.queueBound(l)
		}
	case isBound && (!wasBound || was.Hostname != l.Hostname || l.DNSName == ""):
		e.queueBound(l)
	}
}

func (e *Engine) setDNSName(ctx context.Context, l Lease, name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cur := e.leaseAt(l.ScopeID, dhcpconf.U32(l.IP)); cur != nil && cur.sameClient(l.MAC, l.ClientID) {
		cur.Named = nil // only for the registration just done
		if name == "" {
			cur.NameFrom = ""
		}
		if cur.DNSName == name {
			return
		}
		cur.DNSName = name
		e.w.put(cur)
	}
}

// usable reports whether ip may be given to the client (e.mu held).
func (e *Engine) usable(s *scopeRT, ip uint32, mac, cid string, now time.Time) bool {
	if !e.allocatable(s, ip, mac, cid) {
		return false
	}
	if e.pending[s.ID][ip] {
		return false
	}
	l := e.leaseAt(s.ID, ip)
	return l == nil || l.sameClient(mac, cid) || !l.Active(now) && !e.peerMayRenew(l, now)
}

// peerMayRenew reports whether a released lease goes on for the peer: it did not
// get the release yet, and lets the client use the address until the end it
// knows if it asks again (e.mu held).
func (e *Engine) peerMayRenew(l *Lease, now time.Time) bool {
	if e.Sync == nil || !now.Before(l.until) {
		return false
	}
	k := outKey{l.ScopeID, l.IP}
	return (e.outbox[k].HLC == l.HLC || e.sending[k].HLC == l.HLC) && !OwnsAll(e.Owns)
}

// allocatable reports whether the configuration lets the client have ip:
// inside the range, not excluded, not the gateway nor one of our own
// addresses, not reserved for another client (e.mu held).
func (e *Engine) allocatable(s *scopeRT, ip uint32, mac, cid string) bool {
	a := dhcpconf.FromU32(ip)
	if ip < s.start || ip > s.end || s.excluded(ip) || a == s.gateway || e.own[a] || e.fixed[a] {
		return false
	}
	r := s.reserved[ip]
	return r == nil || reservationMatches(r, mac, cid)
}

func reservationMatches(r *dhcpconf.Reservation, mac, cid string) bool {
	return (r.MAC != "" && r.MAC == mac) || (r.ClientID != "" && r.ClientID == cid)
}

func (s *scopeRT) reservationFor(mac, cid string) *dhcpconf.Reservation {
	if cid != "" {
		if r := s.byCID[cid]; r != nil {
			return r
		}
	}
	return s.byMAC[mac]
}

// pick chooses an address for a client (e.mu held). It returns false when
// the pool is full. Preference: reservation, current lease, requested
// address, never-used address, then the oldest free lease of someone else.
func (e *Engine) pick(s *scopeRT, mac, cid string, requested netip.Addr, now time.Time, skip map[uint32]bool) (netip.Addr, bool) {
	if r := s.reservationFor(mac, cid); r != nil {
		a, _ := netip.ParseAddr(r.IP)
		if e.own[a] || e.fixed[a] {
			e.logSome(slog.LevelWarn, "DHCP: reserved address is one of this server or of the cluster, not offered", "ip", a, "reservedFor", mac, "scope", s.Name)
			return netip.Addr{}, false
		}
		if l := e.leaseAt(s.ID, dhcpconf.U32(a)); l != nil && l.Active(now) && !l.sameClient(mac, cid) &&
			!reservationMatches(r, l.MAC, l.ClientID) { // same device, other client identifier (PXE then OS)
			// The client gets no other address: it would have to move to its
			// reservation later, and the conflict must be fixed anyway.
			if l.State == StateDeclined {
				e.logSome(slog.LevelWarn, "DHCP: reserved address in conflict (declined or answering ping), not offered until the quarantine ends",
					"ip", a, "reservedFor", mac, "scope", s.Name, "until", l.Ends)
			} else {
				e.logSome(slog.LevelWarn, "DHCP: reserved address in use by another client", "ip", a, "reservedFor", mac, "heldBy", l.MAC, "scope", s.Name)
			}
			return netip.Addr{}, false
		}
		return a, true
	}
	if l := e.clientLease(s.ID, mac, cid); l != nil {
		ip := dhcpconf.U32(l.IP)
		// An expired lease is reused only on an address this node owns: the
		// peer may have given it away while the lease was not active.
		if !skip[ip] && e.usable(s, ip, mac, cid, now) && (l.Active(now) || e.Owns(s.ID, ip)) {
			return l.IP, true
		}
	}
	if requested.Is4() && s.prefix.Contains(requested) {
		ip := dhcpconf.U32(requested)
		if !skip[ip] && e.usable(s, ip, mac, cid, now) && e.Owns(s.ID, ip) {
			if l := e.leaseAt(s.ID, ip); l == nil || l.sameClient(mac, cid) {
				return requested, true
			}
		}
	}
	return e.takeFree(s, mac, cid, now, skip)
}

// Usage is the fill level of a scope.
type Usage struct {
	// Size and Used count the pool only (fill level); Active counts every
	// bound lease of the scope, reservations outside the pool included.
	Size, Used, Active int
}

// usageCache is the last fill level computed.
type usageCache struct {
	version, gen uint64
	at           time.Time
	m            map[string]Usage
}

// Usage computes the fill level of every scope.
func (e *Engine) Usage() map[string]Usage {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	if c := &e.usage; c.m == nil || c.version != e.version.Load() || c.gen != e.gen || now.Before(c.at) || now.Sub(c.at) >= time.Second {
		*c = usageCache{version: e.version.Load(), gen: e.gen, at: now, m: map[string]Usage{}}
		for id, s := range e.scopes {
			c.m[id] = e.scopeUsage(s, now)
		}
	}
	return maps.Clone(e.usage.m)
}

// scopeUsage counts from the leases and the reservations: a range may hold
// millions of addresses (e.mu held).
func (e *Engine) scopeUsage(s *scopeRT, now time.Time) Usage {
	if s.end < s.start {
		return Usage{}
	}
	u := Usage{Size: int(s.end-s.start) + 1}
	for _, x := range s.excl {
		if from, to := max(x[0], s.start), min(x[1], s.end); from <= to {
			u.Size -= int(to-from) + 1
		}
	}
	// Addresses of the range that are never handed out.
	never := map[netip.Addr]bool{}
	for a := range e.own {
		never[a] = true
	}
	for a := range e.fixed {
		never[a] = true
	}
	never[s.gateway] = true
	inPool := func(ip uint32) bool { return ip >= s.start && ip <= s.end && !s.excluded(ip) }
	for a := range never {
		if a.Is4() && inPool(dhcpconf.U32(a)) {
			u.Size--
		}
	}
	counted := func(ip uint32) bool { return inPool(ip) && !never[dhcpconf.FromU32(ip)] }
	for ip, l := range e.leases[s.ID] {
		if !l.Active(now) {
			continue
		}
		if l.State == StateBound {
			u.Active++
		}
		if counted(ip) {
			u.Used++
		}
	}
	for ip := range s.reserved {
		if l := e.leaseAt(s.ID, ip); (l == nil || !l.Active(now)) && counted(ip) {
			u.Used++
		}
	}
	return u
}

// Leases returns a copy of all known leases.
func (e *Engine) Leases() []Lease {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Lease
	for _, m := range e.leases {
		for _, l := range m {
			out = append(out, *l)
		}
	}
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
	kind, id, _ := strings.Cut(key, ":")
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	x := e.index[scopeID]
	if x == nil || id == "" {
		return nil
	}
	ips := x.cid[id]
	if kind == "mac" {
		ips = x.mac[id]
	}
	var best *Lease
	for ip := range ips {
		l := e.leaseAt(scopeID, ip)
		if l.State == StateBound && (kind == "id" || kind == "mac" && l.ClientID == "") && l.Active(now) &&
			(best == nil || best.DNSName == "" && l.DNSName != "") { // the one that has the name first
			best = l
		}
	}
	if best == nil {
		return nil
	}
	c := *best
	return &c
}

// Release frees a lease from the UI. The client gets a NAK at renewal.
func (e *Engine) Release(ctx context.Context, scopeID string, ip netip.Addr) (Lease, error) {
	if !ip.Is4() {
		return Lease{}, store.ErrNotFound // leases are IPv4 only
	}
	sc, was, nl, ok := func() (*scopeRT, Lease, Lease, bool) {
		e.mu.Lock()
		defer e.mu.Unlock()
		l := e.leaseAt(scopeID, dhcpconf.U32(ip))
		if l == nil {
			return nil, Lease{}, Lease{}, false
		}
		was, nl := *l, *l
		nl.State, nl.Ends, nl.DNSName = StateReleased, e.Now(), ""
		e.store(ctx, &nl)
		return e.scopes[scopeID], was, nl, true
	}()
	if !ok {
		return Lease{}, store.ErrNotFound
	}
	e.persisted(ctx)
	if sc != nil && e.Hooks != nil && was.State == StateBound {
		e.Hooks.Ended(ctx, sc.Scope, was)
	}
	return nl, nil
}

// Sweep expires leases whose time is over and forgets old history.
func (e *Engine) Sweep(ctx context.Context) {
	now := e.Now()
	type ended struct {
		sc *dhcpconf.Scope
		l  Lease
	}
	var done []ended
	e.mu.Lock()
	for scopeID, m := range e.leases {
		sc := e.scopes[scopeID]
		for _, l := range m {
			switch {
			case (l.State == StateBound || l.State == StateOffered) && !now.Before(l.Ends):
				was := *l
				nl := *l
				nl.State, nl.DNSName = StateExpired, ""
				// Not a new change (same clock and owner, not sent): each node
				// expires its own copy, and a renewal done by the peer that we
				// did not get yet must win over this expiry.
				e.setLease(&nl)
				e.w.put(&nl)
				if was.State == StateBound && sc != nil {
					done = append(done, ended{sc.Scope, was})
					if e.OnEvent != nil {
						e.OnEvent(Event{Time: now, Kind: "expire", MAC: was.MAC, IP: was.IP.String(), Hostname: was.Hostname,
							ScopeID: sc.ID, ScopeName: sc.Name, Interface: deref(sc.Interface), Relay: was.GIAddr})
					}
				}
			case (l.State == StateExpired || l.State == StateReleased || l.State == StateDeclined) && now.Sub(l.Ends) > 30*24*time.Hour:
				e.dropLease(l)
				e.w.delete(scopeID, l.IP)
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
	e.mu.Unlock()
	e.persisted(ctx)
	// Forget the rate limit of "ignored" events once its window is over.
	e.ignored.Range(func(k, v any) bool {
		if now.Sub(v.(time.Time)) >= ignoredEvery {
			e.ignored.Delete(k)
		}
		return true
	})
	if e.Hooks != nil {
		for _, d := range done {
			if _, _, bound := e.boundNow(d.l); bound {
				continue // its device came back meanwhile: the records are its own
			}
			e.Hooks.Ended(ctx, d.sc, d.l)
		}
	}
}

// Scope returns the runtime scope (for the API).
func (e *Engine) Scope(id string) *dhcpconf.Scope {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.scopes[id]; s != nil {
		return s.Scope
	}
	return nil
}
