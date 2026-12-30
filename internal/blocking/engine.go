package blocking

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// hashSet is a compact set of domains: sorted 64-bit hashes (10 bytes per
// entry with the list index), so a million domains take about 10 MB.
type hashSet struct {
	keys []uint64
	vals []uint16
}

var seed = maphash.MakeSeed()

func hashOf(s string) uint64 { return maphash.String(seed, s) }

// hashedList is a parsed list reduced to the hashes of its domains: the
// texts would take several times more memory.
type hashedList struct{ deny, allow []uint64 }

func (p Parsed) hashed() *hashedList {
	h := &hashedList{deny: make([]uint64, len(p.Deny)), allow: make([]uint64, len(p.Allow))}
	for i, d := range p.Deny {
		h.deny[i] = hashOf(d)
	}
	for i, d := range p.Allow {
		h.allow[i] = hashOf(d)
	}
	for _, l := range []*[]uint64{&h.deny, &h.allow} { // a name repeated counts once
		slices.Sort(*l)
		*l = slices.Clip(slices.Compact(*l))
	}
	return h
}

type pair struct {
	k uint64
	v uint16
}

func buildSet(ps []pair) hashSet {
	// Stable: on duplicates the first list wins.
	slices.SortStableFunc(ps, func(a, b pair) int {
		switch {
		case a.k < b.k:
			return -1
		case a.k > b.k:
			return 1
		}
		return 0
	})
	h := hashSet{keys: make([]uint64, 0, len(ps)), vals: make([]uint16, 0, len(ps))}
	for i, p := range ps {
		if i > 0 && ps[i-1].k == p.k {
			continue
		}
		h.keys = append(h.keys, p.k)
		h.vals = append(h.vals, p.v)
	}
	return h
}

func (h *hashSet) get(s string) (uint16, bool) {
	k := hashOf(s)
	i, ok := slices.BinarySearch(h.keys, k)
	if !ok {
		return 0, false
	}
	return h.vals[i], true
}

// IfInfo describes the interface a local DNS address belongs to.
type IfInfo struct {
	Name string
	VLAN int
	// Prefix is the network of the address: it tells the interface of a
	// client given by its address only ("test a domain").
	Prefix netip.Prefix
}

type netPolicy struct {
	prefix   netip.Prefix
	enabled  bool
	schedule *Schedule
}

// rule is the setting of a VLAN or interface policy.
type rule struct {
	enabled  bool
	schedule *Schedule
}

// snapshot is the immutable blocking configuration.
type snapshot struct {
	deny, allow hashSet
	hashed      []*hashedList // lists deny and allow were built from
	manualDeny  map[string]bool
	manualAllow map[string]bool
	denyRe      []nameRegexp // manual rules too
	allowRe     []nameRegexp
	listNames   []string
	lists       int
	domains     int
	nets        []netPolicy // most specific first
	vlans       map[int]rule
	ifaces      map[string]rule
	rules       []svcRule // services blocked and safe search
	settings    Settings
	placed      bool // a policy or a rule is for a VLAN or an interface
}

// Engine decides whether a name is blocked. It is safe for concurrent use.
type Engine struct {
	enabled atomic.Bool
	snap    atomic.Pointer[snapshot]
	paused  atomic.Int64 // unix ms
	locals  atomic.Pointer[map[netip.Addr]IfInfo]
	Now     func() time.Time
	// Route returns the interface the answers to an address leave by
	// ("" = unknown). nil: the address asked tells instead (tests).
	Route func(netip.Addr) string

	routeMu sync.Mutex
	routes  map[netip.Addr]string // answers of Route, all since routed
	routed  time.Time

	queries, blocked, rewritten atomic.Uint64
	topMu                       sync.Mutex
	top                         map[string]uint64
}

// NewEngine returns a disabled engine.
func NewEngine() *Engine {
	e := &Engine{Now: time.Now, top: map[string]uint64{}}
	e.snap.Store(&snapshot{settings: DefaultSettings()})
	return e
}

// SetLocals maps the server's own addresses to their interface (for
// interface and VLAN policies).
func (e *Engine) SetLocals(m map[netip.Addr]IfInfo) { e.locals.Store(&m) }

// Enabled reports whether the module is on.
func (e *Engine) Enabled() bool { return e.enabled.Load() }

// PausedUntil returns the end of the pause (zero = not paused).
func (e *Engine) PausedUntil() time.Time {
	ms := e.paused.Load()
	if ms == 0 || e.Now().UnixMilli() >= ms {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

func (e *Engine) setPause(t time.Time) {
	if t.IsZero() {
		e.paused.Store(0)
	} else {
		e.paused.Store(t.UnixMilli())
	}
}

// The answers of Route are kept for routeTTL, maxRoutes at most.
const (
	routeTTL  = 30 * time.Second
	maxRoutes = 4096
)

func (e *Engine) routeTo(client netip.Addr) string {
	e.routeMu.Lock()
	defer e.routeMu.Unlock()
	now := e.Now()
	if d := now.Sub(e.routed); e.routes == nil || d < 0 || d > routeTTL || len(e.routes) >= maxRoutes {
		e.routes, e.routed = map[netip.Addr]string{}, now
	}
	name, ok := e.routes[client]
	if !ok {
		name = e.Route(client)
		e.routes[client] = name
	}
	return name
}

// origin tells where a query of client received on local comes from: the
// network of the server the client is on. The client chooses the address it
// asks: it does not count. A client that comes through a router (or whose
// network is on several interfaces) belongs to the interface the server
// answers it by. A link-local address exists on every interface: the zone of
// local tells the one it was received on.
func (e *Engine) origin(client, local netip.Addr) origin {
	o := origin{client: client}
	lp := e.locals.Load()
	if lp == nil {
		return o
	}
	place := func(inf IfInfo) origin {
		o.vlan, o.iface = inf.VLAN, inf.Name
		return o
	}
	named := func(name string) origin {
		for _, inf := range *lp {
			if name != "" && inf.Name == name {
				return place(inf)
			}
		}
		return o
	}
	if client.Is6() && client.IsLinkLocalUnicast() {
		if e.Route != nil || local.Zone() != "" {
			return named(local.Zone())
		}
		return place((*lp)[local])
	}
	a := e.localOf(client)
	if a.IsValid() {
		shared := false
		for _, inf := range *lp {
			shared = shared || inf.Prefix == (*lp)[a].Prefix && inf.Name != (*lp)[a].Name
		}
		if !shared || (e.Route == nil && (*lp)[local].Prefix != (*lp)[a].Prefix) {
			return place((*lp)[a])
		}
	}
	switch {
	case e.Route == nil:
		return place((*lp)[local])
	case e.snap.Load().placed: // else nobody needs it
		return named(e.routeTo(client))
	}
	return o
}

// policy tells whether the block lists apply to a client, and how precise
// the policy that decided is. A policy outside its hours is skipped: the
// next one that matches decides.
func (s *snapshot) policy(o origin, now time.Time) verdict {
	for _, n := range s.nets {
		if n.prefix.Contains(o.client) && n.schedule.ActiveAt(now) {
			return verdict{n.enabled, rankNetwork + n.prefix.Bits()}
		}
	}
	if o.vlan > 0 {
		if v, ok := s.vlans[o.vlan]; ok && v.schedule.ActiveAt(now) {
			return verdict{v.enabled, rankVLAN}
		}
	}
	if o.iface != "" {
		if v, ok := s.ifaces[o.iface]; ok && v.schedule.ActiveAt(now) {
			return verdict{v.enabled, rankInterface}
		}
	}
	return verdict{s.settings.DefaultEnabled, rankDefault}
}

// Decision explains a check.
type Decision struct {
	Blocked bool   `json:"blocked"`
	Reason  string `json:"reason"`
	Matched string `json:"matched"`
	// Rewrite: the name is not blocked but answered as an alias of this
	// host (safe search).
	Rewrite string `json:"rewrite"`
	// Other lists the service and safe search rules about this name that do
	// not apply to this client now (Explain only).
	Other []string `json:"other"`
}

// suffixes calls f for name and each parent ("a.b.c", "b.c", "c") until f
// returns true.
func suffixes(name string, f func(string) bool) bool {
	for n := name; n != ""; {
		if f(n) {
			return true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return false
		}
		n = n[i+1:]
	}
	return false
}

// decide tells whether name is blocked for a client, in this order: manual
// whitelist (always wins), manual blacklist, both with their expressions,
// blocked services, list
// exceptions (AdBlock "@@": they override the list filters), list filters.
// Each step looks at the name and its parents. Where the policies turn the
// blocking off, only the whitelist and the services are looked at.
func (s *snapshot) decide(name string, o origin, v verdict, now time.Time) Decision {
	name = plainName(name)
	var d Decision
	if suffixes(name, func(n string) bool {
		if s.manualAllow[n] {
			d = Decision{Reason: "liste blanche", Matched: n}
			return true
		}
		return false
	}) {
		return d
	}
	if re := matchRegexp(s.allowRe, name); re != "" {
		return Decision{Reason: "liste blanche", Matched: re}
	}
	if v.on && suffixes(name, func(n string) bool {
		if s.manualDeny[n] {
			d = Decision{Blocked: true, Reason: "liste noire", Matched: n}
			return true
		}
		return false
	}) {
		return d
	}
	if v.on {
		if re := matchRegexp(s.denyRe, name); re != "" {
			return Decision{Blocked: true, Reason: "liste noire", Matched: re}
		}
	}
	if d, ok := s.blockedService(name, o, v, now); ok {
		return d
	}
	if !v.on {
		return d
	}
	if suffixes(name, func(n string) bool {
		if i, ok := s.allow.get(n); ok {
			d = Decision{Reason: "exception de la liste « " + s.listName(i) + " »", Matched: n}
			return true
		}
		return false
	}) {
		return d
	}
	suffixes(name, func(n string) bool {
		if i, ok := s.deny.get(n); ok {
			d = Decision{Blocked: true, Reason: "liste « " + s.listName(i) + " »", Matched: n}
			return true
		}
		return false
	})
	return d
}

// Allowed reports whether name is in the manual whitelist: its CNAME
// targets are then not filtered either.
func (e *Engine) Allowed(name string) bool {
	s := e.snap.Load()
	name = plainName(name)
	return suffixes(name, func(n string) bool { return s.manualAllow[n] }) || matchRegexp(s.allowRe, name) != ""
}

func (s *snapshot) listName(i uint16) string {
	if int(i) < len(s.listNames) {
		return s.listNames[i]
	}
	return "?"
}

// Filter is called by the DNS server for each recursive query (and for
// CNAME targets of forwarded answers, with count=false). It returns whether
// to block and whether to answer with a null IP instead of NXDOMAIN.
func (e *Engine) Filter(name string, client, local netip.Addr, count bool) (blocked, nullIP bool) {
	if !e.enabled.Load() || !e.PausedUntil().IsZero() {
		return false, false
	}
	s, now := e.snap.Load(), e.Now()
	o := e.origin(client, local)
	v := s.policy(o, now)
	if !v.on && !slices.ContainsFunc(s.rules, func(r svcRule) bool { return r.applies(o, v, now) }) {
		return false, false
	}
	if count {
		e.queries.Add(1)
	}
	d := s.decide(name, o, v, now)
	if !d.Blocked {
		return false, false
	}
	e.blocked.Add(1)
	e.noteTop(d.Matched)
	return true, s.settings.ResponseMode == ModeNullIP
}

// Rewrite is called by the DNS server for the address queries of a name that
// is not blocked. It returns the host the name must be answered as an alias
// of (safe search), if any. A whitelisted name is left alone.
func (e *Engine) Rewrite(name string, client, local netip.Addr) (target string, ok bool) {
	if !e.enabled.Load() || !e.PausedUntil().IsZero() {
		return "", false
	}
	s := e.snap.Load()
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if _, known := safeHosts[name]; !known || len(s.rules) == 0 || e.Allowed(name) {
		return "", false
	}
	o, now := e.origin(client, local), e.Now()
	target, _, _ = s.safeTarget(name, o, s.policy(o, now), now)
	if target == "" {
		return "", false
	}
	e.rewritten.Add(1)
	return target, true
}

// Explain is the "test a domain" tool. client may be invalid: the policies
// are then not looked at, nor the rules of a given target. It returns the
// decision and whether it is the one this client gets.
func (e *Engine) Explain(name string, client netip.Addr) (Decision, bool) {
	s, now := e.snap.Load(), e.Now()
	o, v := origin{client: client}, verdict{true, rankDefault}
	if client.IsValid() {
		o = e.origin(client, e.localOf(client))
		v = s.policy(o, now)
	}
	d := s.decide(name, o, v, now)
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	if !d.Blocked && !e.Allowed(n) {
		if target, where, p := s.safeTarget(n, o, v, now); target != "" {
			d = Decision{Reason: "recherche sécurisée " + providerNames[p] + " (" + where + ")", Matched: n, Rewrite: target}
		}
	}
	d.Other = []string{}
	if !e.Allowed(n) {
		d.Other = s.otherRules(n, o, v, now)
	}
	if !d.Blocked && d.Rewrite == "" && !v.on {
		// What the lists would say, had the policy not turned them off.
		other := d.Other
		d = s.decide(name, o, verdict{true, v.rank}, now)
		d.Other = other
		return d, false
	}
	return d, true
}

// localOf returns the address of the server on the network of client. When
// several interfaces are on that network, always the same one: a VLAN first
// (it may have a rule of its own), then the lowest address.
func (e *Engine) localOf(client netip.Addr) netip.Addr {
	var best netip.Addr
	var of IfInfo
	if lp := e.locals.Load(); lp != nil {
		for a, inf := range *lp {
			if !inf.Prefix.IsValid() || !inf.Prefix.Contains(client) {
				continue
			}
			better := !best.IsValid()
			switch d := inf.Prefix.Bits() - of.Prefix.Bits(); {
			case better:
			case d != 0:
				better = d > 0
			case (inf.VLAN != 0) != (of.VLAN != 0):
				better = inf.VLAN != 0
			default:
				better = a.Less(best)
			}
			if better {
				best, of = a, inf
			}
		}
	}
	return best
}

const topMax = 5000

func (e *Engine) noteTop(d string) {
	e.topMu.Lock()
	defer e.topMu.Unlock()
	e.top[d]++
	if len(e.top) > topMax {
		// Drop the less blocked half.
		counts := make([]uint64, 0, len(e.top))
		for _, c := range e.top {
			counts = append(counts, c)
		}
		slices.Sort(counts)
		limit := counts[len(counts)/2]
		for k, c := range e.top {
			if c <= limit && k != d {
				delete(e.top, k)
			}
		}
	}
}

// TopEntry is one of the most blocked domains.
type TopEntry struct {
	Domain string `json:"domain"`
	Count  uint64 `json:"count"`
}

// Status is reported to the UI.
type Status struct {
	Enabled     bool       `json:"enabled"`
	Paused      bool       `json:"paused"`
	PausedUntil *time.Time `json:"pausedUntil"`
	Domains     int        `json:"domains"`
	Lists       int        `json:"lists"`
	Queries     uint64     `json:"queries"`
	Blocked     uint64     `json:"blocked"`
	Percent     float64    `json:"percent"`
	// Rewritten: answers forced to a safe search.
	Rewritten uint64     `json:"rewritten"`
	Top       []TopEntry `json:"top"`
}

// Status returns the state and statistics of this node.
func (e *Engine) Status(n int) Status {
	s := e.snap.Load()
	st := Status{Enabled: e.enabled.Load(), Domains: s.domains, Lists: s.lists,
		Queries: e.queries.Load(), Blocked: e.blocked.Load(), Rewritten: e.rewritten.Load(), Top: []TopEntry{}}
	if p := e.PausedUntil(); !p.IsZero() {
		p = p.UTC()
		st.Paused, st.PausedUntil = true, &p
	}
	if st.Queries > 0 {
		st.Percent = float64(int(float64(st.Blocked)/float64(st.Queries)*1000+0.5)) / 10
	}
	e.topMu.Lock()
	for d, c := range e.top {
		st.Top = append(st.Top, TopEntry{d, c})
	}
	e.topMu.Unlock()
	sort.Slice(st.Top, func(i, j int) bool {
		if st.Top[i].Count != st.Top[j].Count {
			return st.Top[i].Count > st.Top[j].Count
		}
		return st.Top[i].Domain < st.Top[j].Domain
	})
	if len(st.Top) > n {
		st.Top = st.Top[:n]
	}
	return st
}

// Config is what the manager loads into the engine.
type Config struct {
	Enabled  bool
	Settings Settings
	Pause    time.Time
	Lists    []NamedList
	Rules    []*Rule
	Policies []*Policy
	Services ServiceConfig
}

// NamedList is a parsed list with its name.
type NamedList struct {
	Name string
	Parsed
	hashed *hashedList // set instead of Parsed by the manager
}

// Load replaces the configuration.
func (e *Engine) Load(c Config) {
	e.setPause(c.Pause)
	s := &snapshot{settings: c.Settings, manualDeny: map[string]bool{}, manualAllow: map[string]bool{},
		vlans: map[int]rule{}, ifaces: map[string]rule{}, rules: compileRules(c.Services)}
	s.placed = slices.ContainsFunc(s.rules, func(r svcRule) bool { return r.vlan != 0 || r.iface != "" })
	for _, r := range c.Rules {
		d := r.Domain
		if isRegexp(d) {
			// Checked when it was added: an undo or a restore may still
			// bring more of them, or those of another version.
			if x, problem := compileRegexp(d); problem != "" || len(s.denyRe)+len(s.allowRe) >= maxRegexps {
				continue
			} else if r.Kind == "allow" {
				s.allowRe = append(s.allowRe, x)
			} else {
				s.denyRe = append(s.denyRe, x)
			}
			continue
		}
		if n, ok := NormalizeDomain(d); ok {
			d = n // saved before accented domains were converted
		}
		if r.Kind == "allow" {
			s.manualAllow[d] = true
		} else {
			s.manualDeny[d] = true
		}
	}
	for _, p := range c.Policies {
		switch p.TargetKind {
		case "network":
			if pf, err := netip.ParsePrefix(p.Target); err == nil {
				s.nets = append(s.nets, netPolicy{pf, p.Enabled, p.Schedule})
			}
		case "vlan":
			if v, err := strconv.Atoi(p.Target); err == nil {
				s.vlans[v] = rule{p.Enabled, p.Schedule}
			}
		case "interface":
			s.ifaces[p.Target] = rule{p.Enabled, p.Schedule}
		}
	}
	s.placed = s.placed || len(s.vlans)+len(s.ifaces) > 0
	sort.SliceStable(s.nets, func(i, j int) bool { return s.nets[i].prefix.Bits() > s.nets[j].prefix.Bits() })
	if c.Enabled {
		for i, l := range c.Lists {
			if i > 65535 {
				break
			}
			if l.hashed == nil {
				l.hashed = l.Parsed.hashed()
			}
			s.listNames = append(s.listNames, l.Name)
			s.hashed = append(s.hashed, l.hashed)
		}
		if old := e.snap.Load(); slices.Equal(old.hashed, s.hashed) {
			s.deny, s.allow = old.deny, old.allow // same lists: a rule, the pause...
		} else {
			var deny, allow []pair
			for i, l := range s.hashed {
				for _, k := range l.deny {
					deny = append(deny, pair{k, uint16(i)})
				}
				for _, k := range l.allow {
					allow = append(allow, pair{k, uint16(i)})
				}
			}
			s.deny, s.allow = buildSet(deny), buildSet(allow)
		}
		s.lists = len(c.Lists)
		s.domains = len(s.deny.keys) + len(s.manualDeny) + len(s.denyRe)
	}
	e.snap.Store(s)
	e.enabled.Store(c.Enabled)
}
