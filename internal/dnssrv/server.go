package dnssrv

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
	"github.com/prohand/leazone/internal/ratelimit"
)

// Sources of an answer (for the lookup tool and, later, query logs).
const (
	SourceLocal     = "local"
	SourceCache     = "cache"
	SourceStale     = "stale" // expired cache entry, the upstreams do not answer
	SourceForwarder = "forwarder"
	SourceRefused   = "refused"
	SourceBlocked   = "blocked"
	SourceError     = "error"
)

// Blocker decides whether a recursive query is blocked (ad blocking).
type Blocker interface {
	Filter(name string, client, local netip.Addr, count bool) (blocked, nullIP bool)
	// Allowed reports whether name is in the manual whitelist.
	Allowed(name string) bool
	// Rewrite returns the host a name must be answered as an alias of (safe
	// search), if any.
	Rewrite(name string, client, local netip.Addr) (target string, ok bool)
}

// QueryInfo describes an answered query (logs, statistics).
type QueryInfo struct {
	Time    time.Time
	Client  netip.Addr
	Name    string
	Type    uint16
	Rcode   int
	Source  string
	Latency time.Duration
	Answer  string // first answer, short form
}

// DNSSECConfig is the DNSSEC input of the engine.
type DNSSECConfig struct {
	Keys     map[string][]*dnssec.Key // signing keys by zone id (empty = no signing)
	NSECMode map[string]string        // "nsec" or "nsec3" by zone id
	Validate bool                     // validate forwarded answers
}

// state is the immutable configuration used to answer queries.
type state struct {
	zones     *zoneSet // as seen by a client without view
	views     viewSet
	fwd       *forwarders
	recursion []netip.Prefix
	recursive bool // resolve from the root servers instead of the global forwarders
	// rebind: refuse the private addresses given by the Internet, except for
	// the domains of rebindOK.
	doh      bool // answer DNS over HTTPS
	rebind   bool
	rebindOK []string
	dns64    *dns64 // nil = off

	transfers   map[string]transferRule // who may copy a zone, by zone name
	published   []PublishedZone
	secondaries map[string]*Secondary // by zone name
}

// upstreamFor reports whether a name not in the local zones can be resolved:
// a conditional forwarder, the global forwarders, or recursive resolution.
// local is true for a delegation inside a local zone, which the root
// servers do not know: recursive resolution does not count then.
func (st *state) upstreamFor(name string, local bool) bool {
	if len(st.fwd.pickConditional(name)) > 0 {
		return true
	}
	if st.recursive {
		return !local
	}
	return len(st.fwd.global) > 0
}

// Engine answers DNS queries and manages listeners.
type Engine struct {
	log   *slog.Logger
	port  int
	roots *x509.CertPool // nil = system roots (tests inject their own)

	st    atomic.Pointer[state]
	cache *cache
	sf    singleflight.Group
	iter  *iterator // recursive resolution

	mu        sync.Mutex
	listeners map[string]*listener // by IP

	blocker   Blocker
	observer  func(*QueryInfo)
	dnssecCfg atomic.Pointer[DNSSECConfig]
	viewsCfg  atomic.Pointer[[]*dnsconf.View]
	// Secondary zones, what a NOTIFY for one of them calls, and the limits
	// of the outgoing transfers.
	secondaryCfg atomic.Pointer[[]*Secondary]
	onNotify     func(zoneID string)
	xfrRate      *ratelimit.Limiter[zoneClient]
	xfrRecords   *ratelimit.Limiter[netip.Addr]
	xfrSlots     transferSlots
	sent         sentCopies // zones the secondaries hold (IXFR)

	sigs      *sigCache
	anchors   []*dns.DS
	validator atomic.Pointer[validator]
	signedWin atomic.Uint64 // inception of the signatures in use (0 = none)

	// Abuse limits: response rate per source network for clients outside
	// the recursion networks (UDP), recursive queries in flight, TCP
	// connections.
	rrl      *ratelimit.Limiter[netip.Prefix]
	slip     atomic.Uint64
	inflight chan struct{}
	clientMu sync.Mutex
	perCli   map[netip.Addr]int
	perNet   map[netip.Addr]int // by IPv6 /64
	lookups  chan struct{}      // of the lookup tool
	perUser  map[string]int     // idem, by user
	upstream chan struct{}      // resolutions running, those no client waits for included
	// Renewals of the cache running (see renew).
	prefetching chan struct{}
	tcp         *connLimits

	probing atomic.Bool // a ProbeForwarders call is running

	// Lines that any query can cause.
	// TLS is the configuration of DNS over TLS (nil: not offered), and DoTPort
	// its port. Set them before the first SetListeners.
	TLS      *tls.Config
	DoTPort  int
	dot      bool        // wanted (e.mu)
	dotConns *connLimits // its connections: apart, a flood there leaves the others alone

	resolveLog, bogusLog, rebindLog, transferLog, notifyLog, tsigLog logGate

	started  time.Time    // no update signed before is accepted (see checkTSIG)
	writable atomic.Int64 // idem, unix time this server may write since

	own atomic.Pointer[map[netip.Addr]bool] // addresses listened on

	// Dynamic updates: TSIG keys, signatures seen, what applies them.
	tsig       tsigState
	updater    Updater
	signatures UseSignature
	roleCheck  func()

	queries, local, forwarded, refused, failed, blocked, bogus, limited, updates, stale, prefetched atomic.Uint64
}

// Abuse limits.
const (
	// maxUDPSize caps UDP answers whatever the client's EDNS buffer size
	// (DNS flag day 2020: no IP fragmentation, smaller reflection).
	maxUDPSize = 1232
	// Response rate limiting, per /24 (IPv4) or /56 (IPv6), only for the
	// clients outside the recursion networks: beyond, every other answer is
	// replaced by an empty truncated one (a real client retries over TCP)
	// and the others are dropped.
	rrlRate  = 20
	rrlBurst = 40
	rrlKeys  = 65536
	// Recursive queries in flight (waiting for the forwarders), in all
	// and per client: beyond, SERVFAIL at once.
	maxInflight       = 1000
	maxInflightClient = 100
	// An IPv6 host has as many addresses as it wants in its /64: they cannot
	// take more than half of the slots.
	maxInflightNet = 500
	// From this many slots taken on, those left are for the clients with few
	// queries waiting (reservedFor at most), and no expired answer is
	// refreshed.
	reserveFrom = maxInflight * 3 / 4
	reservedFor = 10
	// Lookups of the test tool, all users together and for each. They never
	// count for the client whose view they take.
	maxToolLookups     = 20
	maxToolLookupsUser = 4
	// Aliases of one answer looked up in the block lists.
	maxFilteredCNAMEs = 16
)

// rrlKey is the source network a client is limited with.
func rrlKey(a netip.Addr) netip.Prefix {
	bits := 24
	if a.Is6() {
		bits = 56
	}
	p, _ := a.Prefix(bits)
	return p
}

// acquireRecursion takes a slot for a recursive query of client.
func (e *Engine) acquireRecursion(client netip.Addr) (release func(), ok bool) {
	select {
	case e.inflight <- struct{}{}:
	default:
		return nil, false
	}
	free, ok := e.countClient(client, len(e.inflight) > reserveFrom)
	if !ok {
		<-e.inflight
		return nil, false
	}
	return func() {
		free()
		<-e.inflight
	}, true
}

// countClient counts one more resolution for client, unless it has too many;
// scarce: few slots are left.
func (e *Engine) countClient(client netip.Addr, scarce bool) (free func(), ok bool) {
	network := clientKey(client)
	e.clientMu.Lock()
	defer e.clientMu.Unlock()
	n := e.perCli[client]
	if n >= maxInflightClient || scarce && n >= reservedFor || network != client && e.perNet[network] >= maxInflightNet {
		return nil, false
	}
	e.perCli[client]++
	if network != client {
		e.perNet[network]++
	}
	return func() {
		e.clientMu.Lock()
		defer e.clientMu.Unlock()
		if e.perCli[client]--; e.perCli[client] <= 0 {
			delete(e.perCli, client)
		}
		if network != client {
			if e.perNet[network]--; e.perNet[network] <= 0 {
				delete(e.perNet, network)
			}
		}
	}, true
}

// recursionSlot is the slot of one client query. It is only taken when an
// upstream is needed: the answers of the cache are given even to a client that
// has too many queries waiting.
type recursionSlot struct {
	client  netip.Addr
	tool    *toolQuery   // set for a query of the lookup tool
	release func()       // nil = not taken
	queries atomic.Int64 // left for the recursive resolver
	routed  int          // aliases followed out of the servers of the Internet
	// unanswered: the last question got no usable answer from the upstreams,
	// and nothing says that the name itself must fail (DNSSEC, limits).
	unanswered bool
}

// noAnswer sets unanswered, from what the upstreams gave.
func (s *recursionSlot) noAnswer(up *dns.Msg, err error) {
	if s == nil {
		return
	}
	if err != nil {
		s.unanswered = !errors.Is(err, errLimited) && !errors.Is(err, errBusy)
	} else if up != nil && up.Rcode != dns.RcodeSuccess && up.Rcode != dns.RcodeNameError {
		s.unanswered = up.Rcode != dns.RcodeServerFailure || unusable(up)
	}
}

type recursionSlotKey struct{}

type toolKey struct{} // context of a query of the lookup tool (*toolQuery)

// toolQuery is a query of the lookup tool.
type toolQuery struct {
	user    string // who asks ("" = no limit of its own)
	refused bool   // not resolved: too many lookups running
	why     error  // reason of the last slot refused
}

// Lookups refused by LookupAs.
var (
	ErrUserLookups = errors.New("Trop de recherches DNS en cours pour votre compte : attendez la fin des précédentes.")
	ErrLookups     = errors.New("Trop de recherches DNS en cours sur ce serveur : réessayez dans un instant.")
)

// takeSlot takes the slot of the query of ctx, once for all its lookups.
func (e *Engine) takeSlot(ctx context.Context) bool {
	s, _ := ctx.Value(recursionSlotKey{}).(*recursionSlot)
	if s == nil || s.release != nil {
		return true
	}
	acquire := func() (func(), bool) { return e.acquireRecursion(s.client) }
	if s.tool != nil {
		acquire = func() (func(), bool) { return e.acquireLookup(s.tool) }
	}
	release, ok := acquire()
	s.release = release
	return ok
}

// acquireLookup takes a slot for a query of the lookup tool.
func (e *Engine) acquireLookup(t *toolQuery) (release func(), ok bool) {
	e.clientMu.Lock()
	defer e.clientMu.Unlock()
	if t.user != "" && e.perUser[t.user] >= maxToolLookupsUser {
		t.why = ErrUserLookups
		return nil, false
	}
	select {
	case e.lookups <- struct{}{}:
	default:
		t.why = ErrLookups
		return nil, false
	}
	e.perUser[t.user]++
	return func() {
		e.clientMu.Lock()
		defer e.clientMu.Unlock()
		if e.perUser[t.user]--; e.perUser[t.user] <= 0 {
			delete(e.perUser, t.user)
		}
		<-e.lookups
	}, true
}

// countRefresh counts a resolution that may go on after the answer to the
// query of ctx (an expired answer was given instead).
func (e *Engine) countRefresh(ctx context.Context) (free func(), ok bool) {
	s, _ := ctx.Value(recursionSlotKey{}).(*recursionSlot)
	switch {
	case len(e.upstream) > reserveFrom:
		return nil, false
	case s == nil:
		return func() {}, true
	case s.tool != nil:
		return e.acquireLookup(s.tool)
	}
	return e.countClient(s.client, false)
}

func (s *recursionSlot) giveBack() {
	if s.release != nil {
		s.release()
	}
}

// handOver returns the slot of the query of ctx, which ends, for a resolution
// that goes on without it.
func handOver(ctx context.Context) (free func()) {
	s, _ := ctx.Value(recursionSlotKey{}).(*recursionSlot)
	if s == nil || s.release == nil {
		return func() {}
	}
	free, s.release = s.release, nil
	return free
}

// New creates an engine listening on the given port (53 in production).
func New(log *slog.Logger, port int) *Engine {
	e := &Engine{log: log, port: port, cache: newCache(), iter: newIterator(), listeners: map[string]*listener{}, sigs: newSigCache(),
		rrl: ratelimit.New[netip.Prefix](rrlRate, rrlBurst, rrlKeys), inflight: make(chan struct{}, maxInflight),
		xfrRate:    ratelimit.New[zoneClient](zoneTransferRate, zoneTransferBurst, 16384),
		xfrRecords: ratelimit.New[netip.Addr](transferRecords, transferRecordsBurst, 4096),
		upstream:   make(chan struct{}, maxInflight), prefetching: make(chan struct{}, maxPrefetch),
		lookups: make(chan struct{}, maxToolLookups), started: time.Now(),
		perCli: map[netip.Addr]int{}, perNet: map[netip.Addr]int{}, perUser: map[string]int{}, tcp: newConnLimits(maxTCPConns, maxTCPConnsPerIP)}
	e.tcp.outside = newConnLimits(maxTCPConnsOutside, maxTCPConnsPerIP)
	e.tcp.local = func(ip netip.Addr) bool { return e.mayRecurse(e.st.Load(), ip) }
	e.DoTPort = 853
	e.dotConns = newConnLimits(maxTCPConns, maxTCPConnsPerIP)
	e.iter.own = e.listensOn
	e.anchors, _ = ParseAnchors(RootAnchors)
	e.st.Store(&state{zones: &zoneSet{zones: map[string]*zoneData{}}, fwd: &forwarders{}})
	return e
}

// SetRootCAs replaces the trusted roots for DoT/DoH (tests only).
func (e *Engine) SetRootCAs(p *x509.CertPool) { e.roots = p }

// SetObserver installs a function called after each answer (before
// serving). It must not block.
func (e *Engine) SetObserver(f func(*QueryInfo)) { e.observer = f }

// SetBlocker installs the ad blocker (before serving).
func (e *Engine) SetBlocker(b Blocker) { e.blocker = b }

// SetTrustAnchors replaces the root trust anchors (tests only).
func (e *Engine) SetTrustAnchors(a []*dns.DS) { e.anchors = a }

// SetDNSSEC sets the DNSSEC configuration used by the next Load.
func (e *Engine) SetDNSSEC(c DNSSECConfig) { e.dnssecCfg.Store(&c) }

// NeedsResign reports whether signed zones should be reloaded to renew
// their signatures (the validity window moves every day).
func (e *Engine) NeedsResign(now time.Time) bool {
	w := e.signedWin.Load()
	inc, _ := sigWindow(now)
	return w != 0 && w != uint64(inc)
}

// Port is the DNS port.
func (e *Engine) Port() int { return e.port }

// Load applies a full configuration snapshot. It is cheap enough to call
// after every change (LAN-sized zones).
func (e *Engine) Load(zones []*dnsconf.Zone, recs map[string][]*dnsconf.Record, fwd []*dnsconf.Forwarder, st dnsconf.Settings) {
	old := e.st.Load()
	var nets []netip.Prefix
	for _, n := range st.RecursionNetworks {
		if p, err := netip.ParsePrefix(n); err == nil {
			nets = append(nets, p)
		}
	}
	e.cache.configure(st.CacheSize, st.CacheMinTTL, st.CacheMaxTTL, st.CacheNegativeMaxTTL, st.StaleFor(), st.Prefetch)
	var sg *signing
	c := e.dnssecCfg.Load()
	if c != nil && len(c.Keys) > 0 {
		now := time.Now()
		sg = &signing{keys: c.Keys, nsec: c.NSECMode, now: now, cache: e.sigs}
		e.sigs.begin()
		defer e.sigs.end()
		inc, _ := sigWindow(now)
		e.signedWin.Store(uint64(inc))
	} else {
		e.signedWin.Store(0)
	}
	zs := buildZones(zones, defaultRecords(recs), sg)
	var secondaries map[string]*Secondary
	if l := e.secondaryCfg.Load(); l != nil {
		secondaries = addSecondaries(zs, *l)
	}
	var views []*dnsconf.View
	if v := e.viewsCfg.Load(); v != nil {
		views = *v
	}
	e.st.Store(&state{zones: zs, views: buildViews(views, zones, recs, zs, sg), fwd: buildForwarders(fwd, old.fwd, e.roots, st.ForwarderMode == dnsconf.ForwarderFastest), recursion: nets,
		recursive: st.Recursive, doh: st.DoH, rebind: st.RebindProtection, rebindOK: st.RebindExceptions, dns64: newDNS64(st), secondaries: secondaries, transfers: transferRules(zones),
		published: publish(zones, zs, e.tsigKeys(), e.signedWin.Load())})
	e.sent.keep(e.st.Load().transfers)
	if old.recursive && !st.Recursive {
		e.iter.flush()
	}
	// Answers of the previous upstreams do not outlive a change.
	changed := []string{""}
	if old.recursive == st.Recursive {
		changed = changedDomains(old.fwd, e.st.Load().fwd)
	}
	stale := slices.Clone(changed)
	if st.Recursive {
		// The aliases that lead to a new local zone are followed there now.
		for name := range zs.zones {
			if old.zones == nil || old.zones.zones[name] == nil {
				stale = append(stale, name)
			}
		}
	}
	e.cache.flushAll(stale)
	if c == nil || !c.Validate {
		e.validator.Store(nil)
	} else if v := e.validator.Load(); v == nil || len(changed) > 0 || !slices.Equal(v.anchors, e.anchors) {
		// Otherwise the keys and verdicts already checked are kept.
		v := newValidator(e.anchors, func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
			m, _, _, err := e.forward(ctx, dns.Question{Name: name, Qtype: qtype, Qclass: dns.ClassINET}, true, true)
			return m, err
		})
		v.distrust = func(q dns.Question) { e.cache.distrust(q, true, true) }
		e.validator.Store(v)
	}
}

// ServeDNS implements dns.Handler.
func (e *Engine) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	e.queries.Add(1)
	client := addrOf(w.RemoteAddr())
	_, udp := w.RemoteAddr().(*net.UDPAddr)
	if udp && !e.mayRecurse(e.st.Load(), client) && !e.rrl.Allow(rrlKey(client)) {
		e.limited.Add(1)
		if e.slip.Add(1)%2 == 0 {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Truncated = true
			_ = w.WriteMsg(m)
		}
		return
	}
	if r.Opcode == dns.OpcodeUpdate {
		e.serveUpdate(w, r, client)
		return
	}
	if r.Opcode == dns.OpcodeNotify {
		e.serveNotify(w, r, client)
		return
	}
	if len(r.Question) == 1 && (r.Question[0].Qtype == dns.TypeAXFR || r.Question[0].Qtype == dns.TypeIXFR) && r.Opcode == dns.OpcodeQuery {
		e.serveTransfer(w, r, client, udp)
		return
	}
	// A signed query gets a signed answer: a secondary server signs its SOA
	// queries too.
	key, sign, ok := e.checkTSIG(w, r, new(dns.Msg).SetReply(r), client, false)
	if !ok {
		return
	}
	start := time.Now()
	local := addrOf(w.LocalAddr())
	if client.IsLinkLocalUnicast() {
		local = local.WithZone(zoneOf(w.RemoteAddr())) // the interface it is on
	}
	resp, src := e.handleFrom(context.Background(), r, client, local)
	if resp == nil {
		return
	}
	if !udp {
		size := dns.MaxMsgSize
		if key != nil {
			size -= tsigSize(key)
		}
		// Compressed if needed. TCP has nothing larger to offer: an answer
		// still too long fails, or the client would wait for it in vain.
		if resp.Truncate(size); resp.Truncated {
			e.failed.Add(1)
			ra := resp.RecursionAvailable
			resp, src = new(dns.Msg).SetRcode(r, dns.RcodeServerFailure), SourceError
			resp.RecursionAvailable = ra
			if r.IsEdns0() != nil {
				resp.SetEdns0(ednsSize, r.IsEdns0().Do())
			}
		}
	}
	e.observe(r, resp, client, src, start)
	if udp {
		size := dns.MinMsgSize
		if o := r.IsEdns0(); o != nil {
			size = min(int(max(o.UDPSize(), dns.MinMsgSize)), maxUDPSize)
		}
		if key != nil {
			size -= tsigSize(key)
		}
		resp.Truncate(size)
	}
	sign(resp)
	_ = w.WriteMsg(resp)
}

// observe tells the logs and the statistics about a query and its answer.
func (e *Engine) observe(r, resp *dns.Msg, client netip.Addr, src string, start time.Time) {
	if e.observer != nil && len(r.Question) == 1 {
		qi := &QueryInfo{Time: start, Client: client, Name: r.Question[0].Name, Type: r.Question[0].Qtype,
			Rcode: resp.Rcode, Source: src, Latency: time.Since(start)}
		for _, rr := range resp.Answer {
			if rr.Header().Rrtype == dns.TypeRRSIG {
				continue
			}
			qi.Answer = shortValue(rr)
			if rr.Header().Rrtype != r.Question[0].Qtype {
				qi.Answer = dns.TypeToString[rr.Header().Rrtype] + " " + qi.Answer
			}
			if len(qi.Answer) > 120 {
				qi.Answer = strings.Clone(qi.Answer[:120])
			}
			break
		}
		e.observer(qi)
	}
}

func addrOf(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// zoneOf returns the interface of a link-local address, which addrOf leaves out.
func zoneOf(a net.Addr) string {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.Zone
	case *net.TCPAddr:
		return v.Zone
	}
	return ""
}

// handle builds the response for a query from client. It returns the source.
func (e *Engine) handle(ctx context.Context, r *dns.Msg, client netip.Addr) (*dns.Msg, string) {
	return e.handleFrom(ctx, r, client, netip.Addr{})
}

// handleFrom is handle for a query received on the local address local.
func (e *Engine) handleFrom(ctx context.Context, r *dns.Msg, client, local netip.Addr) (*dns.Msg, string) {
	st := e.st.Load()
	ctx = withStaleTimer(ctx)
	slot := &recursionSlot{client: client}
	slot.tool, _ = ctx.Value(toolKey{}).(*toolQuery)
	slot.queries.Store(maxClientQueries)
	ctx = context.WithValue(ctx, recursionSlotKey{}, slot)
	defer slot.giveBack()
	if m, src := e.reverse64(ctx, st, r, client, local); m != nil {
		return m, src
	}
	m, src := e.answer(ctx, st, r, client, local, true)
	return e.synthesize(ctx, st, r, m, src, client, local)
}

// answer is handleFrom without DNS64. count is false for a question that no
// client asked: it is not in the statistics.
func (e *Engine) answer(ctx context.Context, st *state, r *dns.Msg, client, local netip.Addr, count bool) (*dns.Msg, string) {
	tally := func(c *atomic.Uint64) {
		if count {
			c.Add(1)
		}
	}
	slot, _ := ctx.Value(recursionSlotKey{}).(*recursionSlot)
	if slot != nil {
		slot.unanswered = false
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	var do bool
	if o := r.IsEdns0(); o != nil {
		do = o.Do()
		if o.Version() != 0 {
			m.SetRcode(r, dns.RcodeBadVers)
			m.SetEdns0(ednsSize, do)
			return m, SourceError
		}
	}
	var ede *dns.EDNS0_EDE
	finish := func(src string) (*dns.Msg, string) {
		if r.IsEdns0() != nil && m.IsEdns0() == nil {
			m.SetEdns0(ednsSize, do)
			if ede != nil {
				o := m.IsEdns0()
				o.Option = append(o.Option, ede)
			}
		}
		return m, src
	}
	if r.Opcode != dns.OpcodeQuery {
		m.Rcode = dns.RcodeNotImplemented
		return finish(SourceError)
	}
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		return finish(SourceError)
	}
	q := r.Question[0]
	if q.Qclass != dns.ClassINET && q.Qclass != dns.ClassANY {
		m.Rcode = dns.RcodeNotImplemented
		return finish(SourceError)
	}
	zones := st.zonesFor(client)
	// Without the RD bit, nothing is asked elsewhere: neither our own
	// iterative queries, sent back to us by a delegation, nor the servers of
	// others start a resolution here.
	mayRecurse := e.mayRecurse(st, client)
	recurse := mayRecurse && r.RecursionDesired

	// 1. Local zones answer everyone. A delegation inside a local zone is
	// only a referral for clients that may not recurse (or when no forwarder
	// serves it): the others get it resolved like any recursive query.
	if up, secure, src := e.parentDS(ctx, st, zones, m, q, recurse, r.CheckingDisabled, do, client, local); up != nil {
		if src == SourceForwarder {
			tally(&e.forwarded)
		}
		m.Answer, m.Ns = up.Answer, up.Ns
		m.AuthenticatedData = secure && (do || r.AuthenticatedData)
		return finish(src)
	}
	res := zones.answer(q.Name, q.Qtype, !mayRecurse)
	if res.authorized && !(res.referral && recurse && st.upstreamFor(q.Name, true)) {
		if res.expired {
			tally(&e.failed)
			m.Rcode = dns.RcodeServerFailure
			ede = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNotReady, ExtraText: errExpiredZone.Error()}
			return finish(SourceError)
		}
		tally(&e.local)
		// The target may be in a sub-zone delegated by a local zone: the root
		// servers do not know it (see upstreamFor).
		last := res.cnameOut == "" || !recurse || res.ref != nil && !st.upstreamFor(res.cnameOut, true)
		if last {
			res.end()
		}
		m.Authoritative = res.msg.Authoritative
		m.Rcode = res.msg.Rcode
		m.Answer, m.Ns, m.Extra = res.msg.Answer, res.msg.Ns, res.msg.Extra
		if do {
			zones.addDNSSEC(m, q.Name, q.Qtype)
		}
		if last {
			return finish(SourceLocal)
		}
		// A local CNAME points outside: resolve the target like a recursive
		// query (ad blocking, DNSSEC validation).
		target := dns.Question{Name: res.cnameOut, Qtype: q.Qtype, Qclass: q.Qclass}
		up, _, src, x, err := e.recurse(ctx, st, m, q, target, r.CheckingDisabled, do, client, local, false)
		slot.noAnswer(up, err)
		ede = x
		m.Authoritative = false
		if errors.Is(err, errLimited) {
			return finish(SourceLocal) // the local part of the chain only
		}
		if err != nil {
			// The target could not be resolved: the chain is incomplete.
			tally(&e.failed)
			m.Rcode = dns.RcodeServerFailure
			return finish(SourceError)
		}
		if up == nil {
			return finish(src) // blocked or bogus
		}
		m.Answer = append(m.Answer, up.Answer...)
		m.Ns = append(m.Ns, up.Ns...) // the target's SOA (NXDOMAIN, NODATA) and proofs
		m.Rcode = up.Rcode
		return finish(SourceLocal)
	}

	// 2. Recursion is limited to the allowed networks.
	if !recurse {
		tally(&e.refused)
		m.Rcode = dns.RcodeRefused
		m.RecursionAvailable = mayRecurse
		return finish(SourceRefused)
	}

	// 3. Ad blocking, cache or forwarders, DNSSEC validation.
	up, secure, src, x, err := e.recurse(ctx, st, m, q, q, r.CheckingDisabled, do, client, local, count)
	slot.noAnswer(up, err)
	ede = x
	if err != nil {
		if !errors.Is(err, errLimited) { // counted apart
			tally(&e.failed)
		}
		m.Rcode = dns.RcodeServerFailure
		return finish(SourceError)
	}
	if up == nil {
		return finish(src)
	}
	if src == SourceForwarder {
		tally(&e.forwarded)
	}
	m.Rcode = up.Rcode
	m.Answer, m.Ns = up.Answer, up.Ns
	for _, rr := range up.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			m.Extra = append(m.Extra, rr)
		}
	}
	// AD only when we validated it ourselves (RFC 6840 §5.8).
	m.AuthenticatedData = secure && (do || r.AuthenticatedData)
	return finish(src)
}

// parentDS asks elsewhere for the DS of a zone signed here whose parent is not
// local: only the parent has it (RFC 4035 §3.1.4.1), and a resolver that
// validates behind this server would refuse the whole zone if it was denied.
// nil: the local zone answers, also when the name does not exist elsewhere (an
// internal zone).
func (e *Engine) parentDS(ctx context.Context, st *state, zones *zoneSet, m *dns.Msg, q dns.Question, recurse, cd, do bool,
	client, local netip.Addr) (up *dns.Msg, secure bool, src string) {
	if q.Qtype != dns.TypeDS || !recurse || localOnly(q) != "" || !st.upstreamFor(q.Name, false) {
		return nil, false, ""
	}
	name := strings.ToLower(q.Name)
	if z := zones.zoneFor(name, q.Qtype); z == nil || z.name != name || z.sec == nil {
		return nil, false, ""
	}
	up, secure, src, _, err := e.recurse(ctx, st, m.Copy(), q, q, cd, do, client, local, false)
	if err != nil || up == nil || up.Rcode != dns.RcodeSuccess {
		return nil, false, ""
	}
	return up, secure, src
}

// recurse resolves q for a client allowed to recurse: ad blocking, cache or
// forwarders, DNSSEC validation (unless the client set CD) and CNAME
// cloaking. orig is the client's question (q itself, or the local name
// whose CNAME leads to q); count tells the blocker to count the query.
// It returns the upstream answer, without DNSSEC records when !do, and
// whether it was validated. A nil answer with a nil error means m was
// turned into the final answer (blocked name, bogus data) with ede.
//
// A whitelisted name is answered whatever its CNAME targets. The answers of
// a conditional forwarder are not validated: its domain is usually private
// (corp.local), so the public chain of trust would make it bogus.
func (e *Engine) recurse(ctx context.Context, st *state, m *dns.Msg, orig, q dns.Question, clientCD, do bool,
	client, local netip.Addr, count bool) (up *dns.Msg, secure bool, src string, ede *dns.EDNS0_EDE, err error) {
	allowed := e.blocker != nil && (e.blocker.Allowed(orig.Name) || e.blocker.Allowed(q.Name))
	if e.blocker != nil && (count || !allowed) { // a whitelisted name is still counted
		if blocked, null := e.blocker.Filter(q.Name, client, local, count); blocked {
			e.blocked.Add(1)
			return nil, false, SourceBlocked, blockedReply(m, orig, null), nil
		}
	}
	if e.blocker != nil && !allowed && rewritable(q.Qtype) {
		if target, ok := e.blocker.Rewrite(q.Name, client, local); ok {
			return e.rewrite(ctx, st, m, orig, q, target, clientCD, do, client, local)
		}
	}
	v := e.validator.Load()
	if len(st.fwd.pickConditional(q.Name)) > 0 {
		v = nil
	} else if zone := localOnly(q); st.recursive && zone != "" {
		return emptyZone(q, zone), false, SourceLocal, nil, nil
	}
	cd := clientCD
	if v != nil {
		cd = true // get the signed data even if the forwarder finds it bogus
	}
	var held *heldMsg
	up, held, src, err = e.forward(ctx, q, do || v != nil, cd)
	if err != nil {
		return nil, false, SourceError, nil, err
	}
	// An expired answer goes through the same checks as any other: a name
	// blocked since, or signatures expired since, are not served.
	if v != nil && !clientCD {
		if up.Rcode != dns.RcodeSuccess && up.Rcode != dns.RcodeNameError {
			up.Answer, up.Ns = nil, nil // an error: its records are not checked
		}
		status, why := v.checkCached(ctx, q, up, held)
		if status == vBogus {
			e.bogus.Add(1)
			if n, ok := e.bogusLog.pass(); ok {
				e.log.Info("DNSSEC: bogus answer", "name", q.Name, "type", dns.TypeToString[q.Qtype], "reason", why, "similar_not_logged", n)
			}
			m.Answer, m.Ns, m.Extra = nil, nil, nil
			m.Rcode = dns.RcodeServerFailure
			m.Authoritative, m.AuthenticatedData = false, false
			code := dns.ExtendedErrorCodeDNSBogus
			if why == errValidation.Error() { // nothing proven wrong
				code = dns.ExtendedErrorCodeDNSSECIndeterminate
			}
			return nil, false, SourceError, &dns.EDNS0_EDE{InfoCode: code, ExtraText: why}, nil
		}
		secure = status == vSecure
	}
	if e.blocker != nil && !allowed {
		// CNAME cloaking: a tracker hidden behind a CNAME is blocked too.
		seen := map[string]bool{}
		for _, rr := range up.Answer {
			if c, ok := rr.(*dns.CNAME); ok && !seen[strings.ToLower(c.Target)] {
				if len(seen) >= maxFilteredCNAMEs {
					return nil, false, SourceError, nil, errTooManyCNAMEs
				}
				seen[strings.ToLower(c.Target)] = true
				if blocked, null := e.blocker.Filter(c.Target, client, local, false); blocked {
					e.blocked.Add(1)
					return nil, false, SourceBlocked, blockedReply(m, orig, null), nil
				}
			}
		}
	}
	if st.rebind && len(st.fwd.pickConditional(q.Name)) == 0 && !st.mayBePrivate(orig.Name) && !st.mayBePrivate(q.Name) {
		if n := st.dropPrivate(up); n > 0 {
			secure = false // no longer the signed answer
			ede = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeFiltered, ExtraText: "adresse privée donnée par un serveur d'Internet"}
			if n, ok := e.rebindLog.pass(); ok {
				e.log.Warn("DNS : adresse privée donnée par Internet, retirée de la réponse. Si ce nom est à vous, ajoutez son domaine aux exceptions",
					"name", logName(q.Name), "client", client, "similar_not_logged", n)
			}
		}
	}
	if !do {
		up.Answer, up.Ns = stripDNSSEC(up.Answer, q.Qtype), stripDNSSEC(up.Ns, q.Qtype)
	}
	if src == SourceStale {
		e.stale.Add(1)
		ede = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeStaleAnswer, ExtraText: "les redirecteurs ne répondent pas"}
		if up.Rcode == dns.RcodeNameError {
			ede.InfoCode = dns.ExtendedErrorCodeStaleNXDOMAINAnswer
		}
	}
	if held.next != "" {
		if e.blocker != nil && e.blocker.Allowed(q.Name) {
			orig = q // it allows the rest of the chain too
		}
		return e.follow(ctx, st, m, orig, q, up, held.next, src, ede, clientCD, do, client, local)
	}
	return up, secure, src, ede, nil
}

// elsewhere tells the names that the servers of the Internet are not asked for:
// those of the local zones and of the conditional forwarders, and the private
// ones.
func (st *state) elsewhere(name string, qtype uint16) bool {
	if len(st.fwd.pickConditional(name)) > 0 || localOnly(dns.Question{Name: name, Qtype: qtype}) != "" {
		return true
	}
	// A sub-zone delegated by a local zone is not answered here: when it is a
	// public one, they are the only ones who know it.
	name = strings.ToLower(name)
	z := st.zones.find(name)
	return z != nil && (z.expired() || z.referral(name, qtype) == nil)
}

// maxRouted is how many times the aliases of a query may leave the servers of
// the Internet: two of them may lead to each other.
const maxRouted = 8

// errExpiredZone is returned for a name of a secondary zone without usable copy.
var errExpiredZone = errors.New("zone secondaire sans copie à jour")

// follow ends the answer up to q, whose aliases lead to name (see elsewhere),
// as if the client had asked for it: its view of the local zones, the
// conditional forwarders, the blocking. The result is as in recurse, never
// marked as validated: these names have no public chain of trust.
func (e *Engine) follow(ctx context.Context, st *state, m *dns.Msg, orig, q dns.Question, up *dns.Msg, name, src string,
	ede *dns.EDNS0_EDE, clientCD, do bool, client, local netip.Addr) (*dns.Msg, bool, string, *dns.EDNS0_EDE, error) {
	if slot, ok := ctx.Value(recursionSlotKey{}).(*recursionSlot); ok {
		if slot.routed++; slot.routed > maxRouted {
			return nil, false, SourceError, nil, errTooManyCNAMEs
		}
	}
	add := func(r *dns.Msg) {
		up.Answer = append(up.Answer, r.Answer...)
		up.Ns = append(up.Ns, r.Ns...)
		up.Extra = append(up.Extra, r.Extra...)
		up.Rcode = r.Rcode
	}
	zones := st.zonesFor(client)
	if res := zones.answer(name, q.Qtype, false); res.authorized && !(res.referral && st.upstreamFor(name, true)) {
		if res.expired {
			return nil, false, SourceError, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNotReady, ExtraText: errExpiredZone.Error()}, errExpiredZone
		}
		// Nobody to ask in a delegated sub-zone, as for a local alias.
		last := res.cnameOut == "" || res.ref != nil && !st.upstreamFor(res.cnameOut, true)
		if last {
			res.end()
		}
		if do {
			zones.addDNSSEC(res.msg, name, q.Qtype)
		}
		add(res.msg)
		if last {
			return up, false, src, ede, nil
		}
		name = res.cnameOut
	}
	r, _, from, x, err := e.recurse(ctx, st, m, orig, dns.Question{Name: name, Qtype: q.Qtype, Qclass: q.Qclass}, clientCD, do, client, local, false)
	if err != nil || r == nil {
		return nil, false, from, x, err // unreachable, blocked or bogus
	}
	if x != nil {
		ede = x
	}
	if from == SourceStale {
		src = from
	}
	add(r)
	return up, false, src, ede, nil
}

// blockedReply turns m into the answer for a blocked name.
func blockedReply(m *dns.Msg, q dns.Question, nullIP bool) *dns.EDNS0_EDE {
	m.Answer, m.Ns, m.Extra = nil, nil, nil
	m.Authoritative, m.AuthenticatedData = false, false
	if !nullIP {
		m.Rcode = dns.RcodeNameError
	} else {
		m.Rcode = dns.RcodeSuccess
		hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: 60}
		switch q.Qtype {
		case dns.TypeA:
			hdr.Rrtype = dns.TypeA
			m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero}}
		case dns.TypeAAAA:
			hdr.Rrtype = dns.TypeAAAA
			m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
		}
	}
	return &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: "bloqué par Leazone"}
}

func (e *Engine) mayRecurse(st *state, client netip.Addr) bool {
	for _, p := range st.recursion {
		if p.Contains(client) {
			return true
		}
	}
	return false
}

// staleAfter is how long a client waits for the upstreams when an expired
// answer is held (client response timer of RFC 8767 §5). The refresh goes on
// without it.
const staleAfter = 1800 * time.Millisecond

type staleTimerKey struct{}

// withStaleTimer starts the client response timer of a query. It is shared
// by the lookups the query needs (DNSSEC keys).
func withStaleTimer(ctx context.Context) context.Context {
	return context.WithValue(ctx, staleTimerKey{}, time.Now().Add(staleAfter))
}

func staleTimer(ctx context.Context) time.Duration {
	if t, ok := ctx.Value(staleTimerKey{}).(time.Time); ok {
		return max(time.Until(t), 0)
	}
	return staleAfter
}

// errBusy is returned when too many resolutions are running.
var errBusy = errors.New("trop de résolutions en cours")

// errLimited is returned when the client, or all of them, have too many
// recursive queries waiting.
var errLimited = errors.New("trop de requêtes récursives en attente")

// errTooManyCNAMEs is returned for an answer with more aliases than any real
// chain has.
var errTooManyCNAMEs = errors.New("trop d'alias dans la réponse")

// unusable reports an upstream answer that an expired one may replace: a
// SERVFAIL, except when the upstream says that DNSSEC validation failed
// (extended errors 5 to 12, RFC 8914): that name must fail.
func unusable(r *dns.Msg) bool {
	if r.Rcode != dns.RcodeServerFailure {
		return false
	}
	if o := r.IsEdns0(); o != nil {
		for _, opt := range o.Option {
			if x, ok := opt.(*dns.EDNS0_EDE); ok && x.InfoCode >= dns.ExtendedErrorCodeDNSSECIndeterminate &&
				x.InfoCode <= dns.ExtendedErrorCodeNSECMissing {
				return false
			}
		}
	}
	return true
}

// ask asks the upstreams for q and keeps the answer (a *heldMsg). gen and st
// are read by the caller, in this order (see forward).
func (e *Engine) ask(ctx context.Context, st *state, gen uint64, q dns.Question, do, cd bool) (any, error) {
	// A client served an expired answer no longer counts: the
	// resolutions left running are bounded here.
	select {
	case e.upstream <- struct{}{}:
		defer func() { <-e.upstream }()
	default:
		return nil, errBusy
	}
	qm := new(dns.Msg)
	qm.SetQuestion(q.Name, q.Qtype)
	qm.Question[0].Qclass = q.Qclass
	qm.RecursionDesired = true
	qm.CheckingDisabled = cd
	qm.SetEdns0(ednsSize, do)
	var r *dns.Msg
	var err error
	var next string
	if st.recursive && len(st.fwd.pickConditional(q.Name)) == 0 {
		r, next, err = e.iter.resolveUntil(ctx, qm, func(name string) bool { return st.elsewhere(name, q.Qtype) })
	} else {
		r, _, err = st.fwd.resolve(ctx, qm)
	}
	if err != nil {
		e.logResolveFailure(q, err)
		e.cache.refreshFailed(q, do, cd)
		return nil, err
	}
	if unusable(r) {
		e.cache.refreshFailed(q, do, cd)
	}
	h := hold(r)
	h.next = next
	e.cache.setIf(gen, q, do, cd, h)
	return h, nil
}

// maxPrefetch is how many answers of the cache are renewed at the same time.
// They only save time: when the server is busy, none is.
const maxPrefetch = 20

// renew asks again for an answer of the cache about to expire, for nobody in
// particular. It merges with the queries for the same name.
func (e *Engine) renew(st *state, gen uint64, q dns.Question, do, cd bool) {
	if len(e.upstream) > reserveFrom {
		return
	}
	select {
	case e.prefetching <- struct{}{}:
	default:
		return
	}
	slot := &recursionSlot{release: func() {}}
	slot.queries.Store(maxClientQueries)
	ctx := context.WithValue(context.Background(), recursionSlotKey{}, slot)
	ch := e.sf.DoChan(sharedKey(q, do, cd, gen), func() (any, error) { return e.ask(ctx, st, gen, q, do, cd) })
	e.prefetched.Add(1)
	go func() {
		<-ch
		<-e.prefetching
	}()
}

// sharedKey identifies the resolutions that can be merged.
func sharedKey(q dns.Question, do, cd bool, gen uint64) string {
	return cacheKey(q, do, cd) + "|" + strconv.FormatUint(gen, 10)
}

// forward answers from the cache or the upstreams, merging identical
// concurrent queries. When the upstreams fail or are slow, an expired cache
// entry is the answer (SourceStale). The message returned is a copy of the
// answer as received.
func (e *Engine) forward(ctx context.Context, q dns.Question, do, cd bool) (*dns.Msg, *heldMsg, string, error) {
	q.Name = dns.Fqdn(q.Name)
	// In this order: Load changes the upstreams, then flushes the cache. An
	// answer of the previous ones is never kept.
	gen := e.cache.generation()
	st := e.st.Load()
	if m, h, renew := e.cache.get(q, do, cd); m != nil {
		if renew {
			e.renew(st, gen, q, do, cd)
		}
		return m, h, SourceCache, nil
	}
	stale, old, wait := e.cache.stale(q, do, cd)
	if stale != nil && wait {
		return stale, old, SourceStale, nil
	}
	if !e.takeSlot(ctx) {
		if stale != nil {
			return stale, old, SourceStale, nil
		}
		e.limited.Add(1)
		if s, ok := ctx.Value(recursionSlotKey{}).(*recursionSlot); ok && s.tool != nil {
			s.tool.refused = true
		}
		return nil, nil, "", errLimited
	}
	free := func() {}
	if stale != nil {
		var ok bool
		if free, ok = e.countRefresh(ctx); !ok {
			return stale, old, SourceStale, nil // refreshed another time
		}
	}
	key := sharedKey(q, do, cd, gen)
	// The shared call serves every merged caller: it must not stop when
	// the first one goes away (an API request cancelled), so it runs on a
	// context detached from the caller's cancellation (resolve bounds it
	// with its own timeout). Each caller still stops waiting on its own.
	sctx := context.WithoutCancel(ctx)
	ch := e.sf.DoChan(key, func() (any, error) { return e.ask(sctx, st, gen, q, do, cd) })
	var timeout <-chan time.Time // never without an expired answer
	if stale != nil {
		t := time.NewTimer(staleTimer(ctx))
		defer t.Stop()
		timeout = t.C
	}
	// leave stops waiting: the resolution still counts for the client.
	leave := func() {
		go func() {
			<-ch
			free()
		}()
	}
	var res singleflight.Result
	select {
	case res = <-ch:
		free()
	case <-timeout:
		// The next clients do not wait either; a refresh that ends well
		// replaces the entry.
		e.cache.refreshFailed(q, do, cd)
		leave()
		return stale, old, SourceStale, nil
	case <-ctx.Done():
		if stale == nil {
			free = handOver(ctx)
		}
		leave()
		return nil, nil, "", ctx.Err()
	}
	if stale != nil && (res.Err != nil || unusable(res.Val.(*heldMsg).m)) {
		return stale, old, SourceStale, nil
	}
	if res.Err != nil {
		return nil, nil, "", res.Err
	}
	h := res.Val.(*heldMsg)
	return e.cache.first(q.Qtype, h), h, SourceForwarder, nil
}

// logResolveFailure logs a query no upstream answered, with the error of
// each one, at most once every resolveLogEvery (with the number of failures
// not logged since): when the Internet link is down, every query fails.
func (e *Engine) logResolveFailure(q dns.Question, err error) {
	if errors.Is(err, errNoForwarder) {
		return
	}
	skipped, ok := e.resolveLog.pass()
	if !ok {
		return
	}
	msg := "DNS: aucun redirecteur n'a répondu"
	if st := e.st.Load(); st.recursive && len(st.fwd.pickConditional(q.Name)) == 0 {
		msg = "DNS: résolution récursive impossible"
	}
	e.log.Warn(msg, "name", q.Name, "type", dns.TypeToString[q.Qtype],
		"err", err.Error(), "similar_failures_not_logged", skipped)
}

// logGate lets one line through every logEvery: the messages any query can
// cause must not push the others out of the logs, whose size is bounded.
type logGate struct{ last, skipped atomic.Int64 }

const logEvery = 10 * time.Second

// pass tells whether to log a line, and how many were left out since the last.
func (g *logGate) pass() (skipped int64, ok bool) {
	now := time.Now().UnixNano()
	last := g.last.Load()
	if now-last < int64(logEvery) || !g.last.CompareAndSwap(last, now) {
		g.skipped.Add(1)
		return 0, false
	}
	return g.skipped.Swap(0), true
}

// logName is a name chosen by a client, as written in the logs.
func logName(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// shortValue is the value of a record for the query log: the text of a large
// one is not made for its first characters.
func shortValue(rr dns.RR) string {
	if n := dns.Len(rr); n > 1024 || !printable(rr) {
		return fmt.Sprintf("(%d octets)", n)
	}
	return strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))
}

// printable tells whether the text of a record is made in a reasonable time:
// miekg/dns builds long lists of types or parameters in quadratic time.
func printable(rr dns.RR) bool {
	const most = 256
	switch v := rr.(type) {
	case *dns.NSEC:
		return len(v.TypeBitMap) <= most
	case *dns.NSEC3:
		return len(v.TypeBitMap) <= most
	case *dns.CSYNC:
		return len(v.TypeBitMap) <= most
	case *dns.SVCB:
		return len(v.Value) <= most
	case *dns.HTTPS:
		return len(v.Value) <= most
	case *dns.HIP:
		return len(v.RendezvousServers) <= most
	}
	return true
}

// recordText is the text of a record for the lookup tool.
func recordText(rr dns.RR) string {
	if !printable(rr) {
		return rr.Header().String() + shortValue(rr)
	}
	return rr.String()
}

// LookupResult is returned by Lookup (UI test tool).
type LookupResult struct {
	Rcode     string   `json:"rcode"`
	Source    string   `json:"source"`
	View      string   `json:"view,omitempty"` // view of the client
	Forwarder string   `json:"forwarder,omitempty"`
	LatencyMs float64  `json:"latencyMs"`
	Answers   []string `json:"answers"`
	Authority []string `json:"authority"`
}

// Lookup resolves a name as client would (view, recursion rights, blocking);
// the zero address is the host itself.
func (e *Engine) Lookup(ctx context.Context, name string, qtype uint16, client netip.Addr) LookupResult {
	res, _ := e.LookupAs(ctx, "", name, qtype, client)
	return res
}

// LookupAs is Lookup for a user, who can only have a few running: the slots of
// the tool are shared by all. The error is ErrUserLookups or ErrLookups.
func (e *Engine) LookupAs(ctx context.Context, user, name string, qtype uint16, client netip.Addr) (LookupResult, error) {
	if !client.IsValid() {
		client = netip.MustParseAddr("127.0.0.1")
	}
	client = client.Unmap()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	start := time.Now()
	tool := &toolQuery{user: user}
	r, src := e.handle(context.WithValue(ctx, toolKey{}, tool), q, client)
	res := LookupResult{Rcode: dns.RcodeToString[r.Rcode], Source: src, Answers: []string{}, Authority: []string{},
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000}
	for _, rr := range r.Answer {
		res.Answers = append(res.Answers, recordText(rr))
	}
	for _, rr := range r.Ns {
		res.Authority = append(res.Authority, recordText(rr))
	}
	st := e.st.Load()
	res.View = st.views.of(client).name
	if src == SourceForwarder && st.recursive && len(st.fwd.pickConditional(name)) == 0 {
		res.Forwarder = "résolution récursive (serveurs racine)"
	} else if src == SourceForwarder {
		if ups := st.fwd.pick(name); len(ups) > 0 {
			for _, u := range ups {
				if h := u.health(); h.Healthy && h.LastCheckAt != nil {
					res.Forwarder = u.label()
					break
				}
			}
		}
	}
	if tool.refused {
		return res, tool.why
	}
	return res, nil
}

// FlushCache empties the cache (name == "") or one name and its sub-names.
func (e *Engine) FlushCache(name string) int {
	if v := e.validator.Load(); v != nil {
		v.flush()
	}
	if name == "" {
		e.iter.flush()
	} else {
		e.iter.forget(name)
	}
	return e.cache.flush(name)
}

// TestForwarder tests a forwarder configuration with the engine's roots.
func (e *Engine) TestForwarder(ctx context.Context, f dnsconf.Forwarder) TestResult {
	u := newUpstream(f, e.roots)
	defer u.close()
	return testUpstream(ctx, u, false)
}

// TestSavedForwarder tests a saved forwarder. When it is the one in use,
// the test goes through its live connections and its result updates the
// health shown in the interface.
func (e *Engine) TestSavedForwarder(ctx context.Context, f dnsconf.Forwarder) TestResult {
	if u := e.st.Load().fwd.all[f.ID]; u != nil && sameUpstream(u.cfg, f) {
		return testUpstream(ctx, u, true)
	}
	return e.TestForwarder(ctx, f)
}

// ProbeForwarders checks the enabled forwarders whose health is stale
// (see needsProbe), in parallel. It returns once every probe is done; a
// call while another one runs returns at once.
func (e *Engine) ProbeForwarders(ctx context.Context) {
	if !e.probing.CompareAndSwap(false, true) {
		return
	}
	defer e.probing.Store(false)
	now := time.Now()
	fwd := e.st.Load().fwd
	compared := map[*link]bool{} // measured to be sorted
	if fwd.fastest && len(fwd.global) > 1 {
		for _, u := range fwd.global {
			compared[u.link] = true
		}
	}
	var wg sync.WaitGroup
	for _, u := range fwd.enabled() {
		if compared[u.link] && !u.needsMeasure(now) || !compared[u.link] && !u.needsProbe(now) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if compared[u.link] {
				u.measure(ctx)
				return
			}
			start := time.Now()
			r, err := u.exchange(ctx, probeQuery())
			if ctx.Err() == nil {
				u.record(probeErr(r, err), time.Since(start))
			}
		}()
	}
	wg.Wait()
}

func testUpstream(ctx context.Context, u *upstream, record bool) TestResult {
	start := time.Now()
	r, err := u.exchange(ctx, probeQuery())
	if record && ctx.Err() == nil {
		u.record(probeErr(r, err), time.Since(start))
	}
	res := TestResult{LatencyMs: float64(time.Since(start).Microseconds()) / 1000, Answers: []string{}}
	if err != nil {
		res.Error = humanError(err)
		return res
	}
	res.Rcode = dns.RcodeToString[r.Rcode]
	for _, rr := range r.Answer {
		res.Answers = append(res.Answers, rr.String())
	}
	res.OK = r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError
	if !res.OK {
		res.Error = "réponse " + res.Rcode
	}
	return res
}

// Stats summarizes the engine counters.
type Stats struct {
	Queries, Local, Forwarded, Refused, Failed uint64
	Blocked, Bogus                             uint64
	Limited                                    uint64 // dropped or refused by the abuse limits
	Updates                                    uint64 // dynamic updates received (RFC 2136)
	Stale                                      uint64 // expired cache entries served
	Prefetched                                 uint64 // cache entries renewed before they expired
	CacheEntries                               int
	CacheHits, CacheMisses                     uint64
}

// Stats returns the counters.
func (e *Engine) Stats() Stats {
	return Stats{Queries: e.queries.Load(), Local: e.local.Load(), Forwarded: e.forwarded.Load(),
		Refused: e.refused.Load(), Failed: e.failed.Load(),
		Blocked: e.blocked.Load(), Bogus: e.bogus.Load(), Limited: e.limited.Load(), Updates: e.updates.Load(), CacheEntries: e.cache.len(),
		Stale: e.stale.Load(), Prefetched: e.prefetched.Load(),
		CacheHits: e.cache.hits.Load(), CacheMisses: e.cache.misses.Load()}
}

// Health returns the health of every configured forwarder.
func (e *Engine) Health() map[string]Health {
	out := map[string]Health{}
	for id, u := range e.st.Load().fwd.all {
		out[id] = u.health()
	}
	return out
}

// ---- listeners ----

// ListenAddr is an IP to serve, with the interface it belongs to.
type ListenAddr struct {
	IP        netip.Addr
	Interface string
}

type listener struct {
	addr     ListenAddr
	udp, tcp *dns.Server
	dot      *dns.Server // DNS over TLS (nil when off)
	// closed when the serving goroutine of udp / tcp / dot has returned
	udpDone, tcpDone, dotDone chan struct{}
	udpErr, tcpErr, dotErr    string
	lastTry                   time.Time
}

// ListenerStatus is reported to the UI.
type ListenerStatus struct {
	Address   string `json:"address"`
	Protocol  string `json:"protocol"`
	Interface string `json:"interface"`
	State     string `json:"state"`
	Error     string `json:"error,omitempty"`
}

// SetListeners starts/stops servers so exactly the given IPs are served.
// Failed binds are retried by Retry (called periodically by the app).
func (e *Engine) SetListeners(addrs []ListenAddr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	want := map[string]ListenAddr{}
	for _, a := range addrs {
		if a.IP.Is6() && a.IP.IsLinkLocalUnicast() {
			continue // needs a zone index; not supported for listening
		}
		want[a.IP.String()] = a
	}
	own := map[netip.Addr]bool{}
	for _, a := range want {
		own[a.IP.Unmap()] = true
	}
	e.own.Store(&own)
	for ip, l := range e.listeners {
		if _, ok := want[ip]; !ok {
			l.stop()
			delete(e.listeners, ip)
			e.log.Info("DNS stopped listening", "ip", ip)
		}
	}
	for ip, a := range want {
		if l, ok := e.listeners[ip]; ok {
			l.addr = a
			if !e.dot {
				l.stopDoT()
			} else if l.dot == nil {
				e.start(l)
			}
			continue
		}
		l := &listener{addr: a}
		e.listeners[ip] = l
		e.start(l)
	}
}

// listensOn tells whether a is an address of this server.
func (e *Engine) listensOn(a netip.Addr) bool {
	own := e.own.Load()
	return own != nil && (*own)[a]
}

// Retry restarts listeners whose bind failed (port freed, address back...).
func (e *Engine) Retry() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, l := range e.listeners {
		if (l.udp == nil || l.tcp == nil || e.dot && l.dot == nil) && time.Since(l.lastTry) > 20*time.Second {
			e.start(l)
		}
	}
}

func (e *Engine) start(l *listener) {
	l.lastTry = time.Now()
	hostport := net.JoinHostPort(l.addr.IP.String(), strconv.Itoa(e.port))
	if l.udp == nil {
		pc, err := net.ListenPacket("udp", hostport)
		if err != nil {
			l.udpErr = bindError(err, l.addr.IP, e.port)
			e.log.Error("DNS listen failed", "addr", hostport, "proto", "udp", "err", l.udpErr)
		} else {
			l.udpErr = ""
			l.udp = &dns.Server{PacketConn: pc, Handler: e, UDPSize: ednsSize, TsigProvider: e.TsigProvider(),
				MsgAcceptFunc: AcceptMsg}
			l.udpDone = make(chan struct{})
			go serve(e.log, l.udp, l.udpDone)
		}
	}
	if l.tcp == nil {
		ln, err := net.Listen("tcp", hostport)
		if err != nil {
			l.tcpErr = bindError(err, l.addr.IP, e.port)
			e.log.Error("DNS listen failed", "addr", hostport, "proto", "tcp", "err", l.tcpErr)
		} else {
			l.tcpErr = ""
			l.tcp = &dns.Server{Listener: e.tcp.wrap(ln), Handler: e, ReadTimeout: 5 * time.Second, IdleTimeout: func() time.Duration { return 10 * time.Second },
				TsigProvider: e.TsigProvider(), MsgAcceptFunc: AcceptMsg}
			l.tcpDone = make(chan struct{})
			go serve(e.log, l.tcp, l.tcpDone)
		}
	}
	if e.dot && l.dot == nil {
		e.startDoT(l)
	}
	if l.udp != nil && l.tcp != nil {
		e.log.Info("DNS listening", "addr", hostport, "interface", l.addr.Interface)
	}
}

func serve(log *slog.Logger, s *dns.Server, done chan struct{}) {
	defer close(done)
	if err := s.ActivateAndServe(); err != nil {
		log.Debug("DNS server stopped", "err", err)
	}
}

// stop releases the sockets. Shutdown fails ("server not started") while
// the serving goroutine has not reached ActivateAndServe yet: the socket is
// then closed here, and that goroutine stops on the closed socket. Either
// way stop waits for the serving goroutine: while it still uses the socket
// (setting options, reading), the kernel closes it only after that use, and
// the port would still be bound for a moment after stop returns.
func (l *listener) stop() {
	if l.udp != nil {
		if err := l.udp.Shutdown(); err != nil {
			_ = l.udp.PacketConn.Close()
		}
		waitServe(l.udpDone)
	}
	if l.tcp != nil {
		if err := l.tcp.Shutdown(); err != nil {
			_ = l.tcp.Listener.Close()
		}
		waitServe(l.tcpDone)
	}
	l.stopDoT()
}

// waitServe waits for a serving goroutine to return, at most a few seconds
// (a UDP read in progress ends at its 2 s read timeout).
func waitServe(done chan struct{}) {
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// Close stops every listener.
func (e *Engine) Close() {
	e.SetListeners(nil)
}

// Listeners reports the state of each listener, sorted by address.
func (e *Engine) Listeners() []ListenerStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []ListenerStatus
	for _, l := range e.listeners {
		hp := net.JoinHostPort(l.addr.IP.String(), strconv.Itoa(e.port))
		for _, p := range []struct {
			proto string
			ok    bool
			err   string
		}{{"udp", l.udp != nil, l.udpErr}, {"tcp", l.tcp != nil, l.tcpErr}} {
			s := ListenerStatus{Address: hp, Protocol: p.proto, Interface: l.addr.Interface, State: "listening"}
			if !p.ok {
				s.State, s.Error = "error", p.err
			}
			out = append(out, s)
		}
		if e.dot {
			s := ListenerStatus{Address: net.JoinHostPort(l.addr.IP.String(), strconv.Itoa(e.DoTPort)), Protocol: "dot", Interface: l.addr.Interface, State: "listening"}
			if l.dot == nil {
				s.State, s.Error = "error", l.dotErr
			}
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		return out[i].Protocol > out[j].Protocol
	})
	return out
}

// bindError explains a bind failure in French, with the usual fix.
func bindError(err error, ip netip.Addr, port int) string {
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return fmt.Sprintf("le port %d est déjà utilisé sur %s par un autre programme (autre serveur DNS, dnsmasq, "+
			"ou systemd-resolved s'il écoute sur toutes les adresses : mettez DNSStubListener=no dans "+
			"/etc/systemd/resolved.conf puis systemctl restart systemd-resolved). Vérifiez avec : ss -lntup | grep ':%d '",
			port, ip, port)
	case errors.Is(err, syscall.EACCES):
		return fmt.Sprintf("permission refusée pour le port %d : ajoutez la capability NET_BIND_SERVICE au conteneur", port)
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return fmt.Sprintf("l'adresse %s n'existe pas sur cet hôte", ip)
	}
	return err.Error()
}
