// Package cluster runs a Leazone node in high availability: heartbeats,
// primary election with the witness, config/state/lease replication,
// virtual IP and return of the original primary.
package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/keyex"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/stats"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/version"
	"github.com/prohand/leazone/internal/vip"
)

// Settings are the cluster settings (replicated, settings key "cluster").
type Settings struct {
	HeartbeatMs      int    `json:"heartbeatMs"`
	FailCount        int    `json:"failCount"`
	LeaseMs          int    `json:"leaseMs"`
	FailbackMode     string `json:"failbackMode"` // auto | manual
	FailbackDelaySec int    `json:"failbackDelaySec"`
	DHCPMode         string `json:"dhcpMode"` // load-balancing | active-passive
}

// SettingsKey is the settings table key.
const SettingsKey = "cluster"

// DefaultSettings are used until changed in the UI.
func DefaultSettings() Settings {
	return Settings{HeartbeatMs: 1000, FailCount: 3, LeaseMs: 6000, FailbackMode: "auto", FailbackDelaySec: 300, DHCPMode: "load-balancing"}
}

// Validate checks the settings. It returns field -> message.
func (s *Settings) Validate() map[string]string {
	e := map[string]string{}
	if s.HeartbeatMs < 100 || s.HeartbeatMs > 10000 {
		e["heartbeatMs"] = "entre 100 et 10000 ms"
	}
	if s.FailCount < 2 || s.FailCount > 20 {
		e["failCount"] = "entre 2 et 20"
	}
	if s.LeaseMs < s.minLeaseMs() || s.LeaseMs > 60000 {
		e["leaseMs"] = fmt.Sprintf("entre %d et 60000 ms : au moins le délai de détection, et 5 intervalles de heartbeat", s.minLeaseMs())
	}
	if s.FailbackMode != "auto" && s.FailbackMode != "manual" {
		e["failbackMode"] = "auto ou manual"
	}
	if s.FailbackDelaySec < 0 || s.FailbackDelaySec > 86400 {
		e["failbackDelaySec"] = "entre 0 et 86400 secondes"
	}
	if s.DHCPMode != "load-balancing" && s.DHCPMode != "active-passive" {
		e["dhcpMode"] = "load-balancing ou active-passive"
	}
	return e
}

// minLeaseMs is the shortest witness lease: at least the detection delay,
// and above the margin a primary keeps before its lease ends (leaseMargin,
// 3 heartbeats) by two renewals, or a single late renewal would make it
// give up its role.
func (s *Settings) minLeaseMs() int {
	return max(2000, s.HeartbeatMs*s.FailCount, 5*s.HeartbeatMs)
}

// Deps are the parts of the node the cluster drives.
type Deps struct {
	Config *config.Config
	DB     *store.DB
	Repl   *repl.Store
	Box    *secrets.Box
	NodeID string
	Log    *slog.Logger
	// ConfigApplied reloads every runtime component after replicated changes.
	ConfigApplied func(ctx context.Context)
	// WrapDEK seals a data key received from the primary for storage in meta
	// (local master key).
	WrapDEK func(dek []byte) string
	DHCP    *dhcpsrv.Engine
	DHCP6   *dhcp6.Engine // nil: no DHCPv6 leases here
	VIP     *vip.Manager
	VLANs   func() []string
	Audit   func(ctx context.Context, action, target string, details map[string]any)
	Pinger  interface {
		InUse(ctx context.Context, ip netip.Addr) bool
	}
	// StatsHours returns the hourly statistics of this node in [from, to)
	// (unix seconds), for the cluster-wide statistics of the peers.
	StatsHours func(ctx context.Context, from, to int64) ([]stats.Hour, error)
	// SaveKeys stores the cluster key of this node and the change in progress
	// (nil: none). nil: the key comes from the environment, it cannot change.
	SaveKeys func(ctx context.Context, key string, change *config.KeyChange, changedAt time.Time) error
}

type peer struct {
	addr    string
	status  proto.NodeStatus
	lastOK  time.Time // last successful outgoing heartbeat
	lastIn  time.Time // last incoming heartbeat
	latency time.Duration
	lastErr string
	acked   uint64 // follower position confirmed by its pulls
	ackedAt time.Time
	compat  compatibility
	// mismatch: the peer runs but refuses our certificates or we refuse
	// its own (other cluster key or protocol version): nothing can be
	// exchanged, not even the DHCP leases.
	mismatch bool
	hashes   map[string]string
	// nodeID is the last node ID seen at this address (persisted): it
	// changes when the peer is reinstalled.
	nodeID string
	// Full lease exchange: needed after the peer was down, incompatible or
	// restarted; retried until it succeeds.
	needExchange  bool
	exchanging    bool
	exchangeAfter time.Time
	// The same for the state (sessions, audit log, history...), apart: its
	// size or a failure must not hold back the DHCP leases.
	needState    bool
	statePulling bool
	stateAfter   time.Time
	// unknownSince: first exchange of the current round that found leases
	// of scopes unknown here (configuration behind).
	unknownSince time.Time
	// Key exchange of the last connection to this peer, and of the last one
	// from it.
	keyexOut, keyexIn *keyex.Info
}

type compatibility struct {
	ok      bool   // can sync leases/state
	config  bool   // can sync config (same schema and version line)
	message string // shown in the UI when not fully compatible
}

// Node is a cluster member.
type Node struct {
	d Deps
	// keys are the cluster keys in use, replaced as a whole (see keys.go).
	// keyMu: one change at a time.
	keys    atomic.Pointer[keyring]
	keyMu   sync.Mutex
	keyWake chan struct{}
	keyWait string // what the change of the key waits for (n.mu)
	// client talks to the peers (node CA, server must be "node:<id>");
	// wclient talks to the witness (witness CA, server must be "witness"),
	// with the certificate it asks for (see pki).
	client   *http.Client
	wclient  *http.Client
	started  time.Time
	witnessM string // container | ping | none

	settings atomic.Pointer[Settings] // read without n.mu (used under it)

	mu          sync.Mutex
	role        proto.Role
	epoch       uint64
	primaryID   string
	primaryURL  string
	peers       map[string]*peer // by cluster address
	lastPrimary time.Time        // last time a live primary was seen
	witness     witnessState
	partnerDown bool
	handingOff  bool
	frozen      string // non-empty: config writes blocked (mixed versions)
	inSyncSince time.Time
	// lagSeq: position of this node at lagSince, that the original primary has
	// not reached yet since then (see maybeFailback).
	lagSeq   uint64
	lagSince time.Time
	// pingSeen: a ping witness answered since this node became primary.
	// Before that, no answer says nothing about the network of the node (no
	// NET_RAW right, address down, role taken by hand because of it).
	pingSeen bool
	pingMiss int // pings without an answer in a row
	// pingLost: this node saw itself isolated, or could not tell. pingBack:
	// a ping answered again since then.
	pingLost    bool
	pingBack    time.Time
	yieldSince  time.Time // since when the other node is left the role (see yielding)
	forceResync bool
	blocked     string // last reason the node could not promote
	lastApplied time.Time
	syncMu      sync.Mutex
	// promoteMu serializes the two ways to become primary: the election
	// (asFollower) and a planned handoff from the peer, so a node is not
	// promoted twice (one extra epoch) when both happen together.
	promoteMu sync.Mutex
	// writeMu: config writes hold it shared from the Writable check to
	// their commit (BeginWrite); losing the primary role takes it
	// exclusively before journaling stops, so no write in progress on the
	// primary ends up unjournaled.
	writeMu sync.RWMutex
	// shipSem serializes lease shipping (one slot); acquired with a
	// deadline so the DHCPACK path never waits for a slow shipment.
	shipSem      chan struct{}
	shipSem6     chan struct{} // the same for the DHCPv6 leases
	appliedNotif chan struct{}
	shipErrAt    time.Time // last shipState error logged (shipLoop only)
	// recordingOn: turning journaling off failed when the node lost the
	// primary role (retried by asFollower).
	recordingOn bool
	// synced is the last position known to be on the disk (see durable), and
	// syncDB what puts it there.
	synced position
	syncDB func() error
	// round is when the current round of decide started, zero between two and
	// while it pings the witness (an address that does not answer takes time,
	// and says nothing about the database).
	round time.Time
	// failbackAfter: no automatic failback before (the last one could not work).
	failbackAfter time.Time
	failbackRetry time.Duration // the constant of that name, shorter in a test
	// heardRound: a first heartbeat round has completed, so the node knows
	// whether its peers are up (and which ones still need a full exchange).
	heardRound bool
}

type witnessState struct {
	reachable bool
	lastOK    time.Time // last successful renew (we sent it at this time)
	lease     int64     // duration asked for then, in ms: the setting may change since
	lastErr   string
	refusal   string // it answers, but does not extend our lease (see witnessCall)
	state     proto.WitnessState
	protected *bool // proto.LeaseResponse.Protected; nil: no answer yet
	keyex     *keyex.Info
	// The keys of the witness, see proto.LeaseResponse.
	key, nextKey string
	keyFileOld   bool
	p384         bool
}

// position is a place in the history of the configuration.
type position struct{ epoch, seq uint64 }

// New prepares a node; Start runs it.
func New(d Deps) (*Node, error) {
	keys, err := newKeyring(d.NodeID, d.Config.ClusterKey, d.Config.KeyChange, d.Config.KeyChangedAt)
	if err != nil {
		return nil, err
	}
	if pki.WeakKey(d.Config.ClusterKey) {
		d.Log.Warn("the cluster key looks weak: use 32 random bytes (leazone cluster gen-key), see the README")
	}
	n := &Node{d: d, keyWake: make(chan struct{}, 1), started: time.Now(), role: proto.RoleJoining, failbackRetry: failbackRetry, peers: map[string]*peer{},
		appliedNotif: make(chan struct{}, 1), shipSem: make(chan struct{}, 1), shipSem6: make(chan struct{}, 1)}
	n.keys.Store(keys)
	n.syncDB = d.DB.SyncWAL
	if d.VIP != nil {
		// Gone before the other node takes it, one second of delay of the
		// kernel included.
		d.VIP.Life = func() time.Duration { return n.isolatedAfter() - n.interval() }
	}
	def := DefaultSettings()
	n.settings.Store(&def)
	n.client = &http.Client{Transport: keyTransport(func() *http.Transport { return n.keys.Load().nodes }),
		Timeout: 10 * time.Second, CheckRedirect: noRedirect}
	n.wclient = &http.Client{Transport: keyTransport(func() *http.Transport { return n.keys.Load().witness }),
		Timeout: 10 * time.Second, CheckRedirect: noRedirect}
	for _, a := range d.Config.Peers {
		if a == d.Config.ClusterAddr {
			n.dropSelf(a)
			continue
		}
		n.peers[a] = &peer{addr: a, needExchange: true, needState: true}
	}
	switch {
	case strings.HasPrefix(d.Config.Witness, "https://"):
		n.witnessM = "container"
	case strings.HasPrefix(d.Config.Witness, "ping:"):
		n.witnessM = "ping"
	default:
		n.witnessM = "none"
	}
	if v, _ := d.DB.Meta(context.Background(), "cluster_nodes"); v != "" {
		n.loadNodeIDs(v)
	}
	// Before the DHCP servers start (they read the hooks without a lock):
	// no peer is alive yet, so they return at once until Start.
	if d.DHCP != nil {
		d.DHCP.Sync = n.syncLeasesNow
	}
	if d.DHCP6 != nil {
		d.DHCP6.Sync = n.syncLeases6Now
	}
	return n, nil
}

// dropSelf leaves out of the peers an address that is the one of this node
// (n.mu held, or not started). Its own answers would count as a live peer: cut
// from the other node and from the witness, it would stay primary forever.
func (n *Node) dropSelf(addr string) {
	delete(n.peers, addr)
	n.log().Warn("LEAZONE_CLUSTER_PEERS lists the address of this node: entry ignored, keep only the other nodes", "addr", addr)
}

// loadNodeIDs restores the node ID last seen at each peer address
// ("addr=id,..."), so the DHCP split is right before the first heartbeat.
// The older format (a bare list of IDs, never purged) is only used when it
// designates the single configured peer unambiguously.
func (n *Node) loadNodeIDs(v string) {
	var legacy []string
	for _, e := range strings.Split(v, ",") {
		addr, id, ok := strings.Cut(e, "=")
		if !ok {
			if e != "" && e != n.d.NodeID {
				legacy = append(legacy, e)
			}
			continue
		}
		if p := n.peers[addr]; p != nil {
			p.nodeID = id
		}
	}
	if len(legacy) == 1 && len(n.peers) == 1 {
		for _, p := range n.peers {
			if p.nodeID == "" {
				p.nodeID = legacy[0]
			}
		}
	}
}

// saveNodeIDs persists the node ID of each configured peer (n.mu held).
func (n *Node) saveNodeIDs() {
	var list []string
	for _, p := range n.peers {
		if p.nodeID != "" {
			list = append(list, p.addr+"="+p.nodeID)
		}
	}
	sort.Strings(list)
	_ = n.d.DB.SetMeta(context.Background(), "cluster_nodes", strings.Join(list, ","))
}

func (n *Node) log() *slog.Logger { return n.d.Log }

// loadSettings reads the replicated cluster settings.
func (n *Node) loadSettings(ctx context.Context) {
	st := DefaultSettings()
	if _, err := n.d.DB.GetSetting(ctx, SettingsKey, &st); err != nil {
		n.log().Warn("cluster settings", "err", err)
	}
	if errs := st.Validate(); len(errs) == 1 && errs["leaseMs"] != "" && st.LeaseMs < st.minLeaseMs() {
		// Saved by an older version, which allowed a lease within the margin.
		n.log().Warn("cluster witness lease too short, raised", "leaseMs", st.LeaseMs, "min", st.minLeaseMs())
		st.LeaseMs = st.minLeaseMs()
	}
	if len(st.Validate()) > 0 {
		st = DefaultSettings()
	}
	n.settings.Store(&st)
}

// Settings returns the current settings.
func (n *Node) Settings() Settings { return *n.settings.Load() }

func (n *Node) interval() time.Duration {
	return time.Duration(n.Settings().HeartbeatMs) * time.Millisecond
}

func (n *Node) deadAfter() time.Duration {
	s := n.Settings()
	return time.Duration(s.HeartbeatMs*s.FailCount) * time.Millisecond
}

func (n *Node) leaseDur() time.Duration {
	return time.Duration(n.Settings().LeaseMs) * time.Millisecond
}

// leaseGranted notes the lease that the witness granted to a request sent at
// sent (n.mu held).
func (n *Node) leaseGranted(sent time.Time, ms int64) {
	n.witness.lastOK, n.witness.lease, n.witness.reachable, n.witness.lastErr = sent, ms, true, ""
}

// leaseHeld is the duration of the lease this node holds: the one asked for,
// a longer setting only counts from the next renewal (n.mu held).
func (n *Node) leaseHeld() time.Duration {
	if n.witness.lease == 0 {
		return n.leaseDur()
	}
	return time.Duration(n.witness.lease) * time.Millisecond
}

// Start opens the cluster port and runs the loops until ctx is done.
func (n *Node) Start(ctx context.Context) error {
	// Until elected, a node never journals local config writes.
	epoch, _, err := n.d.Repl.Position(ctx)
	if err != nil {
		return err
	}
	n.epoch = epoch
	if v, err := n.d.DB.Meta(ctx, store.MetaResync); err != nil {
		return err
	} else if v != "" {
		n.forceResync = true // older schema meanwhile: rows may be missing
	}
	if err := n.d.Repl.SetRecording(ctx, false, epoch); err != nil {
		return err
	}
	n.loadSettings(ctx)
	// A node starts as non-primary: remove a VIP left on the host interface
	// by a previous run that crashed while primary.
	if n.d.VIP != nil {
		_ = n.d.VIP.Down()
	}
	if err := n.serve(ctx); err != nil {
		return err
	}
	n.applyDHCPPolicy()
	go n.loop(ctx, n.heartbeats)
	go n.loop(ctx, n.decide)
	go n.watch(ctx)
	go n.follow(ctx)
	go n.shipLoop(ctx)
	go n.keyLoop(ctx)
	n.log().Info("cluster node started", "node", n.d.Config.NodeName, "addr", n.d.Config.ClusterAddr,
		"peers", n.d.Config.Peers, "witness", n.witnessM, "preferred", n.d.Config.PreferredRole)
	return nil
}

func (n *Node) loop(ctx context.Context, fn func(context.Context)) {
	for {
		fn(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(n.interval()):
		}
	}
}

// ---- status ----

func (n *Node) position(ctx context.Context) (uint64, uint64) {
	e, s, _ := n.d.Repl.Position(ctx)
	return e, s
}

// durable is position for the witness, which never forgets it: only what a
// power cut cannot take back. Else, both nodes back without their last change
// would be refused the primary role for ever.
func (n *Node) durable(ctx context.Context) (epoch, seq uint64) {
	var p position
	p.epoch, p.seq = n.position(ctx)
	n.mu.Lock()
	known := n.synced
	n.mu.Unlock()
	if p == known {
		return p.epoch, p.seq
	}
	if err := n.syncDB(); err != nil {
		n.log().Error("last configuration changes not on the disk yet", "err", err)
		return known.epoch, known.seq
	}
	n.mu.Lock()
	n.synced = p
	n.mu.Unlock()
	return p.epoch, p.seq
}

func (n *Node) selfStatus(ctx context.Context) proto.NodeStatus {
	_, seq := n.position(ctx)
	_, hash, _ := n.d.Repl.Hashes(ctx)
	n.mu.Lock()
	defer n.mu.Unlock()
	st := proto.NodeStatus{NodeID: n.d.NodeID, Name: n.d.Config.NodeName, Addr: n.d.Config.ClusterAddr,
		PublicURL: n.d.Config.PublicURL, Role: n.role, Preferred: n.d.Config.PreferredRole, Epoch: n.epoch, Seq: seq,
		ConfigHash: hash, Version: version.Version, Protocol: version.ClusterProtocol, Schema: store.LatestSchema(),
		PrimaryID: n.primaryID, PartnerDown: n.partnerDown, Time: time.Now(), StartedAt: n.started, LastAppliedAt: n.lastApplied,
		UpNs: int64(time.Since(n.started)), Key: n.keyStatus()}
	if n.d.VLANs != nil {
		st.VLANs = n.d.VLANs()
	}
	return st
}

func (p *peer) alive(deadAfter time.Duration) bool {
	last := p.lastOK
	if p.lastIn.After(last) {
		last = p.lastIn
	}
	return !last.IsZero() && time.Since(last) < deadAfter
}

// compare decides what can be synchronized with a peer's version.
func compare(local, remote proto.NodeStatus) compatibility {
	lp, rp := strings.SplitN(local.Protocol, ".", 2)[0], strings.SplitN(remote.Protocol, ".", 2)[0]
	lmaj, lmin := semver(local.Version)
	rmaj, rmin := semver(remote.Version)
	switch {
	case lp != rp:
		return compatibility{message: fmt.Sprintf("protocoles de cluster incompatibles (%s / %s)", local.Protocol, remote.Protocol)}
	case lmaj != rmaj || absDiff(lmin, rmin) > 1:
		return compatibility{message: fmt.Sprintf("versions incompatibles : %s et %s. Mettez les deux nœuds dans la même version.", local.Version, remote.Version)}
	case local.Schema != remote.Schema || lmin != rmin:
		return compatibility{ok: true, message: fmt.Sprintf("mise à jour en cours (%s et %s) : configuration en lecture seule jusqu'à ce que les deux nœuds aient la même version", local.Version, remote.Version)}
	}
	return compatibility{ok: true, config: true}
}

func semver(v string) (int, int) {
	v = strings.TrimPrefix(v, "v")
	parts := strings.SplitN(v, ".", 3)
	maj, _ := strconv.Atoi(parts[0])
	minor := 0
	if len(parts) > 1 {
		minor, _ = strconv.Atoi(parts[1])
	}
	return maj, minor
}

func absDiff(a, b int) int {
	if a > b {
		return a - b
	}
	return b - a
}

// ---- heartbeats ----

func (n *Node) heartbeats(ctx context.Context) {
	self := n.selfStatus(ctx)
	n.mu.Lock()
	peers := make([]*peer, 0, len(n.peers))
	for _, p := range n.peers {
		peers = append(peers, p)
	}
	n.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		go func(p *peer) {
			defer wg.Done()
			hctx, cancel := context.WithTimeout(ctx, n.interval())
			defer cancel()
			start := time.Now()
			var st proto.NodeStatus
			err := n.post(hctx, p.addr+"/cluster/v1/heartbeat", self, &st)
			n.mu.Lock()
			defer n.mu.Unlock()
			if err != nil {
				p.lastErr = err.Error()
				var refused *pki.MismatchError
				if errors.As(err, &refused) && n.witnessM == "container" {
					// We refused its certificate: anyone who can answer on
					// its address (the host died, a client took the IP)
					// can show one, and would block the failover forever
					// if that counted as a running peer. With the
					// container witness, its lease already rules out two
					// primaries: count the peer as down. (A refusal of OUR
					// certificate comes after its own certificate passed
					// our CA check: that one is a real node, below.)
					p.compat = compatibility{message: "l'autre nœud présente un certificat refusé (clé de cluster ou version " +
						"du protocole de cluster différente, ou une autre machine a pris son adresse) : il est compté comme arrêté"}
					return
				}
				if pki.IsMismatch(err) {
					// The peer runs but with certificates of another cluster
					// key or protocol version (e.g. during an update): it is
					// alive and incompatible, so this node does not take its
					// place (asFollower) and does not count it for the quorum
					// (asPrimary). It may itself be primary, unseen by us.
					p.lastOK, p.mismatch = time.Now(), true
					p.compat = compatibility{message: "l'autre nœud refuse nos certificats (clé de cluster ou version du protocole " +
						"de cluster différente) : mettez les deux nœuds et le témoin dans la même version, avec la même clé"}
				}
				return
			}
			if st.NodeID == n.d.NodeID && st.StartedAt.Equal(n.started) {
				n.dropSelf(p.addr) // this very process, under another address
				return
			}
			p.lastOK, p.latency, p.lastErr = time.Now(), time.Since(start), ""
			if !p.outdated(st) {
				n.peerStatus(p, self, st)
			}
		}(p)
	}
	wg.Wait()
	n.mu.Lock()
	n.heardRound = true
	n.mu.Unlock()
	n.transitions(ctx)
}

// outdated reports whether st is older than the status already known. A
// heartbeat sent during a cut may arrive once the network is back, many seconds
// later: "secondary" from a node that is primary since then.
func (p *peer) outdated(st proto.NodeStatus) bool {
	return st.UpNs > 0 && st.UpNs < p.status.UpNs && st.NodeID == p.status.NodeID && st.StartedAt.Equal(p.status.StartedAt)
}

// peerStatus records a peer status (n.mu held).
func (n *Node) peerStatus(p *peer, self, st proto.NodeStatus) {
	if !p.status.StartedAt.IsZero() && !st.StartedAt.Equal(p.status.StartedAt) {
		p.needExchange, p.needState = true, true // restarted: what it had not shipped yet is only in its database
	}
	p.status = st
	p.compat = compare(self, st)
	p.mismatch = false
	if st.NodeID != "" && st.NodeID != p.nodeID {
		// New peer, or reinstalled (new node ID): the old ID no longer
		// takes a share of the DHCP pool.
		p.nodeID = st.NodeID
		n.saveNodeIDs()
	}
}

// exchangeRetry is the delay before a failed full exchange is tried again.
const exchangeRetry = 5 * time.Second

// stateRetry is the same for the state, much larger and less urgent.
const stateRetry = 30 * time.Second

// transitions runs full exchanges when a peer comes (back) online or
// becomes compatible, and retries them until they succeed.
func (n *Node) transitions(ctx context.Context) {
	n.mu.Lock()
	var back, state []*peer
	now := time.Now()
	for _, p := range n.peers {
		if !p.alive(n.deadAfter()) || !p.compat.ok {
			p.needExchange, p.needState = true, true // exchange again once it is reachable and compatible
			continue
		}
		if p.needState && !p.statePulling && !now.Before(p.stateAfter) {
			p.statePulling, p.needState = true, false
			state = append(state, p)
		}
		if p.needExchange && !p.exchanging && !now.Before(p.exchangeAfter) {
			p.exchanging = true
			back = append(back, p)
			n.log().Info("peer online: exchanging leases", "peer", p.status.Name)
		}
	}
	n.mu.Unlock()
	for _, p := range back {
		go func(p *peer) {
			err := n.fullExchange(context.WithoutCancel(ctx), p)
			n.mu.Lock()
			p.exchanging = false
			if errors.Is(err, errUnknownScopes) {
				// Wait (a bounded time) for the configuration to arrive.
				if p.unknownSince.IsZero() {
					p.unknownSince = time.Now()
				} else if time.Since(p.unknownSince) > unknownScopesMax {
					n.log().Warn("leases of scopes unknown on this node ignored", "err", err)
					err = nil
				}
			}
			if err == nil {
				p.needExchange, p.unknownSince = false, time.Time{}
			} else {
				p.exchangeAfter = time.Now().Add(exchangeRetry)
			}
			n.mu.Unlock()
			if err != nil {
				n.log().Warn("full exchange with the peer failed, no new DHCP address until it succeeds, will retry", "err", err)
			} else {
				n.applyDHCPPolicy() // the peer's leases are known: new addresses again
			}
		}(p)
	}
	for _, p := range state {
		go func(p *peer) {
			err := n.stateExchange(context.WithoutCancel(ctx), p)
			n.mu.Lock()
			p.statePulling, p.needState = false, p.needState || err != nil
			p.stateAfter = time.Now().Add(stateRetry)
			n.mu.Unlock()
			if err != nil {
				n.log().Warn("sessions, audit and history of the peer not received, will retry", "err", err)
			}
		}(p)
	}
	n.applyDHCPPolicy()
}

// ---- election ----

// livePrimary returns the live peer that is primary with the highest epoch.
func (n *Node) livePrimary() *peer {
	var best *peer
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) && p.compat.ok && p.status.Role == proto.RolePrimary {
			if best == nil || p.status.Epoch > best.status.Epoch {
				best = p
			}
		}
	}
	return best
}

// anyCompatiblePeer returns a live peer we can work with (n.mu held). Only
// such a peer counts for the quorum: an incompatible one may not see us.
func (n *Node) anyCompatiblePeer() *peer {
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) && p.compat.ok {
			return p
		}
	}
	return nil
}

func (n *Node) anyAlivePeer() *peer {
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) {
			return p
		}
	}
	return nil
}

// peerSeenWithin reports whether a peer was heard from within d (n.mu held).
func (n *Node) peerSeenWithin(d time.Duration) bool {
	for _, p := range n.peers {
		if p.alive(d) {
			return true
		}
	}
	return false
}

// leaseMargin is how long before the end of the witness lease the primary
// gives up its role when it cannot renew. The next check may come up to
// one witness call (at most interval) plus one loop pause (interval) later,
// plus one interval for the rest of the round.
func (n *Node) leaseMargin() time.Duration { return 3 * n.interval() }

// isolatedAfter is how long a primary with a ping witness hears nobody before
// it steps aside: before the other node takes the role (see asFollower).
func (n *Node) isolatedAfter() time.Duration { return n.deadAfter() + 2*n.interval() }

// watch takes the role away from this node in time when the rounds of decide
// are late: they read the database, which may not answer for a while (long
// write, disk that hangs), and the other node takes the role meanwhile.
// Nothing here waits for the database before the role and the virtual IP are
// given up.
func (n *Node) watch(ctx context.Context) {
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(n.interval() / 2):
		}
		now := time.Now()
		paused := now.Sub(last)
		last = now
		if reason := n.overdue(paused); reason != "" {
			n.drop(proto.RoleIsolated)
			n.log().Warn("this node is no longer primary", "reason", reason)
			if n.d.Audit != nil {
				n.d.Audit(ctx, "cluster.stepdown", n.d.Config.NodeName, map[string]any{"reason": reason})
			}
		}
		if n.d.VIP != nil {
			_ = n.d.VIP.Ensure() // renewed here too: a round of decide may wait for the database
		}
	}
}

// overdue tells why this primary may no longer be the only one, "" if it is.
// paused is how long the whole process may have been stopped (virtual machine
// paused, host suspended).
func (n *Node) overdue(paused time.Duration) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.role != proto.RolePrimary {
		return ""
	}
	switch n.witnessM {
	case "container":
		// asPrimary gives up earlier (leaseMargin): it is late.
		if n.anyCompatiblePeer() == nil && time.Since(n.witness.lastOK) > n.leaseHeld()-n.interval() {
			return "plus de quorum (ce nœud est trop lent pour renouveler son rôle à temps)"
		}
	case "ping":
		// Only a node that was there before can have taken the role.
		if paused > n.isolatedAfter() && n.peerSeenWithin(paused+n.deadAfter()) {
			return "ce nœud était en pause : l'autre nœud a pu prendre le rôle"
		}
		if n.round.IsZero() {
			return ""
		}
		// Counted from the last contact, as the other node does: it takes the
		// role a fixed time after it, whenever the round started.
		if late := time.Since(n.round); late > n.interval() && !n.peerSeenWithin(n.deadAfter()+n.interval()) && n.peerSeenWithin(late+n.deadAfter()) {
			return "ce nœud est trop lent (base de données bloquée) : l'autre nœud a pu prendre le rôle"
		}
	}
	return ""
}

// drop gives up the primary role and the virtual IP at once. The journaling is
// stopped by the next round (see asFollower).
func (n *Node) drop(to proto.Role) {
	n.mu.Lock()
	n.role, n.partnerDown, n.lastPrimary, n.recordingOn = to, false, time.Now(), true
	// The other node may be primary by now: with a ping witness, it is listened
	// to before this node takes the role again (see asFollower).
	n.pingLost, n.pingBack = true, time.Time{}
	n.mu.Unlock()
	// No new config write passes Writable from here on.
	n.applyDHCPPolicy()
	if n.d.VIP != nil {
		_ = n.d.VIP.Down()
	}
}

func (n *Node) setRound(t time.Time) {
	n.mu.Lock()
	n.round = t
	n.mu.Unlock()
}

func (n *Node) decide(ctx context.Context) {
	n.mu.Lock()
	role := n.role
	n.mu.Unlock()
	n.setRound(time.Now())
	defer n.setRound(time.Time{})
	if role == proto.RolePrimary {
		n.asPrimary(ctx)
	} else {
		n.asFollower(ctx)
	}
	if n.d.VIP != nil {
		_ = n.d.VIP.Ensure() // there or not there, as last asked
	}
	n.applyDHCPPolicy()
}

func (n *Node) asFollower(ctx context.Context) {
	n.mu.Lock()
	retry, epoch := n.recordingOn && n.role != proto.RolePrimary, n.epoch
	n.mu.Unlock()
	if retry {
		n.writeMu.Lock()
		n.mu.Lock()
		still := n.role != proto.RolePrimary
		n.mu.Unlock()
		if still {
			n.stopRecording(ctx, epoch)
		}
		n.writeMu.Unlock()
	}
	lastEpoch, mySeq := n.durable(ctx)
	known, _ := n.d.Repl.MaxEpoch(ctx)
	n.mu.Lock()
	if n.handingOff || n.role == proto.RolePrimary { // given by a handoff since decide read it
		n.mu.Unlock()
		return
	}
	// Incompatible peer: no sync, no election games.
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) && !p.compat.ok {
			n.role = proto.RoleIncompatible
			n.mu.Unlock()
			return
		}
	}
	if p := n.livePrimary(); p != nil {
		if n.role != proto.RoleSecondary || n.primaryID != p.status.NodeID {
			n.log().Info("following primary", "primary", p.status.Name, "epoch", p.status.Epoch)
		}
		n.role, n.primaryID, n.primaryURL = proto.RoleSecondary, p.status.NodeID, p.status.PublicURL
		if p.status.Epoch > n.epoch {
			n.epoch = p.status.Epoch
		}
		n.lastPrimary = time.Now()
		n.pingLost, n.yieldSince = false, time.Time{}
		// A secondary does not ask the witness anything: what it answered
		// during the last election is over.
		n.witness.lastErr, n.witness.refusal = "", ""
		n.mu.Unlock()
		return
	}
	since := n.lastPrimary
	if since.IsZero() {
		since = n.started
	}
	// The former primary may have kept its role with the peer as only
	// quorum (witness lease expired: we just followed it): it steps down
	// once it sees us dead, which takes it up to deadAfter plus one round
	// of its loop (witness call, interval) plus one interval after its last
	// contact with us. We saw it alive up to deadAfter after that contact,
	// one round of ours (an interval) before lastPrimary: waiting 4
	// intervals from lastPrimary means it is gone before we promote.
	wait := max(n.deadAfter(), n.leaseMargin()+n.interval())
	peerUp, alone := n.anyAlivePeer(), len(n.peers) == 0
	if peerUp == nil {
		n.yieldSince = time.Time{}
	}
	// Let the preferred primary win when both start together. With a ping
	// witness, nobody else rules out two primaries: a node that hears nothing
	// always leaves the other one the time to step aside (see isolatedAfter).
	if n.d.Config.PreferredRole != "primary" || n.witnessM == "ping" && peerUp == nil && !alone {
		wait += 2 * n.interval()
	}
	var peerSeq uint64
	var peerEpoch uint64
	if peerUp != nil {
		peerSeq, peerEpoch = peerUp.status.Seq, peerUp.status.Epoch
	}
	myEpoch := max(n.epoch, known)
	n.mu.Unlock()

	if time.Since(since) < wait {
		return
	}
	// Never promote a node that is behind a live peer: the peer will. The
	// witness may refuse the peer though (a node used alone for a while has a
	// newer epoch, but misses committed changes): once the peer had the time
	// to try, ask the witness too. It refuses this node if it is really behind.
	if peerUp != nil && (peerEpoch > myEpoch || (peerEpoch == myEpoch && peerSeq > mySeq)) &&
		(n.witnessM != "container" || time.Since(since) < wait+n.leaseDur()+n.deadAfter()) {
		return
	}
	// A brand new node does not take over while a peer may hold real data,
	// unless it is the preferred primary.
	if myEpoch == 0 && mySeq == 0 && n.d.Config.PreferredRole != "primary" && peerUp == nil {
		n.setRole(proto.RoleIsolated)
		return
	}
	// A node that never received the configuration of a primary (no
	// account: it just joined) never becomes primary, whatever the witness
	// says: its empty configuration would replace the other node's.
	if !n.hasConfig(ctx) {
		n.setRole(proto.RoleIsolated)
		n.noteBlocked(errNoConfig.Error())
		return
	}
	n.promoteMu.Lock()
	defer n.promoteMu.Unlock()
	n.mu.Lock()
	already := n.role == proto.RolePrimary || n.handingOff
	n.mu.Unlock()
	if already {
		return // a handoff made this node primary meanwhile
	}
	switch n.witnessM {
	case "container":
		sent, ms := time.Now(), int64(n.Settings().LeaseMs)
		resp, err := n.witnessCall(ctx, "acquire", proto.LeaseRequest{NodeID: n.d.NodeID, Name: n.d.Config.NodeName,
			Epoch: myEpoch, Seq: mySeq, LastEpoch: &lastEpoch, LeaseMs: ms})
		if err != nil || !resp.Granted {
			reason := "témoin injoignable"
			if err == nil {
				reason = resp.Reason
			}
			n.setRole(proto.RoleIsolated)
			n.noteBlocked(reason)
			return
		}
		n.mu.Lock()
		n.leaseGranted(sent, ms)
		n.mu.Unlock()
		_ = n.becomePrimary(ctx, resp.Epoch, n.promoteReason(peerUp))
	case "ping":
		ok := n.pingWitness(ctx)
		answered := ok
		n.mu.Lock()
		n.witness.reachable = ok
		if ok {
			n.witness.lastOK = time.Now()
		}
		// Back after a cut, a ping may answer before the first heartbeat of
		// the other node, maybe primary by now: let it be heard first.
		settling := false
		switch {
		case !ok:
			n.pingLost, n.pingBack = true, time.Time{}
		case n.pingLost && n.pingBack.IsZero():
			n.pingBack = time.Now()
			settling = true
		case n.pingLost:
			settling = time.Since(n.pingBack) < n.isolatedAfter()
			n.pingLost = settling
		}
		n.mu.Unlock()
		// The other node is there and does not claim the role: neither is cut
		// from the network, whatever happens to the pinged addresses. One of
		// them only takes it: the one ahead (checked above), else the preferred.
		if peerUp != nil {
			if myEpoch > peerEpoch || mySeq > peerSeq || n.preferredTo(peerUp) {
				ok, settling = true, false
			} else if n.yielding() {
				settling = true
			}
		}
		if settling {
			n.setRole(proto.RoleIsolated)
			return
		}
		if !ok {
			n.setRole(proto.RoleIsolated)
			n.noteBlocked("aucune IP témoin ne répond (" + strings.TrimPrefix(n.d.Config.Witness, "ping:") + ") : ce nœud est peut-être isolé")
			return
		}
		if n.becomePrimary(ctx, max(myEpoch, peerEpoch)+1, n.promoteReason(peerUp)) == nil && answered {
			// Counts for asPrimary: cut before its first ping, this node would
			// never see itself isolated.
			n.mu.Lock()
			n.pingSeen = true
			n.mu.Unlock()
		}
	default:
		// No witness: only the preferred primary starts as primary, and only
		// when it sees its peer (both agree) or has none (only its own
		// address was listed). Otherwise: manual promotion.
		if n.d.Config.PreferredRole == "primary" && (peerUp != nil || alone) {
			_ = n.becomePrimary(ctx, max(myEpoch, peerEpoch)+1, "démarrage du cluster (sans témoin)")
			return
		}
		n.setRole(proto.RoleIsolated)
	}
}

// preferredTo reports whether this node takes the role before p when both have
// the same configuration. Both nodes must come to the opposite answer.
func (n *Node) preferredTo(p *peer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if mine := n.d.Config.PreferredRole; mine != p.status.Preferred {
		return mine == "primary"
	}
	return n.d.NodeID < p.status.NodeID
}

// yielding leaves the other node, first in line, the time to take the role:
// with a ping witness, nothing else prevents both from taking it together. Not
// for ever: it may be unable to (another witness in its settings).
func (n *Node) yielding() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.yieldSince.IsZero() {
		n.yieldSince = time.Now()
	}
	return time.Since(n.yieldSince) < 2*n.isolatedAfter()
}

// WitnessPingAddrs returns the addresses of a ping witness
// ("ping:IP1,IP2"); nil when one of them is not an IP.
func WitnessPingAddrs(w string) []netip.Addr {
	list, ok := strings.CutPrefix(w, "ping:")
	if !ok {
		return nil
	}
	var out []netip.Addr
	for _, f := range strings.Split(list, ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(f))
		if err != nil {
			return nil
		}
		out = append(out, a)
	}
	return out
}

// pingWitness pings the witness addresses at the same time: the node is
// connected when at least one answers (one target down, a rebooting
// gateway for example, does not isolate it).
func (n *Node) pingWitness(ctx context.Context) bool {
	if n.d.Pinger == nil {
		return false
	}
	addrs := WitnessPingAddrs(n.d.Config.Witness)
	res := make(chan bool, len(addrs))
	for _, a := range addrs {
		go func() { res <- n.d.Pinger.InUse(ctx, a) }()
	}
	ok := false
	for range addrs {
		if <-res {
			ok = true
		}
	}
	return ok
}

// noteBlocked logs why the node cannot promote, once per reason.
func (n *Node) noteBlocked(reason string) {
	n.mu.Lock()
	same := n.blocked == reason
	n.blocked = reason
	n.mu.Unlock()
	if !same {
		n.log().Warn("cannot become primary", "reason", reason)
	}
}

// errNoConfig: this node has no configuration of its own yet.
var errNoConfig = errors.New("ce nœud n'a pas encore reçu la configuration du primaire (aucun compte) : " +
	"il ne peut pas devenir primaire. Démarrez et activez d'abord le cluster sur le serveur déjà configuré")

// hasConfig reports whether this node holds a configuration (at least one
// account). A node that joined a cluster has none until the primary sent
// it. Unknown (no database, error): true, the other checks apply.
func (n *Node) hasConfig(ctx context.Context) bool {
	if n.d.DB == nil {
		return true
	}
	var ok bool
	if err := n.d.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users)`).Scan(&ok); err != nil {
		return true
	}
	return ok
}

func (n *Node) promoteReason(peerUp *peer) string {
	if peerUp == nil {
		return "le primaire ne répond plus"
	}
	return "démarrage du cluster"
}

func (n *Node) setRole(r proto.Role) {
	n.mu.Lock()
	if n.role != r {
		n.log().Info("cluster role", "role", r)
	}
	n.role = r
	if r != proto.RolePrimary {
		n.partnerDown = false
	}
	n.mu.Unlock()
}

// becomePrimary starts a new epoch on this node. It waits for any config
// sync in progress so nothing from the peer is applied afterwards.
func (n *Node) becomePrimary(ctx context.Context, epoch uint64, reason string) error {
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	if err := n.d.Repl.BeginEpoch(ctx, epoch, n.d.NodeID, n.d.Config.NodeName, reason); err != nil {
		n.log().Error("begin epoch", "err", err)
		return err
	}
	n.mu.Lock()
	n.role, n.epoch, n.primaryID, n.primaryURL = proto.RolePrimary, epoch, n.d.NodeID, n.d.Config.PublicURL
	n.inSyncSince, n.blocked = time.Time{}, ""
	n.pingSeen, n.pingMiss, n.pingLost, n.yieldSince = false, 0, false, time.Time{}
	n.forceResync = false // asked as a secondary: must not fire at a later step-down
	// The witness just confirmed the peer is gone: serve all DHCP clients.
	n.partnerDown = n.witnessM == "container" && n.anyAlivePeer() == nil
	n.mu.Unlock()
	n.applyDHCPPolicy()
	n.log().Warn("this node is now PRIMARY", "epoch", epoch, "reason", reason)
	if n.d.VIP != nil {
		_ = n.d.VIP.Up()
		if !n.IsPrimary() { // given up meanwhile (see watch)
			_ = n.d.VIP.Down()
		}
	}
	if n.d.Audit != nil {
		n.d.Audit(ctx, "cluster.primary", n.d.Config.NodeName, map[string]any{"epoch": epoch, "reason": reason})
	}
	n.d.ConfigApplied(ctx)
	return nil
}

// becomeSecondary stops writing config and releases the VIP.
func (n *Node) becomeSecondary(ctx context.Context, reason string) {
	n.mu.Lock()
	was := n.role
	n.role, n.partnerDown, n.lastPrimary = proto.RoleSecondary, false, time.Now()
	epoch := n.epoch
	n.mu.Unlock()
	// No new config write passes Writable from here on.
	n.applyDHCPPolicy()
	if n.d.VIP != nil {
		_ = n.d.VIP.Down()
	}
	// Writes that started as primary finish while still journaled, then
	// journaling stops.
	n.writeMu.Lock()
	n.stopRecording(ctx, epoch)
	n.writeMu.Unlock()
	if was == proto.RolePrimary {
		n.log().Warn("this node is no longer primary", "reason", reason)
		if n.d.Audit != nil {
			n.d.Audit(ctx, "cluster.stepdown", n.d.Config.NodeName, map[string]any{"reason": reason})
		}
	}
}

// stopRecording turns journaling off (n.writeMu held exclusively, or the
// node not primary). On a failure the node keeps trying at each round
// (asFollower): a node that is not primary must never journal a local
// change as if it were one.
func (n *Node) stopRecording(ctx context.Context, epoch uint64) {
	err := n.d.Repl.SetRecording(context.WithoutCancel(ctx), false, epoch)
	n.mu.Lock()
	n.recordingOn = err != nil
	n.mu.Unlock()
	if err != nil {
		n.log().Error("cannot stop journaling config changes, will retry", "err", err)
	}
}

func (n *Node) asPrimary(ctx context.Context) {
	lastEpoch, seq := n.durable(ctx)
	n.mu.Lock()
	if n.role != proto.RolePrimary { // given up meanwhile (see watch)
		n.mu.Unlock()
		return
	}
	myEpoch := n.epoch
	// A peer elected with a newer epoch wins (e.g. after a split).
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) && p.compat.ok && p.status.Role == proto.RolePrimary &&
			(p.status.Epoch > myEpoch || (p.status.Epoch == myEpoch && p.status.NodeID < n.d.NodeID)) {
			n.mu.Unlock()
			n.becomeSecondary(ctx, "un autre nœud est primaire avec un mandat plus récent")
			return
		}
	}
	peerUp := n.anyCompatiblePeer()
	// Partner-down (whole pool served here) waits two more intervals after
	// the peer is declared dead, so that a peer cut from us has applied
	// its own "no new addresses" policy first (see applyDHCPPolicy).
	peerRecent := n.peerSeenWithin(n.deadAfter() + 2*n.interval())
	n.mu.Unlock()

	witnessOK := false
	switch n.witnessM {
	case "container":
		sent, ms := time.Now(), int64(n.Settings().LeaseMs)
		resp, err := n.witnessCall(ctx, "renew", proto.LeaseRequest{NodeID: n.d.NodeID, Name: n.d.Config.NodeName,
			Epoch: myEpoch, Seq: seq, LastEpoch: &lastEpoch, LeaseMs: ms})
		n.mu.Lock()
		switch {
		case err == nil && resp.Granted:
			n.leaseGranted(sent, ms)
			witnessOK = true
		case err == nil:
			n.witness.reachable, n.witness.lastErr = true, resp.Reason
			n.mu.Unlock()
			reason := "le témoin a donné le rôle à un autre nœud"
			if resp.PrimaryID == "" || resp.PrimaryID == n.d.NodeID {
				reason = "le témoin ne reconnaît plus le mandat de ce nœud : " + resp.Reason
			}
			n.becomeSecondary(ctx, reason)
			return
		default:
			n.witness.reachable, n.witness.lastErr = false, err.Error()
			// Keep the role while the lease we got is still valid, with a
			// margin covering the time until the next check.
			witnessOK = time.Since(n.witness.lastOK) < n.leaseHeld()-n.leaseMargin()
		}
		refusal := n.witness.refusal
		n.mu.Unlock()
		if peerUp == nil && !witnessOK {
			reason := "plus de quorum (ni l'autre nœud ni le témoin)"
			if refusal != "" {
				reason = "plus de quorum (l'autre nœud ne répond pas, le témoin ne confirme plus le rôle : " + refusal + ")"
			}
			n.becomeSecondary(ctx, reason)
			n.setRole(proto.RoleIsolated)
			return
		}
	case "ping":
		n.setRound(time.Time{})
		ok := n.pingWitness(ctx)
		n.setRound(time.Now())
		n.mu.Lock()
		n.witness.reachable = ok
		if ok {
			n.witness.lastOK, n.pingSeen, n.pingMiss = time.Now(), true, 0
		} else {
			n.pingMiss++
		}
		// Neither the other node nor any pinged address, for as long as it
		// takes to call the other node dead plus two rounds: this node is the
		// one that is cut. Three pings at least: a late round (host paused)
		// or a lost ping proves nothing.
		isolated := len(n.peers) > 0 && n.pingSeen && n.pingMiss >= 3 &&
			!n.peerSeenWithin(n.isolatedAfter()) && time.Since(n.witness.lastOK) > n.isolatedAfter()
		if isolated {
			n.pingLost, n.pingBack = true, time.Time{}
		}
		n.mu.Unlock()
		if isolated {
			n.becomeSecondary(ctx, "ce nœud est isolé (ni l'autre nœud ni aucune IP témoin ne répond)")
			n.setRole(proto.RoleIsolated)
			return
		}
	}
	n.mu.Lock()
	// Partner down: only when the witness confirms we hold the lease.
	n.partnerDown = !peerRecent && n.witnessM == "container" && witnessOK
	n.mu.Unlock()
	n.maybeFailback(ctx, seq)
}

// ---- failback ----

func (n *Node) maybeFailback(ctx context.Context, mySeq uint64) {
	if n.d.Config.PreferredRole == "primary" {
		return
	}
	_, myHash, _ := n.d.Repl.Hashes(ctx)
	n.mu.Lock()
	var target *peer
	for _, p := range n.peers {
		st := p.status
		if p.alive(n.deadAfter()) && p.compat.config && st.Preferred == "primary" && st.Role == proto.RoleSecondary {
			target = p
		}
	}
	if target == nil {
		n.inSyncSince = time.Time{}
		n.mu.Unlock()
		return
	}
	now, st := time.Now(), target.status
	same := st.Seq == mySeq && st.ConfigHash == myHash
	switch {
	case same:
		if n.inSyncSince.IsZero() {
			n.inSyncSince = now
			n.log().Info("original primary is back and in sync", "node", st.Name)
		}
		n.lagSeq, n.lagSince = mySeq, now
	case n.inSyncSince.IsZero():
	case st.Seq != mySeq && min(st.Seq, target.acked) >= n.lagSeq:
		// Its last heartbeat is older than our last change: it still follows,
		// or a configuration that changes often would never let the original
		// primary take its role back.
		n.lagSeq, n.lagSince = mySeq, now
	case now.Sub(n.lagSince) > n.deadAfter()+2*n.interval():
		n.inSyncSince = time.Time{} // really behind, or another content
	}
	s := n.Settings()
	// The handoff refuses the config writes until the target has every
	// change: start it only when it already does.
	ready := s.FailbackMode == "auto" && !now.Before(n.failbackAfter) && !n.inSyncSince.IsZero() && (same || st.Seq != mySeq && target.acked >= mySeq) &&
		now.Sub(n.inSyncSince) >= time.Duration(s.FailbackDelaySec)*time.Second
	n.mu.Unlock()
	if ready {
		// The witness lease is not renewed meanwhile: give up in time.
		if err := n.failback(ctx, n.leaseDur()-n.leaseMargin()); err != nil {
			n.log().Warn("automatic failback failed", "err", err)
		}
	}
}

// Failback hands the primary role back to the preferred primary.
func (n *Node) Failback(ctx context.Context) error { return n.failback(ctx, 10*time.Second) }

// Pause before the next automatic failback: the target cannot take the role
// now, or did not after it was given to it (some seconds without a primary).
const (
	failbackRetry     = time.Minute
	failbackLostRetry = time.Hour
)

// failback waits up to wait for the writes in progress and for the target to
// have every change.
func (n *Node) failback(ctx context.Context, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	n.mu.Lock()
	if n.role != proto.RolePrimary {
		n.mu.Unlock()
		return errors.New("ce nœud n'est pas primaire")
	}
	var target *peer
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) && p.status.Role == proto.RoleSecondary && p.compat.config {
			if target == nil || p.status.Preferred == "primary" {
				target = p
			}
		}
	}
	if target == nil {
		n.mu.Unlock()
		return errors.New("aucun nœud secondaire à jour et joignable")
	}
	epoch := n.epoch
	targetID, targetName := target.status.NodeID, target.status.Name
	n.mu.Unlock()
	if n.witnessM == "container" {
		cctx, cancel := context.WithDeadline(ctx, deadline) // this node does not renew its own lease meanwhile
		err := n.reachesWitness(cctx, target.addr)
		cancel()
		if err != nil {
			n.mu.Lock()
			n.failbackAfter = time.Now().Add(n.failbackRetry)
			n.mu.Unlock()
			return fmt.Errorf("%s ne peut pas prendre le rôle : %w", targetName, err)
		}
	}
	n.mu.Lock()
	if n.role != proto.RolePrimary {
		n.mu.Unlock()
		return errors.New("ce nœud n'est pas primaire")
	}
	n.handingOff = true
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		n.handingOff = false
		n.mu.Unlock()
	}()
	// New writes are refused (handingOff); let those in progress commit.
	for !n.writeMu.TryLock() {
		if time.Now().After(deadline) {
			return errors.New("une modification de la configuration est toujours en cours")
		}
		time.Sleep(20 * time.Millisecond)
	}
	n.writeMu.Unlock() // nothing to do under it: it waited for the writers
	// Wait for the target to have everything.
	lastEpoch, seq := n.durable(ctx)
	for {
		n.mu.Lock()
		acked := target.acked
		n.mu.Unlock()
		if acked >= seq {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("le nœud cible n'a pas rattrapé les dernières modifications")
		}
		time.Sleep(50 * time.Millisecond)
	}
	newEpoch := epoch + 1
	if n.witnessM == "container" {
		resp, err := n.witnessCall(ctx, "transfer", proto.LeaseRequest{NodeID: n.d.NodeID, Name: n.d.Config.NodeName, Epoch: epoch,
			Seq: seq, LastEpoch: &lastEpoch, To: targetID, ToName: targetName, ToSeq: seq, LeaseMs: int64(n.Settings().LeaseMs)})
		if err != nil || !resp.Granted {
			if err == nil {
				err = errors.New(resp.Reason)
			}
			return fmt.Errorf("le témoin a refusé la rebascule : %w", err)
		}
		newEpoch = resp.Epoch
	}
	n.becomeSecondary(ctx, "rebascule vers "+targetName)
	if err := n.post(ctx, target.addr+"/cluster/v1/handoff", proto.Handoff{FromID: n.d.NodeID, Epoch: newEpoch, Seq: seq}, nil); err != nil {
		n.log().Warn("handoff message failed: the target will take the role by itself", "err", err)
		n.mu.Lock()
		n.failbackAfter = time.Now().Add(failbackLostRetry)
		n.mu.Unlock()
	}
	return nil
}

// reachesWitness asks the node at addr whether the witness answers it: a node
// that cannot confirm its role would lose it at once. An older version does
// not know the question: nil.
func (n *Node) reachesWitness(ctx context.Context, addr string) error {
	cctx, cancel := context.WithTimeout(ctx, 2*n.interval())
	defer cancel()
	var out proto.WitnessCheck
	err := n.do(cctx, http.MethodGet, addr+"/cluster/v1/witness", nil, &out)
	var st *statusError
	switch {
	case errors.As(err, &st) && st.code == http.StatusNotFound:
		return nil
	case err != nil:
		return err
	case !out.OK:
		return errors.New("il ne joint pas le témoin : " + clip(out.Error))
	}
	return nil
}

// Promote forces this node to become primary (no witness, or when the admin
// knows the other node is down).
func (n *Node) Promote(ctx context.Context) error {
	// Not at the same time as an election or a handoff (one extra epoch,
	// or a second BeginEpoch on a node already primary).
	n.promoteMu.Lock()
	defer n.promoteMu.Unlock()
	hasConfig := n.hasConfig(ctx) // not under n.mu: the database may not answer
	n.mu.Lock()
	if n.role == proto.RolePrimary || n.handingOff {
		n.mu.Unlock()
		return errors.New("ce nœud est déjà primaire")
	}
	if p := n.livePrimary(); p != nil {
		n.mu.Unlock()
		return fmt.Errorf("%s est primaire et joignable : utilisez « Rebasculer » depuis ce nœud", p.status.Name)
	}
	if !hasConfig {
		n.mu.Unlock()
		return errNoConfig
	}
	epoch := n.epoch
	for _, p := range n.peers {
		epoch = max(epoch, p.status.Epoch)
	}
	n.mu.Unlock()
	if known, err := n.d.Repl.MaxEpoch(ctx); err == nil {
		epoch = max(epoch, known)
	}
	lastEpoch, seq := n.durable(ctx)
	if n.witnessM == "container" {
		sent, ms := time.Now(), int64(n.Settings().LeaseMs)
		resp, err := n.witnessCall(ctx, "acquire", proto.LeaseRequest{NodeID: n.d.NodeID, Name: n.d.Config.NodeName,
			Epoch: epoch, Seq: seq, LastEpoch: &lastEpoch, LeaseMs: ms})
		if err != nil {
			return fmt.Errorf("témoin injoignable : %w", err)
		}
		if !resp.Granted {
			return errors.New("le témoin refuse : " + resp.Reason)
		}
		n.mu.Lock()
		n.leaseGranted(sent, ms)
		n.mu.Unlock()
		return n.becomePrimary(ctx, resp.Epoch, "promotion manuelle")
	}
	return n.becomePrimary(ctx, epoch+1, "promotion manuelle")
}

// ---- DHCP policy ----

func (n *Node) applyDHCPPolicy() {
	if n.d.DHCP == nil {
		return
	}
	n.d.DHCP.SetPolicy(n.dhcpPolicy())
	if n.d.DHCP6 != nil {
		n.d.DHCP6.SetPolicy(n.dhcpPolicy())
	}
}

// dhcpPolicy computes the allocation (owns) and answering (serves) rules of
// this node from its role and its peers.
func (n *Node) dhcpPolicy() (owns func(string, uint32) bool, serves func(byte) bool) {
	n.mu.Lock()
	mode := n.Settings().DHCPMode
	role, partnerDown := n.role, n.partnerDown
	peerSeen := n.anyAlivePeer() != nil
	mismatch := false
	for _, p := range n.peers {
		mismatch = mismatch || (p.mismatch && p.alive(n.deadAfter()))
	}
	// Only the nodes configured now share the pool: this node and the ID
	// last seen at each peer address (a reinstalled peer replaces its old
	// ID, so both nodes compute the same split).
	nodes := []string{n.d.NodeID}
	for _, p := range n.peers {
		nodes = append(nodes, p.nodeID)
	}
	pending := n.exchangePending()
	n.mu.Unlock()
	nodes = uniq(nodes)
	all := func(string, uint32) bool { return true }
	allC := func(byte) bool { return true }
	none := func(string, uint32) bool { return false }
	noneC := func(byte) bool { return false }
	switch {
	case partnerDown && role == proto.RolePrimary:
		return all, allC
	case pending:
		// The leases of a peer that is (back) online are not known yet: it
		// may have given addresses of our share while serving the whole
		// pool. No new address until the full exchange is done; leases
		// already known here are renewed (own clients).
		if mode == "active-passive" && role != proto.RolePrimary {
			return none, noneC
		}
		return none, dhcpsrv.Buckets(nodes, n.d.NodeID)
	case mode == "active-passive" && role == proto.RolePrimary:
		return all, allC
	case mode == "active-passive" && role == proto.RoleSecondary:
		return none, noneC
	case role != proto.RolePrimary && (mode == "active-passive" || (n.witnessM == "container" && !peerSeen) || mismatch):
		// Not following a primary that may be serving the whole pool
		// (active-passive, partner-down after the witness gave it the role
		// while we are cut from it, or a peer of another protocol version
		// that cannot see us): no new address, existing leases and
		// reservations only (own clients).
		return none, dhcpsrv.Buckets(nodes, n.d.NodeID)
	default:
		// Load balancing, or a degraded state: own clients and own addresses.
		return dhcpsrv.AddressOwner(nodes, n.d.NodeID), dhcpsrv.Buckets(nodes, n.d.NodeID)
	}
}

// exchangePending reports whether this node may not know all the leases
// yet (n.mu held): before the first heartbeat round (peers unknown), or
// while a live compatible peer waits for its full lease exchange.
func (n *Node) exchangePending() bool {
	if len(n.peers) > 0 && !n.heardRound {
		return true
	}
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) && p.compat.ok && (p.needExchange || p.exchanging) {
			return true
		}
	}
	return false
}

// DHCPReady reports whether this node knows the leases of its peers: the
// first heartbeat round is done and no live peer waits for its full
// exchange. Until then the DHCP policy hands out no new address (renewals
// only); a caller starting the DHCP server may wait for it (WaitDHCPReady).
func (n *Node) DHCPReady() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return !n.exchangePending()
}

// WaitDHCPReady waits until DHCPReady (or ctx is done, or max elapsed) and
// reports whether it is.
func (n *Node) WaitDHCPReady(ctx context.Context, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		if n.DHCPReady() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
