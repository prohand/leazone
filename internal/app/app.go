// Package app wires all components together and runs a node.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"

	apispec "github.com/prohand/leazone/api"

	"github.com/prohand/leazone/internal/api"
	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/backup"
	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/caps"
	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/control"
	"github.com/prohand/leazone/internal/ddns"
	"github.com/prohand/leazone/internal/devices"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpmgr"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnsmgr"
	"github.com/prohand/leazone/internal/dnssec"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/dnsupdate"
	"github.com/prohand/leazone/internal/ethsrc"
	"github.com/prohand/leazone/internal/history"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/notify"
	"github.com/prohand/leazone/internal/offsite"
	"github.com/prohand/leazone/internal/querylog"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/stats"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/sysconf"
	"github.com/prohand/leazone/internal/tlsmgr"
	"github.com/prohand/leazone/internal/update"
	"github.com/prohand/leazone/internal/version"
	"github.com/prohand/leazone/internal/vip"
	"github.com/prohand/leazone/web"
)

// Node is a running Leazone instance.
type Node struct {
	cfg    *config.Config
	log    *slog.Logger
	db     *store.DB
	box    *secrets.Box
	master *secrets.Box // local master key, wraps the data key
	repl   *repl.Store
	auth   *auth.Service
	audit  *audit.Log
	ready  atomic.Bool

	backup       *backup.Service
	history      *history.Store
	offsite      *offsite.Service
	notify       *notify.Service
	afterRestore func(context.Context)
	writable     func() (done func(), err error) // nil on a single node
	otherPrimary func() string                   // name of the live primary, "" when none (set with writable)

	sys *sysconf.Manager
	// setupCode is asked by the first start page while no account exists.
	setupCode string
}

// ErrRestart is returned by Run when the node stopped to start again with
// new settings (saved from the web interface).
var ErrRestart = errors.New("restart requested")

// Run starts the node and blocks until ctx is cancelled. It returns
// ErrRestart when the web interface asked for a restart.
func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) (err error) {
	log.Info("starting Leazone", "version", version.Version, "commit", version.Commit, "schema", store.LatestSchema())
	ctx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	var restarting atomic.Bool
	restart := func() {
		log.Info("restarting to apply the new settings")
		restarting.Store(true)
		stopRun()
	}
	defer func() {
		if err == nil && restarting.Load() {
			err = ErrRestart
		}
	}()

	if err := checkWritable(cfg.DataDir); err != nil {
		return err
	}
	st, err := caps.Raise()
	if err != nil {
		log.Warn("capabilities", "err", err)
	} else {
		log.Info("capabilities", "effective", st.String())
	}

	n := &Node{cfg: cfg, log: log}
	if err := n.openStore(ctx); err != nil {
		return err
	}
	defer n.db.Close()

	// Settings saved from the web interface (this node, then shared ones).
	n.sys = &sysconf.Manager{DB: n.db, Box: n.box, Master: n.master, Cfg: cfg, Log: log,
		HasCap: func(name string) bool { return caps.Current().Has(name) }}
	if err := n.sys.ApplyNode(ctx); err != nil {
		return fmt.Errorf("réglages de ce nœud : %w", err)
	}
	if err := n.sys.ApplyGeneral(ctx); err != nil {
		return fmt.Errorf("réglages généraux : %w", err)
	}

	nodeID, err := n.db.Meta(ctx, "node_id")
	if err != nil {
		return err
	}
	if nodeID == "" {
		nodeID = ids.New()
		if err := n.db.SetMeta(ctx, "node_id", nodeID); err != nil {
			return err
		}
	}
	n.audit = audit.New(n.db, nodeID, log)
	n.audit.SetKey(n.box) // chain keyed with a sub-key of the shared data key

	// Replication journal: on a cluster node, local config writes are not
	// journaled until this node is elected primary.
	if n.repl, err = repl.Open(ctx, n.db); err != nil {
		return err
	}
	if err := startJournal(ctx, n.repl, cfg.Clustered(), nodeID, cfg.NodeName); err != nil {
		return err
	}
	n.history = history.New(n.db, n.repl, nodeID, log)
	if err := n.history.Recover(ctx); err != nil {
		log.Warn("history of an interrupted change", "err", err)
	}
	if err := n.sys.AdoptEnvironment(ctx); err != nil {
		log.Warn("environment settings not saved in the database", "err", err)
	}

	if n.auth, err = auth.NewService(ctx, n.db, n.box, log); err != nil {
		return err
	}
	if err := n.firstStart(ctx); err != nil {
		return err
	}

	tm, err := tlsmgr.New(ctx, n.db, n.box, log, cfg.DataDir, tlsNames(cfg))
	if err != nil {
		return err
	}
	spec, err := apispec.JSON()
	if err != nil {
		return fmt.Errorf("openapi spec: %w", err)
	}
	// DNS: interface watcher, engine and manager.
	watcher := netif.NewWatcher(log)
	go watcher.Run(ctx)
	n.sys.Ifaces = watcher.Interfaces
	engine := dnssrv.New(log, cfg.DNSPort)
	engine.TLS, engine.DoTPort = tm.TLSConfig(), cfg.DoTPort
	var node *cluster.Node
	// The statistics sampler (another goroutine) reads the node once set.
	var clusterNode atomic.Pointer[cluster.Node]
	dm := dnsmgr.New(dnsconf.New(n.db), engine, watcher, log)
	dm.DB, dm.DNSSEC = n.db, dnssec.NewStore(n.db, n.box)
	dm.BeginWrite = func() (func(), error) {
		if cn := clusterNode.Load(); cn != nil {
			return cn.BeginWrite()
		}
		if cfg.Clustered() {
			// The DNS server starts before the cluster node: it is not
			// known yet whether this node may write.
			return nil, errors.New("cluster en cours de démarrage")
		}
		return func() {}, nil
	}
	// Dynamic updates (RFC 2136) signed with a TSIG key: applied on the
	// primary only, like an API write.
	dm.TSIG = dnsupdate.NewStore(n.db, n.box, dm.Store)
	engine.SetSignatures(func(ctx context.Context, key, mac string, until time.Time) (bool, error) {
		fresh, err := dm.TSIG.UseSignature(ctx, key, mac, until)
		if cn := clusterNode.Load(); cn != nil && fresh {
			cn.AfterState(ctx) // before the update is applied
		}
		return fresh, err
	})
	engine.SetUpdater(&dnsupdate.Handler{DNS: dm.Store, Keys: dm.TSIG, Log: log, BeginWrite: dm.BeginWrite,
		AfterWrite: func(ctx context.Context) {
			if node != nil {
				node.AfterWrite(ctx)
			}
		},
		Reload: dm.Reload,
		Audit: func(ctx context.Context, e audit.Entry, throttle string) {
			if throttle != "" {
				n.audit.RecordThrottled(ctx, throttle, dnsupdate.AuditWindow, e)
				return
			}
			n.audit.Record(ctx, e)
		}})

	// Ad blocking (optional module): engine consulted by the DNS server.
	blockEngine := blocking.NewEngine()
	engine.SetBlocker(blockEngine)
	bm := blocking.NewManager(n.db, blockEngine, cfg.DataDir, log)
	bm.LocalZone = func(ctx context.Context, host string) bool { return localDomain(ctx, dm.Store, host) }
	setLocals := func(ifs []netif.Interface) {
		m := map[netip.Addr]blocking.IfInfo{}
		for _, it := range ifs {
			for _, a := range it.Addresses {
				m[a.Prefix.Addr()] = blocking.IfInfo{Name: it.Name, VLAN: it.VLANID, Prefix: a.Prefix.Masked()}
			}
		}
		blockEngine.SetLocals(m)
	}
	setLocals(watcher.Interfaces())
	watcher.Subscribe(setLocals)
	blockEngine.Route = func(a netip.Addr) string { return routeInterface(watcher.Interfaces(), a) }
	if err := bm.Reload(ctx); err != nil {
		return fmt.Errorf("blocage : %w", err)
	}
	go bm.Run(ctx)

	if err := dm.Reload(ctx); err != nil {
		return fmt.Errorf("DNS: %w", err)
	}
	go dm.Run(ctx)

	// Statistics (dashboard) and query/event logs (/data/logs.db).
	rec := stats.New()
	qlog, err := querylog.Open(filepath.Join(cfg.DataDir, "logs.db"), log)
	if err != nil {
		return fmt.Errorf("journaux : %w", err)
	}
	loadLogSettings := func(ctx context.Context) {
		if st, err := querylog.LoadSettings(ctx, n.db); err == nil {
			qlog.SetSettings(st)
		}
	}
	loadLogSettings(ctx)
	// On the way out (stop or start failure), the log writes what is
	// queued before Run returns. Not stopped by ctx itself: the last events
	// and the last save of the statistics come after it is cancelled.
	logCtx, stopLog := context.WithCancel(context.WithoutCancel(ctx))
	qlog.Start(logCtx)
	defer func() {
		stopLog()
		qlog.Wait()
	}()
	// The statistics of the last 24 hours survive a restart (saved every minute below).
	restoreStats(ctx, rec, qlog, log)
	activity := &devices.Activity{} // last question of each client (page Appareils)
	engine.SetObserver(func(qi *dnssrv.QueryInfo) {
		if qi.Source != dnssrv.SourceRefused {
			activity.Touch(qi.Client, qi.Time)
		}
		failed := qi.Rcode == dns.RcodeServerFailure || qi.Source == dnssrv.SourceError
		rec.Record(stats.Query{Time: qi.Time, Client: qi.Client.String(), Name: qi.Name, Source: qi.Source, Failed: failed,
			Type: typeName(qi.Type), Rcode: dns.RcodeToString[qi.Rcode], Latency: qi.Latency})
		qlog.AddDNS(logEntry(qi))
	})

	// DHCP: lease engine, socket, DNS registration of leases.
	dhcpEngine, err := dhcpsrv.NewEngine(ctx, n.db, log)
	if err != nil {
		return fmt.Errorf("DHCP: %w", err)
	}
	dhcpEngine.NodeID = nodeID
	// DHCPv6 address assignment (nothing without an IPv6 scope).
	dhcpEngine6, err := dhcp6.NewEngine(ctx, n.db, log)
	if err != nil {
		return fmt.Errorf("DHCPv6: %w", err)
	}
	dhcpEngine6.NodeID = nodeID
	onEvent := func(ev dhcpsrv.Event) {
		rec.RecordDHCP(ev.Time, ev.Kind)
		qlog.AddDHCP(querylog.DHCPEntry{Time: ev.Time, Event: ev.Kind, MAC: ev.MAC, IP: ev.IP, Hostname: ev.Hostname,
			ScopeID: ev.ScopeID, ScopeName: ev.ScopeName, Interface: ev.Interface, Relay: ev.Relay, Detail: ev.Detail})
	}
	dhcpEngine.OnEvent, dhcpEngine6.OnEvent = onEvent, onEvent
	dhcpConf, dhcpConf6 := dhcpconf.New(n.db), &dhcp6.ConfStore{DB: n.db}
	hm := dhcpmgr.New(dhcpConf, dm.Store, dhcpEngine, dhcpsrv.NewServer(dhcpEngine, cfg.DHCPPort, log), watcher, log)
	hm.Conf6, hm.Engine6 = dhcpConf6, dhcpEngine6
	if p := dhcpsrv.NewPinger(log); p != nil {
		dhcpEngine.Pinger, hm.PingAvailable = p, true
	}
	dhcpEngine.CanAsk = ethsrc.CanAsk
	dhcpEngine.Who, dhcpEngine.Paths = ethsrc.Who, &dhcpsrv.Paths{Route: dhcpsrv.KernelRoute, Who: ethsrc.Who}
	dhcpEngine6.Paths = &dhcpsrv.Paths{Route: dhcpsrv.KernelRoute}
	names := &ddns.Updater{DNS: dm.Store, DHCP: dhcpConf, DHCP6: dhcpConf6, Reload: dm, Log: log}
	names.Active, names.Shares = ddns.EngineHolders(dhcpEngine, dhcpEngine6)
	names.Follow = ddns.EngineFollow(dhcpEngine)
	names.Settle = ddns.EngineSettle(dhcpEngine, dhcpEngine6)
	dhcpEngine.Hooks, dhcpEngine6.Hooks = names, ddns.V6{Updater: names}
	restorer := &ddns.Restorer{Updater: names, V4: dhcpEngine, V6: dhcpEngine6}
	dm.OnReload(restorer.Check)
	// On the way out, the DNS records of the last lease changes received from
	// the other node are written before the database is closed.
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		dhcpEngine.WaitHooks(c)
		dhcpEngine6.WaitHooks(c)
	}()
	dhcpEngine.SetHostAddresses(hostAddresses(cfg))
	dhcpEngine6.SetHostAddresses(hostAddresses(cfg))
	if cfg.Clustered() {
		// The DHCP sockets open below, before the cluster node has started
		// and set the HA policy: until then, hand out no new address.
		holdDHCP(dhcpEngine)
		holdDHCP(dhcpEngine6)
	}

	// Hourly statistics: saved every minute, and once more on the way out
	// (this defer runs before the one that closes the log database).
	sample := func(now time.Time) {
		var fw []stats.FwdSample
		for _, h := range engine.Health() {
			fw = append(fw, stats.FwdSample{ID: h.ID, Healthy: h.Healthy, LatencyMs: h.LastLatencyMs})
		}
		rec.SampleForwarders(now, fw)
		if cn := clusterNode.Load(); cn != nil {
			rec.SampleHA(now, haSample(ctx, cn, dhcpEngine, nodeID, now))
		}
	}
	stopStats := saveStatsEvery(ctx, time.Minute, rec, qlog, dhcpEngine, sample, log)
	defer stopStats()

	// reloadAll applies a configuration changed from outside the API
	// (replication, restore).
	reloadAll := func(ctx context.Context) {
		if err := n.sys.ApplyGeneral(ctx); err != nil {
			log.Warn("reload general settings", "err", err)
		}
		if err := n.auth.ReloadSettings(ctx); err != nil {
			log.Warn("reload security settings", "err", err)
		}
		if err := tm.Reload(ctx); err != nil {
			log.Warn("reload certificate", "err", err)
		}
		loadLogSettings(ctx)
		if err := bm.Reload(ctx); err != nil {
			log.Warn("reload blocking", "err", err)
		}
		if err := dm.Reload(ctx); err != nil {
			log.Warn("reload DNS", "err", err)
		}
		if err := hm.Reload(ctx); err != nil {
			log.Warn("reload DHCP", "err", err)
		}
		if node != nil {
			node.Reload(ctx)
		}
	}

	// Alerts to the administrators (Paramètres > Notifications).
	n.notify = notify.New(n.db, n.box, cfg.NodeName, log)

	startDHCP := func() error {
		if err := hm.Reload(ctx); err != nil {
			return fmt.Errorf("DHCP: %w", err)
		}
		restorer.Check() // the scopes are known now
		go hm.Run(ctx)
		return nil
	}

	// High availability.
	if !cfg.Clustered() {
		if err := startDHCP(); err != nil {
			return err
		}
	} else {
		vipM, err := vip.New(cfg.VIP, cfg.VIPInterface, log)
		if err != nil {
			return err
		}
		deps := cluster.Deps{Config: cfg, DB: n.db, Repl: n.repl, Box: n.box, NodeID: nodeID, Log: log, DHCP: dhcpEngine, DHCP6: dhcpEngine6,
			VIP: vipM, VLANs: hostVLANs(watcher),
			WrapDEK: n.wrapDEK,
			Audit: func(ctx context.Context, action, target string, details map[string]any) {
				n.audit.Record(ctx, audit.Entry{Actor: "cluster", Action: action, Target: target, Details: details})
				n.notify.ClusterEvent(ctx, action, details) // role changes
			}}
		if !n.sys.KeyFixed() {
			deps.SaveKeys = n.sys.SaveKeys
		}
		if p, ok := dhcpEngine.Pinger.(*dhcpsrv.ICMPPinger); ok && p != nil {
			deps.Pinger = p
		}
		deps.ConfigApplied = reloadAll
		deps.StatsHours = func(ctx context.Context, from, to int64) ([]stats.Hour, error) {
			return localStatsHours(ctx, rec, qlog, from, to)
		}
		if node, err = cluster.New(deps); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
		clusterNode.Store(node)
		// Cluster-wide alerts are sent by the primary only (see notify.Scope).
		n.notify.Primary = node.IsPrimary
		// After cluster.New, which sets the lease synchronization hooks of
		// the engines, and before the node talks to its peers, which needs
		// the scopes.
		if err := startDHCP(); err != nil {
			return err
		}
		if err := node.Start(ctx); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
		if vipM != nil {
			defer vipM.Down()
		}
	}

	// Backup/restore must be ready before the API and the control socket
	// can call them.
	n.backup = &backup.Service{DB: n.db, Repl: n.repl, Box: n.box, Node: cfg.NodeName,
		WrapDEK: n.wrapDEK, OnRestore: n.history.Barrier}
	n.offsite = &offsite.Service{DB: n.db, Box: n.box, Log: log, Node: cfg.NodeName, NodeID: nodeID, DataDir: cfg.DataDir,
		Password: n.sys.BackupPassword, Create: n.backup.Create, Alerts: n.notify,
		Check: func(ctx context.Context, data []byte, password string) error {
			_, err := n.backup.Restore(ctx, data, password, true)
			return err
		}}
	if node != nil {
		n.offsite.Primary = node.IsPrimary
	}
	n.afterRestore = reloadAll
	if node != nil {
		n.writable, n.otherPrimary = node.BeginWrite, node.ReachablePrimary
	}
	// Renew the self-signed or Let's Encrypt HTTPS certificate while running
	// (primary only).
	tm.OnACME = func(ctx context.Context, names []string, err error) {
		e := audit.Entry{Actor: "system", Action: "tls.acme.issue", Target: "https", Result: audit.Success,
			Details: map[string]any{"names": names}}
		if err != nil {
			e.Result, e.Details["error"] = audit.Failure, err.Error()
		} else {
			info := tm.Info()
			e.Details["notAfter"], e.Details["fingerprint"] = info.NotAfter, info.Fingerprint
		}
		n.audit.Record(ctx, e)
	}
	go tm.Run(ctx, n.writable)

	known := &devices.Store{DB: n.db}
	v6 := dhcp6.New(cfg.DHCP6Port, log)
	v6.SetDUID(dhcp6.NodeDUID(nodeID))
	v6.Engine, v6.Router = dhcpEngine6, dhcp6.KernelRouter
	checker := &update.Checker{Current: version.Version, Log: log,
		Enabled: func() bool {
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			g, err := n.sys.General(c)
			return err == nil && !g.NoUpdateCheck
		},
		OnNew: func(latest, link string) { n.notify.NewVersion(ctx, version.Version, latest, link) }}
	srv := api.New(api.Deps{Config: cfg, DB: n.db, Auth: n.auth, Audit: n.audit, TLS: tm, DNS: dm, DHCP: hm, Cluster: node,
		Blocking: bm, Stats: rec, QueryLog: qlog, Backup: n.backup, Offsite: n.offsite, History: n.history, Notify: n.notify, AfterRestore: reloadAll,
		Log: log, UI: web.Dist(), Spec: spec, Sys: n.sys, Restart: restart, SetupCode: n.setupCode, Update: checker, Devices: known, Activity: activity, DHCP6: v6})

	ln, err := net.Listen("tcp", cfg.HTTPListen)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return fmt.Errorf("le port de l'interface web %s est déjà utilisé sur cet hôte : arrêtez le service qui l'occupe, ou choisissez un autre port avec LEAZONE_HTTP_LISTEN (ex : :9443)", cfg.HTTPListen)
		}
		if errors.Is(err, syscall.EACCES) {
			return fmt.Errorf("pas le droit d'écouter sur %s : ajoutez la capability NET_BIND_SERVICE ou utilisez un port >= 1024", cfg.HTTPListen)
		}
		return err
	}
	if err := ServeControl(ctx, cfg.ControlSocket, n.control, log); err != nil {
		log.Warn("control socket unavailable: CLI commands (healthcheck, admin) will not work", "err", err)
	}
	go n.autoBackups(ctx)
	go n.offsite.Run(ctx)
	go checker.Run(ctx)
	go v6.Run(ctx, func(c context.Context) (dhcp6.Config, error) { return dhcp6.Load(c, n.db) })
	go n.notify.Run(ctx, notify.SourcesOf(notify.Watched{DB: n.db, Cluster: node, DNS: dm, DHCP: dhcpEngine,
		DHCPConf: dhcpConf, TLS: tm, Blocking: bm, Devices: known, Disk: qlog.Paused, Auth: n.auth, Audit: n.audit}))
	go n.housekeeping(ctx)
	n.ready.Store(true)
	log.Info("web interface ready", "listen", cfg.HTTPListen, "publicUrl", cfg.Public())
	err = srv.ListenAndServe(ctx, ln)
	log.Info("stopped")
	return err
}

// routeInterface returns the interface the kernel uses to reach a ("" = none).
func routeInterface(ifs []netif.Interface, a netip.Addr) string {
	routes, err := netlink.RouteGet(a.AsSlice())
	if err != nil || len(routes) == 0 {
		return ""
	}
	for _, it := range ifs {
		if it.Index == routes[0].LinkIndex {
			return it.Name
		}
	}
	return ""
}

// localDomain reports whether host is in a domain of the network: a zone of
// Leazone, or a domain asked to a DNS server on a private address.
func localDomain(ctx context.Context, conf *dnsconf.Store, host string) bool {
	in := func(domain string) bool {
		d := strings.ToLower(strings.Trim(domain, "."))
		return d != "" && (host == d || strings.HasSuffix(host, "."+d))
	}
	if zones, err := conf.Zones(ctx); err == nil {
		for _, z := range zones {
			if in(z.Name) {
				return true
			}
		}
	}
	if zones, err := conf.SecondaryZones(ctx); err == nil {
		for _, z := range zones {
			if in(z.Name) {
				return true
			}
		}
	}
	if list, err := conf.Forwarders(ctx); err == nil {
		for _, f := range list {
			if a, err := netip.ParseAddr(f.Address); err == nil && f.Enabled && (a.IsPrivate() || a.IsLoopback()) && in(f.Domain) {
				return true
			}
		}
	}
	return false
}

// hostAddresses lists the addresses DHCP must never hand out although they
// may not be on this node's interfaces: the virtual IP and the IP literals
// of the cluster nodes (a host name is not resolved here).
func hostAddresses(cfg *config.Config) []netip.Addr {
	var out []netip.Addr
	if p, err := netip.ParsePrefix(cfg.VIP); err == nil {
		out = append(out, p.Addr())
	}
	for _, s := range append([]string{cfg.ClusterAddr}, cfg.Peers...) {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// holdDHCP sets the DHCP policy of a cluster node that has not started its
// cluster yet: no new address and no client served on its own initiative,
// like a passive node; existing leases are still renewed. The cluster node
// replaces it as soon as it starts.
func holdDHCP(e interface {
	SetPolicy(func(string, uint32) bool, func(byte) bool)
}) {
	e.SetPolicy(func(string, uint32) bool { return false }, func(byte) bool { return false })
}

func (n *Node) openStore(ctx context.Context) error {
	var err error
	n.db, err = store.Open(filepath.Join(n.cfg.DataDir, "leazone.db"))
	if err != nil {
		return err
	}
	if err := n.db.Migrate(ctx, filepath.Join(n.cfg.DataDir, "backups"), n.log); err != nil {
		return err
	}
	master, err := secrets.LoadOrCreateMasterKey(filepath.Join(n.cfg.DataDir, "keys", "master.key"))
	if err != nil {
		return err
	}
	mbox, err := secrets.NewBox(master)
	if err != nil {
		return err
	}
	wrapped, err := n.db.Meta(ctx, "dek")
	if err != nil {
		return err
	}
	var dek []byte
	if wrapped == "" {
		dek = secrets.NewDEK()
		if err := n.db.SetMeta(ctx, "dek", mbox.Seal(dek, "dek")); err != nil {
			return err
		}
	} else if dek, err = mbox.Open(wrapped, "dek"); err != nil {
		return fmt.Errorf("cannot unlock the data key with %s: %w", filepath.Join(n.cfg.DataDir, "keys", "master.key"), err)
	}
	n.master = mbox
	n.box, err = secrets.NewBox(dek)
	return err
}

// wrapDEK seals a data key with the local master key, as stored in meta.
func (n *Node) wrapDEK(dek []byte) string { return n.master.Seal(dek, "dek") }

// startJournal sets the replication journal at start: off on a cluster node
// (until it is elected), on for a node alone. A node taken out of a cluster
// opens its own epoch: its changes would else carry the numbers (epoch, seq)
// of the former primary's, and pass for them if it joins again.
func startJournal(ctx context.Context, s *repl.Store, clustered bool, nodeID, name string) error {
	epoch, _, err := s.Position(ctx)
	if err != nil {
		return err
	}
	if !clustered && epoch > 0 && s.EpochNode(ctx, epoch) != nodeID {
		last, err := s.MaxEpoch(ctx)
		if err != nil {
			return err
		}
		return s.BeginEpoch(ctx, last+1, nodeID, name, "nœud seul (hors cluster)")
	}
	return s.SetRecording(ctx, !clustered, epoch)
}

// hostVLANs describes the host VLANs for the cluster gap check.
func hostVLANs(w *netif.Watcher) func() []string {
	return func() []string {
		var out []string
		for _, it := range w.Interfaces() {
			if it.VLANID == 0 {
				continue
			}
			net := ""
			for _, a := range it.Addresses {
				if a.Prefix.Addr().Is4() {
					net = a.Prefix.Masked().String()
					break
				}
			}
			out = append(out, fmt.Sprintf("%d (%s)", it.VLANID, net))
		}
		sort.Strings(out)
		return out
	}
}

// firstStart prepares the first start on an empty database. Without
// LEAZONE_ADMIN_PASSWORD_FILE, the web interface asks for the first admin
// account: a setup code printed here (docker logs) protects that page.
func (n *Node) firstStart(ctx context.Context) error {
	count, err := n.auth.UserCount(ctx)
	if err != nil || count > 0 {
		return err
	}
	if n.cfg.AdminPassword == "" {
		if n.cfg.Clustered() {
			// Accounts come from the primary.
			n.log.Info("no account yet: waiting for the configuration of the cluster primary")
			return nil
		}
		n.setupCode = setupCode()
		// Printed on stdout only (docker logs), never written to the log file.
		fmt.Fprintf(os.Stdout, "\n"+
			"╔══════════════════════════════════════════════════════════════╗\n"+
			"║  Premier démarrage de Leazone                                ║\n"+
			"║  Ouvrez https://<ip-du-serveur>:%-29s║\n"+
			"║  Code d'installation : %-38s║\n"+
			"║  Il est demandé pour créer le compte administrateur.         ║\n"+
			"║  Un nouveau code est donné à chaque démarrage.               ║\n"+
			"╚══════════════════════════════════════════════════════════════╝\n\n", httpPort(n.cfg.HTTPListen), n.setupCode)
		return nil
	}
	u, err := n.auth.CreateUser(ctx, n.cfg.AdminUser, auth.RoleAdmin, n.cfg.AdminPassword)
	if err != nil {
		var verr auth.ErrValidation
		if errors.As(err, &verr) {
			return fmt.Errorf("initial admin account: %v", map[string]string(verr))
		}
		return err
	}
	n.audit.Record(ctx, audit.Entry{Actor: "system", Action: "user.create", Target: u.Username,
		Details: map[string]any{"role": "admin", "firstStart": true}})
	n.log.Info("initial admin account created from secret file", "user", u.Username)
	return nil
}

// setupCode returns a code such as "K7QM-2XVD-9HTA" (60 bits).
func setupCode() string {
	c := strings.ToUpper(ids.Random(8))[:12]
	return c[:4] + "-" + c[4:8] + "-" + c[8:]
}

// httpPort returns the port of a listen address (":8443" -> "8443").
func httpPort(listen string) string {
	if _, p, err := net.SplitHostPort(listen); err == nil {
		return p
	}
	return listen
}

// purgeHistory applies the retention of the configuration history
// (Paramètres > Journaux).
func (n *Node) purgeHistory(ctx context.Context) {
	st, err := querylog.LoadSettings(ctx, n.db)
	if err == nil {
		_, err = n.history.Purge(ctx, st.HistoryDays)
	}
	if err != nil {
		n.log.Warn("history purge", "err", err)
	}
}

func (n *Node) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	n.audit.Maintain(ctx, n.auth.Security().AuditRetentionDays) // verifies and anchors at startup
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := n.auth.PurgeSessions(ctx); err != nil {
				n.log.Warn("session purge", "err", err)
			}
			if err := n.auth.PurgeGuard(ctx); err != nil {
				n.log.Warn("login counters purge", "err", err)
			}
			// Audit retention, chain heads in the application log, daily check.
			n.audit.Maintain(ctx, n.auth.Security().AuditRetentionDays)
			n.purgeHistory(ctx)
			// Keep the journal bounded; a single node has nobody to ship state to.
			_ = n.repl.Trim(ctx, 20000)
			if !n.cfg.Clustered() {
				_ = n.repl.ClearOutbox(ctx)
			} else {
				_ = n.repl.TrimOutbox(ctx, 100000) // peer down for a long time
			}
		}
	}
}

// autoBackups writes a daily backup in /data/backups when a backup
// password is configured.
func (n *Node) autoBackups(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if pw := n.sys.BackupPassword(ctx); pw == "" {
			// Off (Paramètres > Sauvegarde): checked again every hour.
			n.notify.BackupOff()
		} else if path, err := n.backup.Auto(ctx, n.cfg.DataDir, pw); err != nil {
			n.log.Warn("automatic backup failed", "err", err)
			if ctx.Err() == nil { // not the shutdown
				n.notify.BackupResult(ctx, err)
			}
		} else {
			if path != "" {
				n.log.Info("automatic backup written", "file", path)
				n.offsite.Kick() // copies it to the other destinations
			}
			n.notify.BackupResult(ctx, nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// localOnly is added to the answer of a rescue command run without a primary.
const localOnly = "\nAttention : aucun primaire n'est joignable. Ce changement n'existe que sur ce nœud et peut être perdu à la prochaine " +
	"synchronisation : une fois le cluster rétabli, relancez cette commande sur le primaire."

// rescueWrite prepares a config change asked from the CLI: call done once it
// is written. When another node is primary it refuses and names it; without a
// primary the change stays possible (locked out administrator), with a warning
// to add to the answer.
func (n *Node) rescueWrite() (done func(), warning string, err error) {
	if n.writable == nil {
		return func() {}, "", nil
	}
	done, err = n.writable()
	if err == nil {
		return done, "", nil
	}
	var notPrimary cluster.NotPrimaryError
	if !errors.As(err, &notPrimary) {
		return nil, "", err // this node is primary but changes are paused
	}
	if name := n.otherPrimary(); name != "" {
		return nil, "", fmt.Errorf("ce nœud n'est pas le primaire : lancez cette commande sur le primaire (%s)", name)
	}
	return func() {}, localOnly, nil
}

// control answers CLI sub-commands on the local socket.
func (n *Node) control(ctx context.Context, req control.Request) control.Response {
	switch req.Cmd {
	case "caps":
		return control.Response{OK: true, Message: caps.Current().String()}
	case "health":
		if !n.ready.Load() {
			return control.Response{Message: "starting"}
		}
		if err := n.db.PingContext(ctx); err != nil {
			return control.Response{Message: "database: " + err.Error()}
		}
		return control.Response{OK: true, Message: "ok"}
	case "reset-mfa":
		done, warning, err := n.rescueWrite()
		if err != nil {
			return control.Response{Message: err.Error()}
		}
		defer done()
		u, err := n.auth.GetUserByName(ctx, req.Args["user"])
		if err != nil {
			return control.Response{Message: "utilisateur introuvable : " + req.Args["user"]}
		}
		if err := n.auth.ResetMFA(ctx, u.ID); err != nil {
			return control.Response{Message: err.Error()}
		}
		_ = n.auth.RevokeUserSessions(ctx, u.ID, "")
		n.audit.Record(ctx, audit.Entry{Actor: "cli (docker exec)", Action: "user.mfa_reset", Target: u.Username})
		return control.Response{OK: true, Message: "MFA réinitialisé pour " + u.Username + ". Il devra le reconfigurer à la prochaine connexion." + warning}
	case "reset-password":
		done, warning, err := n.rescueWrite()
		if err != nil {
			return control.Response{Message: err.Error()}
		}
		defer done()
		u, err := n.auth.GetUserByName(ctx, req.Args["user"])
		if err != nil {
			return control.Response{Message: "utilisateur introuvable : " + req.Args["user"]}
		}
		pw := ids.Password(20)
		if err := n.auth.ResetPassword(ctx, u.ID, pw, ""); err != nil {
			return control.Response{Message: err.Error()}
		}
		// Unlock the account in case it was locked by failed attempts.
		_ = n.auth.UnlockUser(ctx, u.Username)
		n.audit.Record(ctx, audit.Entry{Actor: "cli (docker exec)", Action: "user.password_reset", Target: u.Username})
		return control.Response{OK: true, Message: "Nouveau mot de passe pour " + u.Username + " : " + pw + warning}
	case "backup":
		pw := req.Args["password"]
		if pw == "" {
			pw = n.sys.BackupPassword(ctx)
		}
		if pw == "" {
			return control.Response{Message: "mot de passe requis : --password-file, ou sauvegardes automatiques activées dans Paramètres > Sauvegarde"}
		}
		data, err := n.backup.Create(ctx, pw)
		if err != nil {
			return control.Response{Message: err.Error()}
		}
		n.audit.Record(ctx, audit.Entry{Actor: "cli (docker exec)", Action: "backup.create", Target: n.cfg.NodeName})
		return control.Response{OK: true, Data: map[string]any{"content": string(data)}}
	case "restore":
		pw := req.Args["password"]
		if pw == "" {
			pw = n.sys.BackupPassword(ctx)
		}
		dry := req.Args["dryRun"] == "true"
		if !dry && n.writable != nil {
			done, err := n.writable()
			if err != nil {
				return control.Response{Message: err.Error()}
			}
			defer done()
		}
		ctx = history.Begin(ctx, "cli (docker exec)", "")
		res, err := n.backup.RestoreWith(ctx, []byte(req.Args["content"]), pw, backup.RestoreOptions{DryRun: dry,
			KeepTokens: req.Args["keepTokens"] == "true", AcceptOldFormat: req.Args["acceptOldFormat"] == "true"})
		if err != nil {
			return control.Response{Message: err.Error()}
		}
		if dry {
			msg := fmt.Sprintf("Sauvegarde valide : %s, version %s, nœud %s.", res.CreatedAt.Format("2006-01-02 15:04 UTC"), res.Version, res.Node)
			if sum := res.Summary(); sum != "" {
				msg += "\nÀ la restauration : " + sum + "."
			}
			return control.Response{OK: true, Message: msg}
		}
		n.afterRestore(ctx)
		n.audit.Record(ctx, audit.Entry{Actor: "cli (docker exec)", Action: "backup.restore", Target: res.Node,
			Details: map[string]any{"createdAt": res.CreatedAt, "tables": res.Tables, "users": res.Users, "tsigKeys": res.TSIGKeys,
				"tsigScopes": res.TSIGScopes, "settings": res.Settings, "transfers": res.Transfers, "tokens": res.Tokens,
				"revokedTokens": res.RevokedTokens, "oldFormat": res.OldFormat}})
		if _, err := n.history.Record(ctx, history.ActionRestore, res.Node); err != nil {
			n.log.Warn("history write failed", "err", err)
		}
		msg := fmt.Sprintf("Configuration restaurée (sauvegarde du %s, nœud %s).", res.CreatedAt.Format("2006-01-02 15:04 UTC"), res.Node)
		if sum := res.Summary(); sum != "" {
			msg += "\nÀ noter : " + sum + "."
		}
		return control.Response{OK: true, Message: msg}
	case "witness-key":
		c, err := n.sys.Credentials(ctx)
		if err != nil {
			return control.Response{Message: err.Error()}
		}
		// Recorded like the same reading in the interface.
		n.audit.Record(ctx, audit.Entry{Actor: "cli (docker exec)", Action: "cluster.credentials.show", Target: "cluster"})
		return control.Response{OK: true, Message: c.WitnessKey}
	case "setup-code":
		if n.setupCode == "" {
			return control.Response{Message: "pas de code : le compte administrateur existe déjà"}
		}
		if c, err := n.auth.UserCount(ctx); err != nil || c > 0 {
			return control.Response{Message: "pas de code : le compte administrateur existe déjà"}
		}
		return control.Response{OK: true, Message: "Code d'installation : " + n.setupCode}
	case "reset-ui-allowlist":
		done, warning, err := n.rescueWrite()
		if err != nil {
			return control.Response{Message: err.Error()}
		}
		defer done()
		sec := n.auth.Security()
		sec.UIAllowedNetworks = nil
		if _, err := n.auth.SetSecurity(ctx, sec); err != nil {
			return control.Response{Message: err.Error()}
		}
		n.audit.Record(ctx, audit.Entry{Actor: "cli (docker exec)", Action: "settings.update", Target: "security",
			Details: map[string]any{"uiAllowedNetworks": "cleared"}})
		return control.Response{OK: true, Message: "Liste d'IP autorisées vidée : l'interface est de nouveau accessible depuis tous les réseaux." + warning}
	}
	return control.Response{Message: "commande inconnue : " + req.Cmd}
}

func tlsNames(cfg *config.Config) []string {
	var names []string
	if pub := cfg.Public(); pub != "" {
		if u, err := url.Parse(pub); err == nil {
			names = append(names, u.Hostname())
		}
	}
	if h, err := os.Hostname(); err == nil {
		names = append(names, h)
	}
	return names
}

// ServeControl serves the CLI control socket, creating its directory first
// (private to this user when it does not exist yet).
func ServeControl(ctx context.Context, path string, h control.Handler, log *slog.Logger) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return control.Serve(ctx, path, h, log)
}

// CheckWritable is checkWritable for other commands (witness).
func CheckWritable(dir string) error { return checkWritable(dir) }

// checkWritable fails early with a clear message when the data volume is not
// writable (wrong owner after changing LEAZONE_UID, read-only mount...).
func checkWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("cannot create %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".write-test-*")
	if err != nil {
		return fmt.Errorf("le dossier %s n'est pas accessible en écriture pour l'UID %d : sur l'hôte, lancez "+
			"'chown -R %d:%d <volume>' ou corrigez LEAZONE_UID/LEAZONE_GID (%w)", dir, os.Getuid(), os.Getuid(), os.Getgid(), err)
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// logEntry is the line of the query log for a question.
func logEntry(qi *dnssrv.QueryInfo) querylog.DNSEntry {
	return querylog.DNSEntry{Time: qi.Time, Client: qi.Client.String(), Name: strings.TrimSuffix(strings.ToLower(qi.Name), "."),
		Type: typeName(qi.Type), Rcode: dns.RcodeToString[qi.Rcode], Source: qi.Source,
		LatencyMs: float64(qi.Latency.Microseconds()) / 1000, Answer: qi.Answer}
}

// typeName names a record type for the log and the statistics: TYPE12345 for
// one without a name (RFC 3597), never an empty text.
func typeName(t uint16) string {
	if s := dns.TypeToString[t]; s != "" {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}
