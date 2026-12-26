// Package dnsmgr ties the DNS configuration, the DNS engine and the host
// interfaces together: it reloads the engine after each change and keeps
// the listeners in line with the interfaces where DNS is enabled.
package dnsmgr

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/dnsupdate"
	"github.com/prohand/leazone/internal/modules"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/store"
)

// Interfaces is the source of host interfaces (netif.Watcher in production).
type Interfaces interface {
	Interfaces() []netif.Interface
	Subscribe(func([]netif.Interface))
	Kick()
}

// Manager owns the DNS runtime.
type Manager struct {
	Store  *dnsconf.Store
	Engine *dnssrv.Engine
	Ifaces Interfaces
	log    *slog.Logger

	// DNSSEC (optional): key store, modules state and whether this node
	// writes the configuration (only that node runs key maintenance).
	DNSSEC *dnssec.Store
	DB     *store.DB
	// BeginWrite, when set, tells whether this node may change the config
	// (cluster primary) and holds that right until done is called, so a
	// role change waits for the key rollover to be recorded.
	BeginWrite func() (done func(), err error)
	// TSIG keys of the dynamic updates (optional).
	TSIG *dnsupdate.Store

	mu       sync.Mutex // serializes reloads
	reloaded func()     // see OnReload

	nextMu     sync.Mutex
	next       *reloadRun // asked for, not started yet
	lastReload struct {   // protected by mu
		end  time.Time
		took time.Duration
	}

	soonMu   sync.Mutex
	soon     *time.Timer
	lastSoon time.Time // start of the last reload run by ReloadSoon
	fails    int       // failed ReloadSoon reloads in a row

	// Zone transfers (secondary.go, publish.go).
	wake        chan struct{} // something to do now
	fetches     chan struct{} // zones being copied
	secMu       sync.Mutex    // protects secondaries; taken after mu
	secondaries map[string]*secondary
	published   map[string]*published // runTransfers only

	roleMu   sync.Mutex
	readOnly bool // this node could not write at the last noteRole

	warned sync.Map // extra listen addresses already reported as ignored
}

// Reload pacing of ReloadSoon: changes are merged for reloadDelay, and two
// such reloads (a full rebuild, with re-signing of signed zones) are at
// least reloadMinGap apart, so a stream of DHCP changes (many leases at
// boot time, a flood of clients) cannot keep the server rebuilding.
const (
	reloadDelay  = 200 * time.Millisecond
	reloadMinGap = 2 * time.Second
	// A failed reload (a passing SQLite error) is tried again after
	// reloadRetryMin, doubled at each failure up to reloadRetryMax.
	reloadRetryMin = time.Second
	reloadRetryMax = time.Minute
)

// retryDelay is the wait before trying again after fails failed reloads.
func retryDelay(fails int) time.Duration {
	return min(reloadRetryMin<<min(fails-1, 6), reloadRetryMax)
}

// soonDelay is the wait before the next ReloadSoon reload.
func soonDelay(now, last time.Time) time.Duration {
	return max(reloadDelay, reloadMinGap-now.Sub(last))
}

// ReloadSoon schedules a reload, merging bursts of changes.
func (m *Manager) ReloadSoon() {
	m.soonMu.Lock()
	defer m.soonMu.Unlock()
	if m.soon != nil {
		return
	}
	m.soon = time.AfterFunc(soonDelay(time.Now(), m.lastSoon), m.reloadSoonRun)
}

// reloadSoonRun is the reload of ReloadSoon. A failed one is tried again
// later, unless a new change already scheduled a reload.
func (m *Manager) reloadSoonRun() {
	m.soonMu.Lock()
	m.soon = nil
	m.lastSoon = time.Now()
	m.soonMu.Unlock()
	err := m.Reload(context.Background())
	m.soonMu.Lock()
	defer m.soonMu.Unlock()
	if err == nil {
		m.fails = 0
		return
	}
	m.fails++
	d := retryDelay(m.fails)
	m.log.Error("DNS reload", "err", err, "retry_in", d)
	if m.soon == nil {
		m.soon = time.AfterFunc(d, m.reloadSoonRun)
	}
}

// New builds a manager.
func New(store *dnsconf.Store, engine *dnssrv.Engine, ifaces Interfaces, log *slog.Logger) *Manager {
	m := &Manager{Store: store, Engine: engine, Ifaces: ifaces, log: log,
		wake: make(chan struct{}, 1), fetches: make(chan struct{}, maxFetches)}
	engine.SetNotifyHandler(m.notified)
	engine.SetRoleCheck(func() { m.noteRole() })
	ifaces.Subscribe(func([]netif.Interface) { m.refreshListeners(context.Background()) })
	return m
}

// OnReload sets a function called after each reload, which must not block.
func (m *Manager) OnReload(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloaded = f
}

// reloadRun is a reload that several changes may share.
type reloadRun struct {
	done chan struct{}
	err  error
}

// Reload pushes the whole configuration to the engine and updates listeners.
// It returns once what was saved before the call is applied: changes made
// while a reload runs share the next one, so that many writes at once do not
// each rebuild every zone.
func (m *Manager) Reload(ctx context.Context) error {
	m.nextMu.Lock()
	if r := m.next; r != nil {
		m.nextMu.Unlock()
		<-r.done
		return r.err
	}
	r := &reloadRun{done: make(chan struct{}), err: errors.New("DNS reload interrupted")}
	m.next = r
	m.nextMu.Unlock()
	defer close(r.done)
	m.mu.Lock()
	wait := reloadPause(time.Since(m.lastReload.end), m.lastReload.took)
	m.mu.Unlock()
	time.Sleep(wait)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextMu.Lock()
	m.next = nil // from here on, a new change needs another reload
	m.nextMu.Unlock()
	start := time.Now()
	// Shared: the end of the request that asked first does not stop it.
	r.err = m.reload(context.WithoutCancel(ctx))
	m.lastReload.end, m.lastReload.took = time.Now(), time.Since(start)
	if r.err == nil && m.reloaded != nil {
		m.reloaded()
	}
	return r.err
}

// reloadPause is the wait before a reload that follows another one, ended
// since: as long as that one took, so that a stream of changes to a large
// configuration leaves time for the rest. Nothing when it was short.
func reloadPause(since, took time.Duration) time.Duration {
	if took < 100*time.Millisecond {
		return 0
	}
	return max(0, min(took, reloadMinGap)-since)
}

// reload is one run of Reload (m.mu held).
func (m *Manager) reload(ctx context.Context) error {
	zones, err := m.Store.Zones(ctx)
	if err != nil {
		return err
	}
	recs, err := m.Store.AllRecords(ctx)
	if err != nil {
		return err
	}
	fwd, err := m.Store.Forwarders(ctx)
	if err != nil {
		return err
	}
	st, err := m.Store.Settings(ctx)
	if err != nil {
		return err
	}
	views, err := m.Store.Views(ctx)
	if err != nil {
		return err
	}
	m.Engine.SetViews(views)
	if m.DB != nil {
		mods, err := modules.Get(ctx, m.DB)
		if err != nil {
			return err
		}
		c := dnssrv.DNSSECConfig{Validate: mods.DNSSECValidation}
		if mods.DNSSEC && m.DNSSEC != nil {
			if c.Keys, err = m.DNSSEC.SigningKeys(ctx); err != nil {
				return err
			}
			if c.NSECMode, err = m.DNSSEC.NSECModes(ctx); err != nil {
				return err
			}
		}
		m.Engine.SetDNSSEC(c)
	}
	var keys []dnssrv.TSIGKey
	if m.TSIG != nil {
		if keys, err = m.TSIG.ServerKeys(ctx); err != nil {
			return err
		}
		m.Engine.SetTSIGKeys(keys)
	}
	if err := m.loadSecondaries(ctx, keys); err != nil {
		return err
	}
	m.Engine.Load(zones, recs, fwd, st)
	m.wakeTransfers()
	return m.applyListeners(ctx, st)
}

func (m *Manager) refreshListeners(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.Store.Settings(ctx)
	if err == nil {
		err = m.applyListeners(ctx, st)
	}
	if err != nil {
		m.log.Warn("DNS listeners refresh", "err", err)
	}
}

// applyListeners computes the IPs to serve: addresses of interfaces with DNS
// enabled, plus the extra addresses of the settings.
func (m *Manager) applyListeners(ctx context.Context, st dnsconf.Settings) error {
	set, err := m.Store.InterfaceSettings(ctx)
	if err != nil {
		return err
	}
	var addrs []dnssrv.ListenAddr
	for _, it := range m.Ifaces.Interfaces() {
		if !set[it.Name].DNSEnabled {
			continue
		}
		for _, a := range it.Addresses {
			addrs = append(addrs, dnssrv.ListenAddr{IP: a.Prefix.Addr(), Interface: it.Name})
		}
	}
	for _, s := range st.ExtraListenAddresses {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if ip = ip.Unmap(); ip.IsUnspecified() {
			// Refused by the settings now; an older configuration may still
			// hold one: listening on every address would serve the WAN.
			if _, done := m.warned.LoadOrStore(s, true); !done {
				m.log.Warn("DNS: extra listen address ignored (all addresses): list the addresses to serve", "address", s)
			}
			continue
		}
		addrs = append(addrs, dnssrv.ListenAddr{IP: ip})
	}
	m.Engine.SetDoT(st.DoT)
	m.Engine.SetListeners(addrs)
	return nil
}

// Run retries failed listeners, keeps the forwarders' health current,
// renews signatures and maintains DNSSEC keys until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	var tasks sync.WaitGroup
	tasks.Go(func() { m.runTransfers(ctx) })
	tasks.Go(func() { m.watchRole(ctx) })
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var lastMaintain time.Time
	for {
		select {
		case <-ctx.Done():
			m.Engine.Close()
			tasks.Wait() // nothing runs once Run has returned
			return
		case <-t.C:
			m.Engine.Retry()
			go m.Engine.ProbeForwarders(ctx)
			reload := m.Engine.NeedsResign(time.Now())
			if time.Since(lastMaintain) > 5*time.Minute {
				lastMaintain = time.Now()
				if m.TSIG != nil {
					if err := m.TSIG.PurgeSignatures(ctx); err != nil {
						m.log.Warn("purge of the update signatures", "err", err)
					}
				}
				if changed, err := m.maintain(ctx); err != nil {
					m.log.Warn("DNSSEC key maintenance", "err", err)
				} else if changed {
					reload = true
				}
			}
			if reload {
				if err := m.Reload(ctx); err != nil {
					m.log.Error("DNS reload", "err", err)
				}
			}
		}
	}
}

// noteRole tells the engine that this node cannot write, or could not until
// now: once primary, it must refuse the dynamic updates signed before, which
// the previous primary may have applied.
func (m *Manager) noteRole() (told bool) {
	if m.BeginWrite == nil {
		return false
	}
	m.roleMu.Lock()
	defer m.roleMu.Unlock()
	done, err := m.BeginWrite()
	if err == nil {
		done()
	}
	if told = err != nil || m.readOnly; told {
		m.Engine.NotWritable(time.Now())
	}
	m.readOnly = err != nil
	return told
}

// watchRole runs noteRole every second.
func (m *Manager) watchRole(ctx context.Context) {
	if m.BeginWrite == nil {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		m.noteRole()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) maintain(ctx context.Context) (bool, error) {
	if m.DNSSEC == nil || m.DB == nil {
		return false, nil
	}
	if m.BeginWrite != nil {
		done, err := m.BeginWrite()
		if err != nil {
			return false, nil
		}
		defer done()
	}
	mods, err := modules.Get(ctx, m.DB)
	if err != nil || !mods.DNSSEC {
		return false, err
	}
	changed, err := m.DNSSEC.Maintain(ctx)
	if changed {
		m.log.Info("DNSSEC keys rolled over")
	}
	return changed, err
}
