package dnsmgr

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/dnsxfr"
	"github.com/prohand/leazone/internal/store"
)

// Secondary zones: each node keeps its own copy of them. It asks a primary
// for its serial at the rhythm of the SOA (or on a NOTIFY), copies the zone
// when it is newer, and keeps the copy in its database for the next start.

// Bounds on the timers of the SOA, set by the other server.
const (
	minRefresh = time.Minute
	maxRefresh = 24 * time.Hour
	minExpire  = time.Hour
	maxExpire  = 24 * 7 * 24 * time.Hour
	// maxFirstRetry is the longest wait between two attempts while the zone
	// was never copied.
	maxFirstRetry = time.Hour
	// notifyGap is the shortest time between two checks asked by NOTIFY.
	notifyGap = 5 * time.Second
	// maxFetches is the number of zones copied at the same time.
	maxFetches = 2
)

// States of a secondary zone on this node.
const (
	StateOK      = "ok"
	StateLate    = "late"    // served, but the last check failed
	StateEmpty   = "empty"   // never copied: not served
	StateExpired = "expired" // not confirmed for too long: no longer served
)

// SecondaryStatus is the state of a secondary zone on this node.
type SecondaryStatus struct {
	State         string     `json:"state"`
	Refreshing    bool       `json:"refreshing"`
	Serial        uint32     `json:"serial"`
	Records       int        `json:"records"`
	Signed        bool       `json:"signed"`
	Primary       string     `json:"primary"` // server of the last copy
	TransferredAt *time.Time `json:"transferredAt"`
	CheckedAt     *time.Time `json:"checkedAt"` // last time a primary confirmed the copy
	NextCheckAt   *time.Time `json:"nextCheckAt"`
	ExpiresAt     *time.Time `json:"expiresAt"`
	Error         string     `json:"error"` // of the last check, "" = it succeeded
}

type secondary struct {
	def    *dnsconf.SecondaryZone
	key    *dnssrv.TSIGKey
	keyErr error

	copy *dnssrv.ZoneCopy // nil = none
	info dnsconf.ZoneCopy

	next    time.Time // of the next check
	last    time.Time // start of the last one
	fails   int
	err     string
	full    bool          // copy it whatever the serial
	running chan struct{} // closed at the end of the check, nil = none
	again   bool          // check once more after the one running
}

func clamp(sec uint32, lo, hi time.Duration) time.Duration {
	return min(max(time.Duration(sec)*time.Second, lo), hi)
}

func (z *secondary) expiry() time.Time {
	soa := z.copy.SOA()
	return z.info.CheckedAt.Add(max(clamp(soa.Expire, minExpire, maxExpire), 2*clamp(soa.Refresh, minRefresh, maxRefresh)))
}

// loadSecondaries updates the zones to copy and gives the copies to the
// engine (under m.mu, before Engine.Load).
func (m *Manager) loadSecondaries(ctx context.Context, keys []dnssrv.TSIGKey) error {
	defs, err := m.Store.SecondaryZones(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	m.secMu.Lock()
	defer m.secMu.Unlock()
	kept := map[string]*secondary{}
	for _, d := range defs {
		z := m.secondaries[d.ID]
		if z == nil {
			z = &secondary{def: d, next: now}
			info, data, err := m.Store.LoadCopy(ctx, d.ID)
			if err == nil {
				var rrs []dns.RR
				if rrs, err = dnsxfr.Decode(data); err == nil {
					if z.copy, err = dnssrv.NewZoneCopy(d.Name, rrs); err == nil {
						z.info = info
						// The primaries were changed, and none of them copied yet
						// when this node stopped: same as below. The date also
						// covers another order or another key; with a clock that
						// is late, it only means a copy too many.
						z.full = !slices.Contains(d.Primaries, info.Primary) || d.UpdatedAt.After(info.CheckedAt)
						z.copy.SetExpiry(z.expiry())
					}
				}
			}
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				m.log.Warn("DNS secondary zone: saved copy not usable, copying again", "zone", d.Name, "err", err)
			}
		} else if d.TSIGKeyID != z.def.TSIGKeyID || !slices.Equal(d.Primaries, z.def.Primaries) {
			// Other servers may have another content for the same serial.
			z = &secondary{def: d, next: now, full: true, copy: z.copy, info: z.info}
		}
		z.def, z.key, z.keyErr = d, nil, nil
		if d.TSIGKeyID != "" {
			i := slices.IndexFunc(keys, func(k dnssrv.TSIGKey) bool { return k.ID == d.TSIGKeyID && k.Transfer })
			if i >= 0 {
				z.key = &keys[i]
			} else {
				z.keyErr = errors.New("la clé TSIG choisie n'existe plus ou n'est pas lisible : choisissez-en une autre")
			}
		}
		kept[d.ID] = z
	}
	gone := m.secondaries == nil // at start: deleted while this node was off
	for id := range m.secondaries {
		gone = gone || kept[id] == nil
	}
	if gone {
		if err := m.Store.DropOrphanCopies(ctx); err != nil {
			return err
		}
	}
	m.secondaries = kept
	m.pushSecondaries()
	return nil
}

// pushSecondaries gives the copies to the engine, for its next Load.
func (m *Manager) pushSecondaries() {
	list := make([]*dnssrv.Secondary, 0, len(m.secondaries))
	for id, z := range m.secondaries {
		s := &dnssrv.Secondary{ID: id, Name: dns.Fqdn(z.def.Name), Copy: z.copy}
		for _, p := range z.def.Primaries {
			if ap, err := netip.ParseAddrPort(p); err == nil {
				s.Primaries = append(s.Primaries, ap.Addr())
			}
		}
		list = append(list, s)
	}
	m.Engine.SetSecondaries(list)
}

// notified is called when a primary announces a change.
func (m *Manager) notified(id string) {
	m.secMu.Lock()
	defer m.secMu.Unlock()
	z := m.secondaries[id]
	if z == nil {
		return
	}
	if z.running != nil {
		z.again = true
		return
	}
	if at := z.last.Add(notifyGap); at.Before(z.next) {
		z.next = at
	}
	m.wakeTransfers()
}

func (m *Manager) wakeTransfers() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// startChecks starts the checks that are due.
func (m *Manager) startChecks(ctx context.Context) {
	m.secMu.Lock()
	defer m.secMu.Unlock()
	now := time.Now()
	for _, z := range m.secondaries {
		if z.running == nil && !now.Before(z.next) {
			m.startCheck(ctx, z)
		}
	}
}

// startCheck checks a zone in the background (under m.secMu).
func (m *Manager) startCheck(ctx context.Context, z *secondary) {
	z.running, z.last, z.again = make(chan struct{}), time.Now(), false
	// What the check uses is read here: the fields change under the lock.
	job := *z
	go func() {
		select {
		case m.fetches <- struct{}{}:
		case <-ctx.Done():
			return
		}
		defer func() { <-m.fetches }()
		m.check(ctx, z, job)
	}()
}

// check compares the serials and copies the zone if needed.
func (m *Manager) check(ctx context.Context, z *secondary, job secondary) {
	fresh, info, confirmed, err := m.fetch(ctx, job)
	if ctx.Err() != nil {
		return // stopping
	}
	var data []byte
	m.secMu.Lock()
	defer m.secMu.Unlock()
	defer func() {
		close(z.running)
		z.running = nil
	}()
	if m.secondaries[job.def.ID] != z {
		return // deleted or changed meanwhile
	}
	now := time.Now()
	if err == nil && fresh != nil {
		if data, err = dnsxfr.Encode(info.rrs); err == nil {
			err = m.Store.SaveCopy(ctx, job.def.ID, info.ZoneCopy, data)
		}
	}
	if err != nil {
		z.fails++
		wait := min(minRefresh<<min(z.fails-1, 6), maxFirstRetry)
		if z.copy != nil {
			wait = clamp(z.copy.SOA().Retry, minRefresh, maxRefresh)
		}
		if z.again { // announced since: a primary that restarts fails first
			wait = min(wait, notifyGap)
		}
		z.next = now.Add(wait)
		if z.err != err.Error() {
			m.log.Warn("DNS secondary zone: check failed", "zone", job.def.Name, "err", err)
		}
		z.err = err.Error()
		return
	}
	z.fails, z.err, z.full = 0, "", false
	if fresh != nil {
		z.copy, z.info = fresh, info.ZoneCopy
		m.log.Info("DNS secondary zone copied", "zone", job.def.Name, "serial", z.info.Serial, "records", z.info.Records, "from", z.info.Primary)
	} else {
		z.info.CheckedAt = confirmed
		if err := m.Store.TouchCopy(ctx, job.def.ID, confirmed); err != nil {
			m.log.Warn("DNS secondary zone", "zone", job.def.Name, "err", err)
		}
	}
	z.copy.SetExpiry(z.expiry())
	z.next = now.Add(clamp(z.copy.SOA().Refresh, minRefresh, maxRefresh))
	if z.again {
		z.next = now.Add(notifyGap)
	}
	if fresh != nil {
		m.pushSecondaries()
		m.ReloadSoon()
	}
}

type fetched struct {
	dnsconf.ZoneCopy
	rrs []dns.RR
}

// fetch asks each primary in turn. It returns a new copy, or none when a
// primary confirmed the serial held.
func (m *Manager) fetch(ctx context.Context, job secondary) (*dnssrv.ZoneCopy, fetched, time.Time, error) {
	var none fetched
	if job.keyErr != nil {
		return nil, none, time.Time{}, job.keyErr
	}
	var failed []string
	for _, p := range job.def.Primaries {
		addr, err := netip.ParseAddrPort(p)
		if err != nil {
			continue
		}
		start := time.Now()
		zone := dns.Fqdn(job.def.Name)
		soa, err := dnsxfr.SOA(ctx, addr, zone, job.key)
		if err != nil {
			failed = append(failed, p+" : "+err.Error())
			continue
		}
		if job.copy != nil && !job.full {
			if soa.Serial == job.info.Serial {
				return nil, none, start, nil
			}
			if !dnssrv.SerialNewer(soa.Serial, job.info.Serial) {
				failed = append(failed, fmt.Sprintf("%s : numéro de série %d plus ancien que la copie (%d) ; Rafraîchir copie la zone quand même",
					p, soa.Serial, job.info.Serial))
				continue
			}
		}
		rrs, c := m.update(ctx, job, addr, zone)
		if c == nil {
			if rrs, err = dnsxfr.Fetch(ctx, addr, zone, job.key, dnsxfr.DefaultLimits); err == nil {
				c, err = dnssrv.NewZoneCopy(zone, rrs)
			}
		}
		if err != nil {
			failed = append(failed, p+" : "+err.Error())
			continue
		}
		return c, fetched{dnsconf.ZoneCopy{Serial: c.SOA().Serial, Records: c.Len(), Primary: p, TransferredAt: time.Now(), CheckedAt: start}, rrs}, start, nil
	}
	return nil, none, time.Time{}, errors.New(strings.Join(failed, " ; "))
}

// update brings the copy up to date with the differences alone, if the primary
// gives them. nil: the whole zone must be copied.
func (m *Manager) update(ctx context.Context, job secondary, addr netip.AddrPort, zone string) ([]dns.RR, *dnssrv.ZoneCopy) {
	if job.copy == nil || job.full {
		return nil, nil
	}
	info, data, err := m.Store.LoadCopy(ctx, job.def.ID)
	if err != nil || info.Serial != job.info.Serial {
		return nil, nil
	}
	// The serials of another server may tell another story, also after a
	// restart that followed a change of primary.
	if from, err := netip.ParseAddrPort(info.Primary); err != nil || from != addr {
		return nil, nil
	}
	held, err := dnsxfr.Decode(data)
	if err != nil {
		return nil, nil
	}
	rrs, whole, err := dnsxfr.Update(ctx, addr, zone, job.key, dnsxfr.DefaultLimits, held)
	if err != nil {
		m.log.Debug("DNS secondary zone: no differences from this primary, copying the whole zone", "zone", zone, "from", addr, "err", err)
		return nil, nil
	}
	c, err := dnssrv.NewZoneCopy(zone, rrs)
	if err != nil {
		return nil, nil
	}
	m.log.Debug("DNS secondary zone updated", "zone", zone, "from", addr, "whole", whole)
	return rrs, c
}

// RefreshSecondary copies a zone again, whatever its serial, and waits for
// the result until ctx is done.
func (m *Manager) RefreshSecondary(ctx context.Context, id string) error {
	for {
		m.secMu.Lock()
		z := m.secondaries[id]
		if z == nil {
			m.secMu.Unlock()
			return store.ErrNotFound
		}
		wait := z.running
		started := wait == nil
		if started {
			z.full = true
			m.startCheck(context.WithoutCancel(ctx), z)
			wait = z.running
		}
		m.secMu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil // it goes on; the status says so
		}
		if started {
			return nil
		}
	}
}

// SecondaryStatus returns the state of a secondary zone on this node.
func (m *Manager) SecondaryStatus(id string) SecondaryStatus {
	m.secMu.Lock()
	defer m.secMu.Unlock()
	z := m.secondaries[id]
	if z == nil {
		return SecondaryStatus{State: StateEmpty}
	}
	s := SecondaryStatus{State: StateEmpty, Refreshing: z.running != nil, Error: z.err}
	next := z.next
	s.NextCheckAt = &next
	if z.copy == nil {
		return s
	}
	tr, ch, exp := z.info.TransferredAt, z.info.CheckedAt, z.expiry()
	s.Serial, s.Records, s.Signed, s.Primary = z.info.Serial, z.info.Records, z.copy.Signed(), z.info.Primary
	s.TransferredAt, s.CheckedAt, s.ExpiresAt = &tr, &ch, &exp
	switch {
	case !time.Now().Before(exp):
		s.State = StateExpired
	case z.err != "":
		s.State = StateLate
	default:
		s.State = StateOK
	}
	return s
}

// SecondaryRecords lists the records of the copy (see ZoneCopy.Records).
func (m *Manager) SecondaryRecords(id, search string, limit int) ([]dnssrv.CopiedRecord, int) {
	m.secMu.Lock()
	z := m.secondaries[id]
	var c *dnssrv.ZoneCopy
	if z != nil {
		c = z.copy
	}
	m.secMu.Unlock()
	if c == nil {
		return []dnssrv.CopiedRecord{}, 0
	}
	return c.Records(search, limit)
}
