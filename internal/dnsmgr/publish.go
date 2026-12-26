package dnsmgr

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/dnsxfr"
)

// Outgoing side of the zone transfers: the secondaries only copy a zone
// again when its serial changes. DHCP records and the daily signatures do
// not raise it, so it is raised here, by the node that writes the
// configuration, which also sends the NOTIFY.

// bumpGap is the shortest time between two serials raised for one zone: a
// stream of DHCP changes must not make the secondaries copy it all the time.
const bumpGap = time.Minute

// announceGap is the shortest time between two NOTIFY for one zone: a
// secondary copies the whole zone at each one. The first change is announced
// at once, those that follow together, once the gap is over.
const announceGap = 5 * time.Second

type published struct {
	serial uint32
	digest string // content last seen with this serial
	bumped time.Time
	told   map[netip.AddrPort]uint32 // serial last sent to each server
	spoke  time.Time                 // last NOTIFY
}

// publishZones raises the serials and sends the NOTIFY messages due. It
// returns the wait before the next one due, 0 if none. Only runTransfers calls
// it.
func (m *Manager) publishZones(ctx context.Context) (next time.Duration) {
	list := m.Engine.Published()
	if len(list) == 0 {
		m.published = nil
		return 0
	}
	done := func() {}
	if m.BeginWrite != nil {
		d, err := m.BeginWrite()
		if err != nil {
			// Not the primary: forget everything, so that this node starts
			// afresh (new serial, NOTIFY) if it becomes the primary.
			m.published = nil
			return 0
		}
		done = d
	}
	now := time.Now()
	reload := false
	kept := map[string]*published{}
	for _, z := range list {
		p := m.published[z.ID]
		if p == nil {
			// Unknown content: it may have changed since the last start.
			p = &published{serial: z.Serial, told: map[netip.AddrPort]uint32{}}
		}
		kept[z.ID] = p
		switch {
		case z.Serial != p.serial:
			p.serial, p.digest = z.Serial, z.Digest
		case z.Digest != p.digest && now.Sub(p.bumped) >= bumpGap: // else on a next call
			ok, err := m.Store.BumpSerial(ctx, z.ID, z.Serial)
			if err != nil {
				m.log.Warn("DNS zone serial", "zone", z.Name, "err", err)
				continue
			}
			p.bumped = now
			reload = reload || ok
			continue // announced once the engine serves the new serial
		}
		late := slices.DeleteFunc(slices.Clone(z.Notify), func(to netip.AddrPort) bool { return p.told[to] == z.Serial })
		if len(late) == 0 {
			continue
		}
		if wait := announceGap - now.Sub(p.spoke); wait > 0 {
			if next == 0 || wait < next {
				next = wait
			}
			continue
		}
		p.spoke = now
		for _, to := range late {
			p.told[to] = z.Serial
			go m.sendNotify(ctx, to, z)
		}
	}
	done()
	m.published = kept
	if reload {
		if err := m.Reload(ctx); err != nil {
			m.log.Error("DNS reload", "err", err)
		}
	}
	return next
}

func (m *Manager) sendNotify(ctx context.Context, to netip.AddrPort, z dnssrv.PublishedZone) {
	// Signed when there is no doubt about the key the other server knows.
	var key *dnssrv.TSIGKey
	if len(z.Keys) == 1 {
		key = &z.Keys[0]
	}
	if err := dnsxfr.Notify(ctx, to, z.Name, key); err != nil && ctx.Err() == nil {
		m.log.Warn("DNS NOTIFY not accepted", "zone", z.Name, "to", to, "err", err)
		return
	}
	m.log.Debug("DNS NOTIFY sent", "zone", z.Name, "to", to, "serial", z.Serial)
}

// runTransfers copies the secondary zones and announces the changes of the
// local ones until ctx is done.
func (m *Manager) runTransfers(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		m.startChecks(ctx)
		var due <-chan time.Time
		if next := m.publishZones(ctx); next > 0 {
			due = time.After(next)
		}
		select {
		case <-ctx.Done():
			return
		case <-due:
		case <-t.C:
		case <-m.wake:
		}
	}
}
