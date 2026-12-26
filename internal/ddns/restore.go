package ddns

import (
	"context"
	"net/netip"
	"strings"
	"sync"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnsconf"
)

// Restorer gives back their DNS records to the leases that lost them: they are
// deleted with their zone, and nothing tells the leases when it comes back
// (created again, change undone, backup restored). Each node does it for
// itself, as for all the DHCP records.
type Restorer struct {
	*Updater
	V4 *dhcpsrv.Engine
	V6 *dhcp6.Engine

	mu             sync.Mutex
	running, again bool

	// zones of the last check, name -> id (only used by the check itself).
	zones map[string]string
}

// Check compares the leases with the DNS records, in the background: call it
// each time the DNS configuration was loaded. One check at a time, the next
// one only starts once the records found missing are written: the reloads
// that follow these do not add up.
func (r *Restorer) Check() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		r.again = true
		return
	}
	r.running = true
	r.V4.AfterHooks(r.check)
}

func (r *Restorer) check(ctx context.Context) {
	back, err := r.register(ctx)
	if err != nil {
		r.Log.Warn("DDNS check", "err", err)
	}
	// After what was just queued in both engines: the leases that had a name
	// keep it.
	r.afterBoth(func() {
		r.registerNew(back)
		r.afterBoth(func() {
			r.mu.Lock()
			again := r.again
			r.running, r.again = false, false
			r.mu.Unlock()
			if again {
				r.Check()
			}
		})
	})
}

// afterBoth runs a job once the registrations queued so far in both engines
// are done.
func (r *Restorer) afterBoth(job func()) {
	r.V4.AfterHooks(func(context.Context) {
		r.V6.AfterHooks(func(context.Context) { job() })
	})
}

// registerNew registers the leases taken while the zone of their names was not
// there: they were given none. zones: those that were not there at the last
// check, the others have nothing to give.
func (r *Restorer) registerNew(zones map[string]bool) {
	if len(zones) == 0 {
		return
	}
	r.V4.Register(func(sc *dhcpconf.Scope, l dhcpsrv.Lease) bool {
		return sc.DDNSEnabled && l.DNSName == "" && zones[zoneName(sc.DDNSDomain)]
	})
	r.V6.Register(func(sc *dhcp6.Scope, l dhcp6.Lease) bool {
		return sc.DDNSEnabled && l.DNSName == "" && zones[zoneName(sc.DDNSDomain)]
	})
}

// zoneName is the name of the zone of a DNS domain.
func zoneName(domain string) string { return strings.ToLower(strings.TrimSuffix(domain, ".")) }

// register registers again the leases that have a name without its records.
// Nothing is read or written for the others. A lease whose zone is not there
// keeps its name for when it comes back: another device with the same name
// does not take it meanwhile. It returns the zones that were not there at the
// last check.
func (r *Restorer) register(ctx context.Context) (back map[string]bool, err error) {
	list, err := r.DNS.Zones(ctx)
	if err != nil {
		return nil, err
	}
	zones := map[string]string{} // name -> id
	for _, z := range list {
		zones[z.Name] = z.ID
	}
	have, err := r.DNS.AllDHCPNames(ctx)
	if err != nil {
		return nil, err
	}
	held, err := r.heldByReservation(ctx, have)
	if err != nil {
		return nil, err
	}
	back = map[string]bool{}
	for name, id := range zones {
		if r.zones[name] != id {
			back[name] = true
		}
	}
	r.zones = zones
	lost := func(owner, domain, name string, ip netip.Addr) bool {
		z := zones[zoneName(domain)]
		if name == "" || z == "" {
			return false
		}
		h := have[owner]
		if h.ZoneID != z {
			// Two reservations may have the same name (the two network cards
			// of a laptop). Each one takes it from the other: registering this
			// one now would do so at every check, that is after every reload.
			return !held(owner, ip, z, strings.TrimSuffix(name, "."+zoneName(domain)+"."))
		}
		if h.IP != ip.String() {
			return false // of a newer lease of the client
		}
		for _, c := range reverseNames(ip) {
			if id := zones[c.zone]; id != "" {
				return h.PTRZoneID != id
			}
		}
		return false
	}
	r.V4.Register(func(sc *dhcpconf.Scope, l dhcpsrv.Lease) bool {
		return sc.DDNSEnabled && lost(Owner(l.ScopeID, l), sc.DDNSDomain, l.DNSName, l.IP)
	})
	r.V6.Register(func(sc *dhcp6.Scope, l dhcp6.Lease) bool {
		return sc.DDNSEnabled && lost(Owner6(l), sc.DDNSDomain, l.DNSName, l.IP)
	})
	return back, nil
}

// heldByReservation returns a function that tells whether the name of a lease
// is registered for another one of the same address family, when both addresses
// are reserved with this name.
func (r *Restorer) heldByReservation(ctx context.Context, have map[string]dnsconf.DHCPNames) (func(owner string, ip netip.Addr, zone, name string) bool, error) {
	type key struct {
		v6         bool
		zone, name string
	}
	names := map[string]string{} // reserved address -> name
	res4, err := r.DHCP.Reservations(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, x := range res4 {
		names[x.IP] = x.Hostname
	}
	if r.DHCP6 != nil {
		res6, err := r.DHCP6.Reservations(ctx, "")
		if err != nil {
			return nil, err
		}
		for _, x := range res6 {
			names[x.IP] = x.Hostname
		}
	}
	held := map[key]string{}
	for owner, h := range have {
		if h.Name != "" && names[h.IP] == h.Name {
			held[key{isV6(owner), h.ZoneID, h.Name}] = owner
		}
	}
	return func(owner string, ip netip.Addr, zone, name string) bool {
		o := held[key{isV6(owner), zone, name}]
		return o != "" && o != owner && names[ip.String()] == name
	}, nil
}
