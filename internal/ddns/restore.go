package ddns

import (
	"context"
	"net/netip"
	"strings"
	"sync"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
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
	if err := r.register(ctx); err != nil {
		r.Log.Warn("DDNS check", "err", err)
	}
	// After what was just queued in both engines.
	r.V4.AfterHooks(func(context.Context) {
		r.V6.AfterHooks(func(context.Context) {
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

// register registers again the leases that have a name without its records.
// Nothing is read or written for the others. A lease whose zone is not there
// keeps its name for when it comes back: another device with the same name
// does not take it meanwhile.
func (r *Restorer) register(ctx context.Context) error {
	list, err := r.DNS.Zones(ctx)
	if err != nil {
		return err
	}
	zones := map[string]string{} // name -> id
	for _, z := range list {
		zones[z.Name] = z.ID
	}
	have, err := r.DNS.AllDHCPNames(ctx)
	if err != nil {
		return err
	}
	lost := func(owner, domain, name string, ip netip.Addr) bool {
		z := zones[strings.ToLower(strings.TrimSuffix(domain, "."))]
		if name == "" || z == "" {
			return false
		}
		h := have[owner]
		if h.ZoneID != z {
			return true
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
	return nil
}
