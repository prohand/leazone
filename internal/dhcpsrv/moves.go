package dhcpsrv

import (
	"context"
	"net/netip"
	"time"
)

// maxMoves bounds the devices whose old address is checked at once, apart from
// maxChecks: made-up moves must not hold back the releases.
const maxMoves = 8

// NameFollows gives the DNS name of a lease to another one of the same device
// in another scope: the device changed network and never released its old
// address, which would keep the name until its end. Anyone can write the MAC
// address and the identifier of a device in use on another network, so this is
// done aside, once nobody answers at the old address. Nothing changes when
// this cannot be checked. The leases are given by their scope and Lease.Key.
func (e *Engine) NameFollows(fromScope, fromKey, toScope, toKey string) {
	from, to := e.Holder(fromScope, fromKey), e.Holder(toScope, toKey)
	if e.Hooks == nil || from == nil || to == nil || fromScope == toScope || from.MAC == "" || from.MAC != to.MAC ||
		from.ClientID != to.ClientID {
		return
	}
	silent := e.silence(*from)
	if silent == nil {
		return
	}
	c, k := &e.moves, outKey{from.ScopeID, from.IP}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy[k] || len(c.busy) >= maxMoves {
		return // asked again when the lease is renewed
	}
	if c.busy == nil {
		c.busy = map[outKey]bool{}
	}
	c.busy[k] = true
	go func() {
		defer func() {
			c.mu.Lock()
			delete(c.busy, k)
			c.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if silent(ctx) {
			e.moveName(*from, *to)
		}
	}()
}

// moveName takes the DNS name of a lease and registers another one instead.
// The first lease goes on: its device gets its name back if it is still there
// and the other one is not.
func (e *Engine) moveName(from, to Lease) {
	e.hooks.Add(func(ctx context.Context) {
		sc, cur, bound := e.boundNow(from)
		if !bound || cur.HLC != from.HLC {
			return // renewed meanwhile: in use
		}
		if _, _, bound := e.boundNow(to); !bound || sc == nil {
			return
		}
		e.log.Info("DDNS: the device moved to another network, its name follows", "name", cur.DNSName, "mac", cur.MAC,
			"from", cur.IP, "to", to.IP)
		e.Hooks.Ended(ctx, sc, cur)
		e.setDNSName(ctx, cur, "")
		e.mu.Lock()
		e.queueBound(to)
		e.mu.Unlock()
	})
}

// silence returns the check that nobody uses the address of a lease, nil when
// this node cannot tell. Longer than answersStill: nothing waits for it, and
// any answer is enough to leave things as they are.
func (e *Engine) silence(l Lease) func(ctx context.Context) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.scopes[l.ScopeID]
	if s == nil {
		return nil
	}
	ours := func(a netip.Addr) bool { return !a.IsValid() || a.IsUnspecified() || e.own[a] || e.fixed[a] }
	// witness: another machine of that network, which must answer too, else
	// the network itself may be cut from this node.
	witness := s.gateway
	canAsk := func() bool { return true }
	var answers func(context.Context, netip.Addr) bool
	if s.Interface != nil && l.GIAddr == "" {
		idx := 0
		for i, it := range e.ifaces {
			if it.Name == *s.Interface {
				idx = i
			}
		}
		if e.Who == nil || e.CanAsk == nil || idx == 0 {
			return nil
		}
		canAsk = func() bool { return e.CanAsk(idx, l.IP) }
		answers = func(ctx context.Context, ip netip.Addr) bool { return len(e.Who(ctx, idx, ip)) > 0 }
		if ours(witness) || !s.prefix.Contains(witness) {
			witness = netip.Addr{}
		}
	} else {
		if gi, err := netip.ParseAddr(l.GIAddr); err == nil {
			witness = gi
		}
		if e.Pinger == nil || ours(witness) {
			return nil
		}
		answers = e.Pinger.InUse
	}
	if witness == l.IP {
		return nil
	}
	wait := e.moves.wait
	if wait == 0 {
		wait = checkWait
	}
	there := func(ctx context.Context) bool { return !witness.IsValid() || answers(ctx, witness) }
	return func(ctx context.Context) bool {
		if !canAsk() || !there(ctx) {
			return false
		}
		for range checkTimes {
			time.Sleep(wait)
			if answers(ctx, l.IP) {
				return false
			}
		}
		return canAsk() && there(ctx) && ctx.Err() == nil
	}
}
