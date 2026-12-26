package dhcpsrv

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/dhcpconf"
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
			e.moveName(*from, *to, true)
		}
	}()
}

// moveName takes the DNS name of a lease and registers another one instead.
// The first lease goes on: its device gets its name back if it is still there
// and the other one is not. tell: this node checked it, the peer does the same.
func (e *Engine) moveName(from, to Lease, tell bool) {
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
		if tell {
			e.hooks.Add(func(context.Context) { e.tellMove(from, to) })
		}
	})
}

// tellMove sends again the lease that got the name of another one, with where
// the name was: the peer may not be able to check that network itself, and the
// two nodes would answer differently for this name.
func (e *Engine) tellMove(from, to Lease) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.leaseAt(to.ScopeID, dhcpconf.U32(to.IP))
	if c == nil || c.State != StateBound || c.Key() != to.Key() || c.DNSName == "" {
		return
	}
	c.NameFrom = nameFrom(from)
	e.outbox[outKey{c.ScopeID, c.IP}] = *c
}

// PassName takes the DNS name of a lease, then calls next. The lease is given
// by its scope and Lease.Key.
func (e *Engine) PassName(scope, key string, next func()) {
	e.hooks.Add(func(ctx context.Context) {
		l := e.Holder(scope, key)
		if l == nil {
			next()
			return
		}
		if sc, cur, bound := e.boundNow(*l); bound && sc != nil && e.Hooks != nil {
			e.Hooks.Ended(ctx, sc, cur)
			e.setDNSName(ctx, cur, "")
		}
		next()
	})
}

// NameAgain registers a lease again in DNS, in the background.
func (e *Engine) NameAgain(scope, key string) {
	if l := e.Holder(scope, key); l != nil {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.queueBound(*l)
	}
}

// TellName sends a lease again, for the peer to know that it has its name.
func (e *Engine) TellName(scope, key string) {
	l := e.Holder(scope, key)
	if l == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if c := e.leaseAt(l.ScopeID, dhcpconf.U32(l.IP)); c != nil && c.State == StateBound && c.Key() == key && c.DNSName != "" {
		e.outbox[outKey{c.ScopeID, c.IP}] = *c
	}
}

// nameMoved reports whether this node gave the name of a lease to a newer lease
// of the device (e.mu held). The peer that says it has it here did not hear of
// it yet: it will do the same.
func (e *Engine) nameMoved(l Lease) bool {
	for id := range e.leases {
		for _, o := range e.clientLeases(id, l.MAC, l.ClientID) {
			if o.State == StateBound && o.NameFrom == nameFrom(l) {
				return true
			}
		}
	}
	return false
}

// nameFrom is the value of Lease.NameFrom for a lease.
func nameFrom(l Lease) string { return l.ScopeID + "|" + l.IP.String() }

// followPeer moves a name that the peer moved, after its own check (e.mu held).
// Not when the old lease changed after the new one: its device is back. Nor when
// the new one has its name: the old one was given another since, in a domain
// that changed.
func (e *Engine) followPeer(r Lease) {
	scope, addr, _ := strings.Cut(r.NameFrom, "|")
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() || scope == r.ScopeID || e.Hooks == nil {
		return
	}
	to, from := e.leaseAt(r.ScopeID, dhcpconf.U32(r.IP)), e.leaseAt(scope, dhcpconf.U32(ip))
	if to == nil || to.State != StateBound || to.Key() != r.Key() || to.DNSName != "" || from == nil || from.State != StateBound ||
		from.DNSName == "" || from.MAC == "" || from.MAC != to.MAC || from.ClientID != to.ClientID || from.HLC > to.HLC {
		return
	}
	e.moveName(*from, *to, false)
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
	// Behind a relay there is only the ping, which many devices ignore
	// (firewall): their silence does not mean that they are gone.
	if s.Interface == nil || l.GIAddr != "" || e.Who == nil || e.CanAsk == nil {
		return nil
	}
	idx := 0
	for i, it := range e.ifaces {
		if it.Name == *s.Interface {
			idx = i
		}
	}
	if idx == 0 {
		return nil
	}
	canAsk := func() bool { return e.CanAsk(idx, l.IP) }
	answers := func(ctx context.Context, ip netip.Addr) bool { return len(e.Who(ctx, idx, ip)) > 0 }
	// witness: another machine of that network, which must answer too, else
	// the network itself may be cut from this node.
	witness := s.gateway
	if !witness.IsValid() || witness.IsUnspecified() || e.own[witness] || e.fixed[witness] || !s.prefix.Contains(witness) {
		witness = netip.Addr{}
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
