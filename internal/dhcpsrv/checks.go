package dhcpsrv

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// checks holds the addresses whose client says that it does not use them (any
// more), while this is checked.
type checks struct {
	mu   sync.Mutex
	busy map[outKey]bool
	wait time.Duration // between two questions (0: checkWait)
}

const (
	// maxChecks bounds the checks at once.
	maxChecks = 32
	// checkWait: a client that releases its address removes it at once, but
	// after its message left.
	checkWait = 700 * time.Millisecond
	// checkTimes: the client keeps its lease when it still answers then. Two
	// questions without an answer in a row, and it is gone.
	checkTimes = 5
	// maxOld bounds the devices whose old lease is checked at once (see
	// request), apart from maxChecks: the releases must not wait for them.
	maxOld = 16
)

// whenChecked ends a lease, aside, once its client no longer answers at its
// address: what ends a lease (what) is one packet, and anyone can write it in
// the name of a device in use. end reports whether it ended it (nothing is
// reported when the lease changed meanwhile). It returns what handle does.
// Up to limit checks of c run at once.
func (e *Engine) whenChecked(c *checks, limit int, p Packet, l Lease, what string, end func(context.Context) bool) (ignored string) {
	k := outKey{l.ScopeID, l.IP}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy[k] {
		return later // sent again
	}
	if len(c.busy) >= limit {
		return what + tooMany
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
		ignored := ""
		if e.answersStill(ctx, p, l) {
			ignored = what + stillUsed
		} else if !end(ctx) {
			return
		}
		e.persisted(ctx)
		if e.OnEvent != nil {
			e.emit(p, nil, ignored)
		}
	}()
	return later
}

// answersStill reports whether the client of a lease uses its address.
func (e *Engine) answersStill(ctx context.Context, p Packet, l Lease) bool {
	decline := p.Msg.MessageType() == dhcpv4.MessageTypeDecline
	wait := e.checks.wait
	if wait == 0 {
		wait = checkWait
	}
	silent := 0
	for range checkTimes {
		time.Sleep(wait)
		var yes bool
		if direct(p) {
			macs := e.Who(ctx, p.IfIndex, l.IP)
			yes = slices.ContainsFunc(macs, l.holds)
			if decline && slices.ContainsFunc(macs, func(m string) bool { return !l.holds(m) }) {
				return false // the conflict is real
			}
		} else {
			yes = e.Pinger.InUse(ctx, l.IP)
		}
		if yes {
			silent = 0
		} else if silent++; silent == 2 {
			return false
		}
	}
	return true
}
