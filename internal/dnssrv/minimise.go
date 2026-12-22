package dnssrv

import (
	"time"

	"github.com/miekg/dns"
)

// QNAME minimisation (RFC 9156): the name to resolve is given label by label.
// A server that answers a part badly is asked the whole name, and so are the
// others of its zone after it, except for the zones of wellRun.

const (
	// maxShort bounds the queries for a part of one name. The first
	// oneLabel ones add a label each, the next ones share what is left: a
	// reverse IPv6 name has 34 labels.
	maxShort = 10
	oneLabel = 4
	// notCutTTL is how long a name is known not to be a zone cut: the names
	// below it are asked without asking for it again.
	notCutTTL = time.Hour
)

// wellRun tells the zones whose servers are known to follow the standards: the
// root, the top-level domains and the reverse trees. They never get more than
// the part of the name they need, and nothing exists below a name they deny.
// Elsewhere, some servers deny a name that only has others below it.
func wellRun(zone string) bool {
	return dns.CountLabel(zone) <= 1 || zone == "in-addr.arpa." || zone == "ip6.arpa."
}

// nextName returns the name to ask the servers of zone for on the way to name,
// after short queries for a part of it.
func (it *iterator) nextName(name, zone string, short int) string {
	idx := dns.Split(name)
	total, known := len(idx), dns.CountLabel(zone)
	now := time.Now()
	it.mu.Lock()
	for n := total - 1; n > known; n-- {
		if until, ok := it.inner[name[idx[total-n]:]]; ok && now.Before(until) {
			known = n
		}
	}
	it.mu.Unlock()
	if short >= maxShort {
		return name
	}
	step := 1
	if left := maxShort - short; short >= oneLabel {
		step = max(1, (total-known+left-1)/left)
	}
	if known+step >= total {
		return name
	}
	return name[idx[total-known-step]:]
}

// notCut notes that name, below the zone asked, is not delegated.
func (it *iterator) notCut(name string) {
	it.mu.Lock()
	defer it.mu.Unlock()
	if len(it.inner) >= maxCuts {
		it.inner = map[string]time.Time{}
	}
	it.inner[name] = time.Now().Add(notCutTTL)
}
