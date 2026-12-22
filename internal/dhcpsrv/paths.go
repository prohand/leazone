package dhcpsrv

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Path is how this host reaches an address: by which interface, through which
// router (the address itself when it is on the link).
type Path struct {
	IfIndex int
	Via     netip.Addr
}

// Paths remembers how this host reaches the relayed networks and their relays,
// and which machine is the router on the way: an address in a packet is
// written by its sender, this is not. It is read for each packet, so it is
// looked up aside (see Watch and Refresh). A nil one knows nothing. The DHCPv6
// engine uses one too.
type Paths struct {
	// Route asks the kernel, Who the link (nil: MAC addresses not checked).
	Route func(netip.Addr) (Path, bool)
	Who   func(ctx context.Context, ifIndex int, ip netip.Addr) []string

	turn   sync.Mutex // one refresh at a time
	mu     sync.Mutex
	keys   []netip.Addr
	m      map[netip.Addr]Path
	hops   map[Path]*hop
	asking bool
	last   time.Time // last refresh
}

// hop is the first machine on a path.
type hop struct {
	macs []string
	// seen: last packet that came from one of macs. Some pairs of routers
	// (HSRP, VRRP) answer for a shared address with a MAC address they do not
	// send from: nothing is refused until a packet has shown that this one does.
	seen time.Time
}

// hopTrust is how long the packets of a path must come from its router after
// one did.
const hopTrust = 24 * time.Hour

// KernelRoute asks the kernel how it reaches an address.
func KernelRoute(a netip.Addr) (Path, bool) {
	rs, err := netlink.RouteGet(net.IP(a.AsSlice()))
	if err != nil || len(rs) == 0 || rs[0].Type != unix.RTN_UNICAST {
		return Path{}, false
	}
	p := Path{IfIndex: rs[0].LinkIndex, Via: a}
	if gw, ok := netip.AddrFromSlice(rs[0].Gw); ok {
		p.Via = gw.Unmap()
	}
	return p, true
}

// Watch sets the addresses whose path is needed, and looks them up.
func (p *Paths) Watch(keys []netip.Addr) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.keys = keys
	p.mu.Unlock()
	p.Refresh()
}

// Refresh follows the changes of the routes, and those of the routers aside.
func (p *Paths) Refresh() {
	if p == nil {
		return
	}
	p.turn.Lock()
	defer p.turn.Unlock()
	p.mu.Lock()
	keys := p.keys
	p.mu.Unlock()
	m := map[netip.Addr]Path{}
	for _, k := range keys {
		if x, ok := p.Route(k); ok {
			m[k] = x
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m, p.last = m, time.Now()
	hops := map[Path]*hop{}
	for _, x := range m {
		if hops[x] = p.hops[x]; hops[x] == nil {
			hops[x] = &hop{}
		}
	}
	p.hops = hops
	if p.Who == nil || p.asking || len(hops) == 0 {
		return
	}
	p.asking = true
	go func() {
		var wg sync.WaitGroup
		for x := range hops { // a new map each time: nobody writes to this one
			wg.Go(func() {
				// No answer: the router is down, or the same as before.
				if macs := p.Who(context.Background(), x.IfIndex, x.Via); len(macs) > 0 {
					p.mu.Lock()
					hops[x].macs = macs
					p.mu.Unlock()
				}
			})
		}
		wg.Wait()
		p.mu.Lock()
		p.asking = false
		p.mu.Unlock()
	}()
}

// To returns the path to a watched address.
func (p *Paths) To(a netip.Addr) (Path, bool) {
	if p == nil {
		return Path{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	x, ok := p.m[a]
	return x, ok
}

// Sent reports whether a packet comes from the first machine of a path: yes
// when its MAC address is one of that machine. sure is false when this cannot
// be told.
func (p *Paths) Sent(x Path, mac string, hidden bool) (yes, sure bool) {
	if p == nil {
		return false, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.hops[x]
	if h == nil || mac == "" && !hidden {
		return false, false
	}
	now := time.Now()
	if slices.Contains(h.macs, mac) {
		h.seen = now
		return true, true
	}
	if h.seen.IsZero() || now.Sub(h.seen) > hopTrust {
		return false, false
	}
	if now.Sub(p.last) > 2*time.Second {
		p.last = now
		go p.Refresh() // another router may have taken over
	}
	return false, true
}
