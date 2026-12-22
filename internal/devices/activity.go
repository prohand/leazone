package devices

import (
	"net/netip"
	"sync"
	"time"
)

// Activity remembers when each address last asked a DNS question to this
// node, in memory only: it dates the devices more finely than their lease and
// shows those with a fixed address, which have none.
type Activity struct {
	mu   sync.Mutex
	last map[netip.Addr]sight
	nets map[netip.Prefix]int // addresses of each IPv6 /64 in last
}

// sight is when an address was first and last seen.
type sight struct{ first, last time.Time }

// Limits: addresses can be made up by whoever sends the packets.
const (
	activityMax  = 5000
	activityNet  = 1000 // per IPv6 /64: a single host can use them all
	ActivityKeep = 24 * time.Hour
	// An address seen again after activityReal is not made up for one packet.
	activityReal = time.Minute
	// When the table is full, a real address leaves after activityIdle only.
	activityIdle   = time.Hour
	activitySample = 16
)

// Touch records a question from an address.
func (a *Activity) Touch(ip netip.Addr, at time.Time) {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last == nil {
		a.last, a.nets = map[netip.Addr]sight{}, map[netip.Prefix]int{}
	}
	if old, ok := a.last[ip]; ok {
		if at.After(old.last) {
			a.last[ip] = sight{old.first, at}
		}
		return
	}
	p, v6 := net64(ip)
	switch {
	case v6 && a.nets[p] >= activityNet:
		if !a.makeRoom(at, p) {
			return
		}
	case len(a.last) >= activityMax:
		if !a.makeRoom(at, netip.Prefix{}) {
			return
		}
	}
	a.last[ip] = sight{at, at}
	if v6 {
		a.nets[p]++
	}
}

func net64(ip netip.Addr) (p netip.Prefix, v6 bool) {
	if !ip.Is6() {
		return p, false
	}
	p, _ = ip.Prefix(64)
	return p, true
}

// makeRoom removes one address (of a network, if valid): among some taken at
// random, the oldest of those seen only once, else the oldest if it has been
// quiet for long. A flood of made-up addresses must not read the whole table
// each time, nor push out the real ones.
func (a *Activity) makeRoom(at time.Time, in netip.Prefix) bool {
	var out netip.Addr
	var best sight
	real := func(s sight) bool { return s.last.Sub(s.first) >= activityReal }
	n := 0
	for ip, s := range a.last { // in random order
		if n++; n > activitySample {
			break
		}
		if in.IsValid() && !in.Contains(ip) || real(s) && at.Sub(s.last) < activityIdle {
			continue
		}
		if !out.IsValid() || real(best) && !real(s) || real(best) == real(s) && s.last.Before(best.last) {
			out, best = ip, s
		}
	}
	if !out.IsValid() {
		return false
	}
	a.remove(out)
	return true
}

func (a *Activity) remove(ip netip.Addr) {
	delete(a.last, ip)
	if p, v6 := net64(ip); v6 {
		if a.nets[p]--; a.nets[p] <= 0 {
			delete(a.nets, p)
		}
	}
}

// Recent returns the addresses active within ActivityKeep.
func (a *Activity) Recent(now time.Time) map[netip.Addr]time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[netip.Addr]time.Time, len(a.last))
	for ip, s := range a.last {
		if now.Sub(s.last) > ActivityKeep {
			a.remove(ip)
			continue
		}
		out[ip] = s.last
	}
	return out
}

// MACOf returns the MAC address written in an IPv6 address made from it
// (EUI-64 interface identifier), "" for any other address.
func MACOf(ip netip.Addr) string {
	if !ip.Is6() || ip.Is4In6() {
		return ""
	}
	b := ip.As16()
	if b[11] != 0xff || b[12] != 0xfe {
		return ""
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 17)
	for i, v := range []byte{b[8] ^ 2, b[9], b[10], b[13], b[14], b[15]} {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hex[v>>4], hex[v&15])
	}
	return string(out)
}
