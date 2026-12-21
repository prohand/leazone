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
	mu    sync.Mutex
	last  map[netip.Addr]time.Time
	swept time.Time
}

// Limits: addresses can be made up by whoever sends the packets.
const (
	activityMax  = 5000
	ActivityKeep = 24 * time.Hour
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
		a.last = map[netip.Addr]time.Time{}
	}
	if old, ok := a.last[ip]; ok {
		if at.After(old) {
			a.last[ip] = at
		}
		return
	}
	if len(a.last) >= activityMax {
		// Full: make room at most once a minute (a flood of made-up
		// addresses must not scan the table each time), else ignore it.
		if at.Sub(a.swept) < time.Minute {
			return
		}
		a.swept = at
		for k, t := range a.last {
			if at.Sub(t) > ActivityKeep {
				delete(a.last, k)
			}
		}
		if len(a.last) >= activityMax {
			return
		}
	}
	a.last[ip] = at
}

// Recent returns the addresses active within ActivityKeep.
func (a *Activity) Recent(now time.Time) map[netip.Addr]time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[netip.Addr]time.Time, len(a.last))
	for ip, t := range a.last {
		if now.Sub(t) > ActivityKeep {
			delete(a.last, ip)
			continue
		}
		out[ip] = t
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
