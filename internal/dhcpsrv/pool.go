package dhcpsrv

import (
	"net/netip"
	"slices"
	"time"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// clientIndex finds the addresses of a client in a scope without reading
// all its leases.
type clientIndex struct {
	mac, cid map[string]map[uint32]struct{}
}

func (x *clientIndex) add(l *Lease) {
	put := func(m map[string]map[uint32]struct{}, k string) {
		if k == "" {
			return
		}
		if m[k] == nil {
			m[k] = map[uint32]struct{}{}
		}
		m[k][dhcpconf.U32(l.IP)] = struct{}{}
	}
	put(x.mac, l.MAC)
	put(x.cid, l.ClientID)
}

func (x *clientIndex) remove(l *Lease) {
	del := func(m map[string]map[uint32]struct{}, k string) {
		delete(m[k], dhcpconf.U32(l.IP))
		if len(m[k]) == 0 {
			delete(m, k)
		}
	}
	del(x.mac, l.MAC)
	del(x.cid, l.ClientID)
}

// setLease records l as the lease of its address (e.mu held).
func (e *Engine) setLease(l *Lease) {
	u := dhcpconf.U32(l.IP)
	m, x := e.leases[l.ScopeID], e.index[l.ScopeID]
	if m == nil {
		m = map[uint32]*Lease{}
		e.leases[l.ScopeID] = m
	}
	if x == nil {
		x = e.reindex(l.ScopeID)
	}
	if cur := m[u]; cur != nil {
		x.remove(cur)
	}
	m[u] = l
	x.add(l)
	if s := e.scopes[l.ScopeID]; s != nil && !l.Active(e.Now()) {
		s.free.push(u)
	}
	e.version.Add(1)
}

// reindex rebuilds the client index of a scope (e.mu held).
func (e *Engine) reindex(scopeID string) *clientIndex {
	x := &clientIndex{mac: map[string]map[uint32]struct{}{}, cid: map[string]map[uint32]struct{}{}}
	for _, l := range e.leases[scopeID] {
		x.add(l)
	}
	e.index[scopeID] = x
	return x
}

// clientLeases returns the leases of a client in a scope, declined ones
// excepted (e.mu held).
func (e *Engine) clientLeases(scopeID, mac, cid string) []*Lease {
	x := e.index[scopeID]
	if x == nil {
		return nil
	}
	var out []*Lease
	add := func(ips map[uint32]struct{}, k bool) {
		for u := range ips {
			if l := e.leaseAt(scopeID, u); l != nil && l.State != StateDeclined && l.sameClient(mac, cid) &&
				(k || l.ClientID != cid || cid == "") { // else found by its client identifier
				out = append(out, l)
			}
		}
	}
	if cid != "" {
		add(x.cid[cid], true)
	}
	if mac != "" {
		add(x.mac[mac], false)
	}
	return out
}

// freeList holds addresses a new client may take: never used ones first,
// then the leases that ended, oldest first. It is a guess, checked again when
// an address is taken from it. Finding addresses means reading the range or
// the leases: done once for many clients, not for each request.
type freeList struct {
	ips    []uint32
	queued map[uint32]bool
	more   bool      // never-used addresses were left out
	next   time.Time // no new search before
}

const (
	freeBatch = 1024        // never-used addresses found by one search
	freeEvery = time.Second // between two searches that found few addresses
)

func (f *freeList) push(ip uint32) {
	// With never-used addresses left, the next search comes as soon as the
	// list is empty: they go first.
	if f.queued == nil || f.more || f.queued[ip] {
		return
	}
	f.queued[ip] = true
	f.ips = append(f.ips, ip)
}

func (f *freeList) pop() (uint32, bool) {
	if len(f.ips) == 0 {
		return 0, false
	}
	ip := f.ips[0]
	f.ips = f.ips[1:]
	delete(f.queued, ip)
	return ip, true
}

// fill searches the free addresses of a scope (e.mu held).
func (e *Engine) fill(s *scopeRT, now time.Time) {
	f := &s.free
	if !f.more && now.Before(f.next) && f.next.Sub(now) <= freeEvery {
		return
	}
	*f = freeList{queued: map[uint32]bool{}, next: now.Add(freeEvery)}
	leases := e.leases[s.ID]
	give := func(ip uint32) bool {
		return s.reserved[ip] == nil && e.allocatable(s, ip, "", "") && e.Owns(s.ID, ip)
	}
	size := s.end - s.start + 1
	for i := uint32(0); i < size; i++ {
		ip := s.start + (s.cursor+i)%size
		if end, ok := s.exclusionEnd(ip); ok {
			i += min(end, s.end) - ip
			continue
		}
		if leases[ip] != nil || !give(ip) {
			continue
		}
		if len(f.ips) == freeBatch {
			f.more = true
			return
		}
		f.push(ip)
	}
	var ended []*Lease
	for ip, l := range leases {
		if !l.Active(now) && give(ip) {
			ended = append(ended, l)
		}
	}
	slices.SortFunc(ended, func(a, b *Lease) int {
		if c := a.Ends.Compare(b.Ends); c != 0 {
			return c
		}
		return a.IP.Compare(b.IP)
	})
	for _, l := range ended {
		f.push(dhcpconf.U32(l.IP))
	}
}

// takeFree takes a free address of the range for a client (e.mu held).
func (e *Engine) takeFree(s *scopeRT, mac, cid string, now time.Time, skip map[uint32]bool) (netip.Addr, bool) {
	for range 2 {
		for {
			ip, ok := s.free.pop()
			if !ok {
				break
			}
			if skip[ip] || !e.usable(s, ip, mac, cid, now) || !e.Owns(s.ID, ip) {
				continue
			}
			if e.leaseAt(s.ID, ip) == nil {
				s.cursor = (ip - s.start + 1) % (s.end - s.start + 1)
			}
			return dhcpconf.FromU32(ip), true
		}
		e.fill(s, now)
	}
	return netip.Addr{}, false
}

// resetFree forgets the free addresses found: the configuration or the
// share of this node changed (e.mu held).
func (e *Engine) resetFree() {
	e.gen++
	for _, s := range e.scopes {
		s.free = freeList{}
	}
}

// mergeRanges sorts ranges and joins those that overlap or touch.
func mergeRanges(in [][2]uint32) [][2]uint32 {
	slices.SortFunc(in, func(a, b [2]uint32) int {
		switch {
		case a[0] < b[0]:
			return -1
		case a[0] > b[0]:
			return 1
		}
		return 0
	})
	var out [][2]uint32
	for _, r := range in {
		if r[1] < r[0] {
			continue
		}
		if n := len(out); n > 0 && uint64(r[0]) <= uint64(out[n-1][1])+1 {
			out[n-1][1] = max(out[n-1][1], r[1])
			continue
		}
		out = append(out, r)
	}
	return out
}

// dropLease forgets the lease of an address (e.mu held).
func (e *Engine) dropLease(l *Lease) {
	if x := e.index[l.ScopeID]; x != nil {
		x.remove(l)
	}
	delete(e.leases[l.ScopeID], dhcpconf.U32(l.IP))
	e.version.Add(1)
}
