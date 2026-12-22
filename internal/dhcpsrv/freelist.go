package dhcpsrv

import (
	"slices"
	"time"
)

// FreeList holds addresses a new client may take: never used ones first,
// then the leases that ended, oldest first. It is a guess: the engine checks
// an address again before it gives it. Finding addresses means reading the
// range and the leases: done once for many clients, not for each request.
// The DHCPv6 engine uses one too. The zero value is empty, to be filled.
type FreeList[K comparable] struct {
	list   []entry[K]
	queued map[K]uint64 // number of the entry of each address in list
	n      uint64
	more   bool      // never-used addresses were left out
	next   time.Time // no new search before
}

type entry[K comparable] struct {
	k K
	n uint64 // stale unless it is the number in queued
}

const (
	freeBatch = 1024        // never-used addresses found by one search
	freeEvery = time.Second // between two searches that found few addresses
)

// Search empties the list for a new search. It returns false when the last
// one was complete and just done: nothing more would be found.
func (f *FreeList[K]) Search(now time.Time) bool {
	if !f.more && now.Before(f.next) && f.next.Sub(now) <= freeEvery {
		return false
	}
	*f = FreeList[K]{queued: map[K]uint64{}, next: now.Add(freeEvery)}
	return true
}

// Add adds a never-used address during a search, which stops when it returns
// false.
func (f *FreeList[K]) Add(k K) bool {
	if len(f.list) == freeBatch {
		f.more = true
		return false
	}
	f.Push(k)
	return true
}

// Push adds an address whose lease ended.
func (f *FreeList[K]) Push(k K) {
	// With never-used addresses left, the next search comes as soon as the
	// list is empty: they go first.
	if f.queued == nil || f.more || f.queued[k] != 0 {
		return
	}
	if len(f.list) > 2*len(f.queued)+freeBatch { // mostly stale
		f.list = slices.DeleteFunc(f.list, func(x entry[K]) bool { return f.queued[x.k] != x.n })
	}
	f.n++
	f.queued[k] = f.n
	f.list = append(f.list, entry[K]{k, f.n})
}

// Take removes an address that is now in use.
func (f *FreeList[K]) Take(k K) { delete(f.queued, k) }

// First returns the first address that keep accepts. Those that usable
// refuses leave the list; keep refuses one for this client only.
func (f *FreeList[K]) First(usable, keep func(K) bool) (k K, ok bool) {
	for i := 0; i < len(f.list); {
		x := f.list[i]
		k = x.k
		switch {
		case f.queued[k] != x.n || !usable(k):
			if f.queued[k] == x.n {
				delete(f.queued, k)
			}
			if i == 0 {
				f.list = f.list[1:]
			} else {
				f.list = append(f.list[:i], f.list[i+1:]...)
			}
		case !keep(k):
			i++
		default:
			return k, true
		}
	}
	var none K
	return none, false
}
