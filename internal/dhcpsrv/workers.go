package dhcpsrv

import (
	"strconv"
	"sync"
)

// Workers bounds the requests handled at once: in all, per receiving
// interface and per link (an interface, or a relayed network behind it), so
// that slow requests of one network never take the place of the others.
// The DHCPv6 server uses one too.
type Workers struct {
	mu    sync.Mutex
	n     int
	in    map[string]int
	total int
	iface int
	link  int
}

// NewWorkers returns the limits of a server.
func NewWorkers(total, iface, link int) *Workers {
	return &Workers{in: map[string]int{}, total: total, iface: iface, link: link}
}

// Acquire takes a place for a request. When there is one, the caller calls
// release once the request is handled.
func (w *Workers) Acquire(ifIndex int, link string) (release func(), ok bool) {
	i, l := "if:"+strconv.Itoa(ifIndex), "link:"+link
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n >= w.total || w.in[i] >= w.iface || w.in[l] >= w.link {
		return nil, false
	}
	w.n++
	w.in[i]++
	w.in[l]++
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.n--
		for _, k := range []string{i, l} {
			if w.in[k]--; w.in[k] == 0 {
				delete(w.in, k)
			}
		}
	}, true
}
