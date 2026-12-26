package api

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// gateKey is the key of the caller: all its tokens count together.
func gateKey(r *http.Request) string {
	if p := current(r); p != nil && p.User != nil {
		return p.User.ID
	}
	return ""
}

// gate limits how many costly requests run at once for each key (a user, or
// "" for all). The others wait their turn.
type gate struct {
	n    int
	mu   sync.Mutex
	keys map[string]*gateSlots
}

type gateSlots struct {
	slots chan struct{}
	users int // running and waiting: the entry goes away with the last one
}

func newGate(n int) *gate { return &gate{n: n, keys: map[string]*gateSlots{}} }

// gateWait is how long a request waits for its turn.
const gateWait = 60 * time.Second

// enter waits for a slot; leave gives it back.
func (g *gate) enter(ctx context.Context, key string) (leave func(), err error) {
	g.mu.Lock()
	k := g.keys[key]
	if k == nil {
		k = &gateSlots{slots: make(chan struct{}, g.n)}
		g.keys[key] = k
	}
	k.users++
	g.mu.Unlock()
	done := func() {
		g.mu.Lock()
		if k.users--; k.users == 0 {
			delete(g.keys, key)
		}
		g.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(ctx, gateWait)
	defer cancel()
	select {
	case k.slots <- struct{}{}:
		return sync.OnceFunc(func() { <-k.slots; done() }), nil
	case <-ctx.Done():
		done()
		return nil, clientError{status: http.StatusTooManyRequests, typ: TRateLimited, msg: "Trop de demandes de ce type en même temps : réessayez dans un instant."}
	}
}

var (
	importGate  = newGate(2) // zone files being read
	statsGate   = newGate(2) // statistics built for one user: up to 180 days of hours each
	statsBuilds = newGate(2) // the same for all users together (one key)
	logGate     = newGate(2) // log searches of one user: each may read the whole table
	listGate    = newGate(2) // whole lists read by one user: a zone of 100,000 records takes tens of MB
	listBuilds  = newGate(8) // the same for all users together (one key)
)

// wholeList runs a handler that answers with a whole list, few at once: it is
// in memory until its client has read it.
func (s *Server) wholeList(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, g := range []struct {
			gate *gate
			key  string
		}{{listGate, gateKey(r)}, {listBuilds, ""}} {
			leave, err := g.gate.enter(r.Context(), g.key)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			defer leave()
		}
		h(w, r)
	}
}
