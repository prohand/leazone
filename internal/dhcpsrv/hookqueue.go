package dhcpsrv

import (
	"context"
	"sync"
	"time"
)

// HookQueue runs the DNS registrations that follow a change nobody waits
// for: leases received from the other node, configuration. They run one at a
// time, in the order of the changes, and do not depend on the request that
// brought the change: cancelled with it, they would never be done again.
// The DHCPv6 engine uses one too. The zero value is ready to use.
type HookQueue struct {
	mu      sync.Mutex
	jobs    []func(context.Context)
	running bool
}

// hookTimeout bounds one registration (a few database writes).
const hookTimeout = 30 * time.Second

// Add queues a job. It never blocks: an engine calls it with its lock held,
// so the jobs are in the order of the changes.
func (q *HookQueue) Add(job func(context.Context)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.jobs = append(q.jobs, job)
	if !q.running {
		q.running = true
		go q.run()
	}
}

// run empties the queue, then ends.
func (q *HookQueue) run() {
	for {
		q.mu.Lock()
		jobs := q.jobs
		q.jobs = nil
		if len(jobs) == 0 {
			q.running = false
			q.mu.Unlock()
			return
		}
		q.mu.Unlock()
		for _, job := range jobs {
			ctx, cancel := context.WithTimeout(context.Background(), hookTimeout)
			job(ctx)
			cancel()
		}
	}
}

// Wait returns once the jobs queued so far are done (or ctx ends).
func (q *HookQueue) Wait(ctx context.Context) {
	q.mu.Lock()
	idle := !q.running
	q.mu.Unlock()
	if idle {
		return
	}
	done := make(chan struct{})
	q.Add(func(context.Context) { close(done) })
	select {
	case <-done:
	case <-ctx.Done():
	}
}
