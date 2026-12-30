package dnssrv

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// fakeClock is the time of the cache in a test.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// until waits for something done in the background.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timeout: " + what)
		}
	}
}

// An answer still asked for at the end of its life is renewed once, without
// making the client wait: the next query, after the expiry, is still answered
// by the cache.
func TestPrefetch(t *testing.T) {
	var asked atomic.Int32
	var fail atomic.Bool
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		n := r.Question[0].Name
		asked.Add(1)
		ttl := " 100"
		if n == "short.example." {
			ttl = " 20"
		}
		if fail.Load() {
			m.Rcode = dns.RcodeServerFailure
		} else {
			m.Answer = []dns.RR{mustRR(t, n+ttl+" IN A 10.0.0.1")}
		}
		_ = w.WriteMsg(m)
	})
	port := startUDPTCP(t, up)
	for _, on := range []bool{true, false} {
		asked.Store(0)
		fail.Store(false)
		e := New(quiet, 0)
		clock := &fakeClock{t: time.Now()}
		e.cache.now = clock.now
		st := dnsconf.DefaultSettings()
		if !st.Prefetch {
			t.Fatal("on by default")
		}
		st.Prefetch = on
		e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", port)}, st)
		get := func(name string) string {
			m, src := e.handle(context.Background(), new(dns.Msg).SetQuestion(name, dns.TypeA), mustAddr("192.168.1.2"))
			if m.Rcode != 0 || len(m.Answer) != 1 {
				t.Fatalf("%s: %v", name, m)
			}
			return src
		}
		idle := func() bool { return len(e.prefetching) == 0 }

		get("a.example.")
		clock.add(85 * time.Second)
		get("a.example.")
		until(t, "renewal", idle)
		if n := asked.Load(); n != 1 {
			t.Fatalf("on=%v: renewed too soon (%d queries)", on, n)
		}
		clock.add(7 * time.Second) // 92 s: last tenth
		for range 5 {
			if src := get("a.example."); src != SourceCache {
				t.Fatalf("on=%v: source %s", on, src)
			}
		}
		until(t, "renewal", idle)
		clock.add(20 * time.Second) // 112 s: the first answer is expired
		src, n := get("a.example."), asked.Load()
		if on && (src != SourceCache || n != 2 || e.Stats().Prefetched != 1) {
			t.Errorf("not renewed: source %s, %d queries, %d renewed", src, n, e.Stats().Prefetched)
		}
		if !on && (src != SourceForwarder || n != 2 || e.Stats().Prefetched != 0) {
			t.Errorf("off: source %s, %d queries, %d renewed", src, n, e.Stats().Prefetched)
		}
		if !on {
			continue
		}

		// A short life is not worth it.
		get("short.example.")
		clock.add(19 * time.Second)
		get("short.example.")
		until(t, "renewal", idle)
		if n := asked.Load(); n != 3 {
			t.Errorf("short life renewed: %d queries", n)
		}

		// A failed renewal leaves the answer until its end.
		get("b.example.")
		fail.Store(true)
		clock.add(95 * time.Second)
		get("b.example.")
		until(t, "renewal", idle)
		if src := get("b.example."); src != SourceCache {
			t.Errorf("answer lost by a failed renewal: %s", src)
		}

		// Never more at the same time than the places there are.
		fail.Store(false)
		get("c.example.")
		clock.add(95 * time.Second)
		for range maxPrefetch {
			e.prefetching <- struct{}{}
		}
		before := asked.Load()
		get("c.example.")
		for range maxPrefetch {
			<-e.prefetching
		}
		if asked.Load() != before {
			t.Error("renewed without a free place")
		}
	}
}

// With the mode "fastest", the global forwarders are asked from the fastest
// to the slowest, whatever their order; the conditional ones keep theirs.
func TestFastestForwarder(t *testing.T) {
	handler := func(ip string, wait time.Duration) dns.Handler {
		return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(wait)
			m := new(dns.Msg)
			m.SetReply(r)
			if r.Question[0].Qtype == dns.TypeA {
				m.Answer = []dns.RR{mustRR(t, r.Question[0].Name+" 0 IN A "+ip)}
			}
			_ = w.WriteMsg(m)
		})
	}
	slow, fast := startUDPTCP(t, handler("10.0.0.1", 80*time.Millisecond)), startUDPTCP(t, handler("10.0.0.2", 0))
	list := []*dnsconf.Forwarder{fwd("slow", "", "udp", "127.0.0.1", slow), fwd("fast", "", "udp", "127.0.0.1", fast),
		fwd("cslow", "corp.lan", "udp", "127.0.0.1", slow), fwd("cfast", "corp.lan", "udp", "127.0.0.1", fast)}
	st := dnsconf.DefaultSettings()
	e := New(quiet, 0)
	from := func(name string) string {
		m := ask(t, e, name, dns.TypeA, "192.168.1.2")
		if len(m.Answer) != 1 {
			t.Fatalf("%s: %v", name, m)
		}
		return m.Answer[0].(*dns.A).A.String()
	}
	e.Load(nil, nil, list, st)
	e.ProbeForwarders(context.Background())
	if ip := from("a.example"); ip != "10.0.0.1" {
		t.Errorf("mode order: %s", ip)
	}
	st.ForwarderMode = dnsconf.ForwarderFastest
	e.Load(nil, nil, list, st)
	if ip := from("b.example"); ip != "10.0.0.1" {
		t.Errorf("nothing measured yet: %s", ip)
	}
	e.ProbeForwarders(context.Background())
	if ip := from("c.example"); ip != "10.0.0.2" {
		t.Errorf("mode fastest: %s", ip)
	}
	if ip := from("x.corp.lan"); ip != "10.0.0.1" {
		t.Errorf("conditional: %s", ip)
	}
	h := e.Health()
	if h["fast"].SpeedMs <= 0 || h["slow"].SpeedMs < 80 {
		t.Errorf("speeds: %+v", h)
	}
	// The slow queries of the clients do not count: only the measures compare.
	fastUp := e.st.Load().fwd.all["fast"]
	fastUp.record(nil, time.Second)
	if ip := from("d.example"); ip != "10.0.0.2" {
		t.Errorf("after a slow query: %s", ip)
	}
	// In failure, it goes last like any other.
	fastUp.record(context.DeadlineExceeded, 0)
	fastUp.record(context.DeadlineExceeded, 0)
	if ip := from("e.example"); ip != "10.0.0.1" {
		t.Errorf("fast one down: %s", ip)
	}
}

// A renewal that failed does not count against the answer once it has expired:
// the upstreams may be back.
func TestFailedPrefetch(t *testing.T) {
	var fail atomic.Bool
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if fail.Load() {
			m.Rcode = dns.RcodeServerFailure
		} else {
			m.Answer = []dns.RR{mustRR(t, r.Question[0].Name+" 100 IN A 10.0.0.1")}
		}
		_ = w.WriteMsg(m)
	})
	e := New(quiet, 0)
	clock := &fakeClock{t: time.Now()}
	e.cache.now = clock.now
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, dnsconf.DefaultSettings())
	get := func() string {
		_, src := e.handle(context.Background(), new(dns.Msg).SetQuestion("b.example.", dns.TypeA), mustAddr("192.168.1.2"))
		return src
	}
	get()
	clock.add(95 * time.Second)
	fail.Store(true)
	get()
	until(t, "renewal", func() bool { return e.prefetched.Load() == 1 && len(e.prefetching) == 0 })
	fail.Store(false)
	clock.add(6 * time.Second)
	if src := get(); src != SourceForwarder {
		t.Errorf("expired answer served while the upstream is well: %s", src)
	}
}
