package dnssrv

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// brokenUpstream answers like an upstreamHandler until a mode is set.
type brokenUpstream struct {
	mode  atomic.Value // "", "drop", "servfail", "bogus"
	delay atomic.Int64 // before a good answer
	count atomic.Int32
	next  dns.Handler
}

func (h *brokenUpstream) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	h.count.Add(1)
	mode, _ := h.mode.Load().(string)
	switch mode {
	case "drop":
		return
	case "servfail", "bogus":
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		m.SetEdns0(ednsSize, false)
		if mode == "bogus" {
			o := m.IsEdns0()
			o.Option = append(o.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeDNSBogus})
		}
		_ = w.WriteMsg(m)
		return
	}
	time.Sleep(time.Duration(h.delay.Load()))
	h.next.ServeDNS(w, r)
}

// staleEngine returns an engine with one UDP forwarder and a function that
// moves the clock of its cache.
func staleEngine(t *testing.T, st dnsconf.Settings) (*Engine, *brokenUpstream, func(time.Duration)) {
	t.Helper()
	up := &brokenUpstream{next: &upstreamHandler{ip: "10.0.0.1"}} // TTL 300
	e := New(quiet, 0)
	var shift atomic.Int64
	e.cache.now = func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, st)
	return e, up, func(d time.Duration) { shift.Add(int64(d)) }
}

func wantStale(t *testing.T, m *dns.Msg, code uint16) {
	t.Helper()
	var got *dns.EDNS0_EDE
	if o := m.IsEdns0(); o != nil {
		for _, opt := range o.Option {
			if x, ok := opt.(*dns.EDNS0_EDE); ok {
				got = x
			}
		}
	}
	if got == nil || got.InfoCode != code {
		t.Fatalf("extended error %v, want %d: %v", got, code, m)
	}
	for _, rr := range append(append([]dns.RR{}, m.Answer...), m.Ns...) {
		if rr.Header().Ttl != staleTTL {
			t.Fatalf("TTL %d: %v", rr.Header().Ttl, rr)
		}
	}
}

func TestServeStale(t *testing.T) {
	e, up, advance := staleEngine(t, dnsconf.DefaultSettings())
	for _, n := range []string{"www.example", "missing.example", "other.example"} {
		askDO(e, n, dns.TypeA)
	}
	ask(t, e, "www.example", dns.TypeA, "192.168.1.2")
	// Expired, upstream fine: a fresh answer.
	advance(400 * time.Second)
	if m := askDO(e, "other.example", dns.TypeA); m.Answer[0].Header().Ttl != 300 {
		t.Fatalf("expired entry not refreshed: %v", m)
	}

	up.mode.Store("servfail")
	m := askDO(e, "www.example", dns.TypeA)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.0.0.1" {
		t.Fatalf("stale answer: %v", m)
	}
	wantStale(t, m, dns.ExtendedErrorCodeStaleAnswer)
	if m := askDO(e, "missing.example", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatalf("stale NXDOMAIN: %v", m)
	} else {
		wantStale(t, m, dns.ExtendedErrorCodeStaleNXDOMAINAnswer)
	}
	// No EDNS from the client: no extended error.
	if m := ask(t, e, "www.example", dns.TypeA, "192.168.1.2"); m.IsEdns0() != nil || len(m.Answer) != 1 {
		t.Fatalf("without EDNS: %v", m)
	}
	// The failed refresh is not tried again at once, then it is.
	n := up.count.Load()
	for range 5 {
		askDO(e, "www.example", dns.TypeA)
	}
	if up.count.Load() != n {
		t.Fatalf("%d queries to a dead upstream during the pause", up.count.Load()-n)
	}
	advance(staleRetry + time.Second)
	askDO(e, "www.example", dns.TypeA)
	if up.count.Load() != n+1 {
		t.Fatalf("%d queries after the pause, want 1", up.count.Load()-n)
	}
	if s := e.Stats(); s.Stale < 8 || s.Failed != 0 {
		t.Fatalf("stats: %+v", s)
	}
	// A name never seen still fails.
	if m := askDO(e, "new.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("unknown name: %v", m)
	}

	// The upstream says that validation failed: no old answer.
	advance(staleRetry + time.Second)
	up.mode.Store("bogus")
	if m := askDO(e, "www.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("name found bogus by the upstream: %v", m)
	}

	// Back to normal.
	advance(staleRetry + time.Second)
	up.mode.Store("")
	if m := askDO(e, "www.example", dns.TypeA); m.Answer[0].Header().Ttl != 300 {
		t.Fatalf("after the outage: %v", m)
	}

	// Too old, then flushed.
	up.mode.Store("servfail")
	advance(300*time.Second + 24*time.Hour + time.Second)
	if m := askDO(e, "www.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("older than the maximum age: %v", m)
	}
}

func TestServeStaleOffOrFlushed(t *testing.T) {
	st := dnsconf.DefaultSettings()
	st.ServeStale = false
	e, up, advance := staleEngine(t, st)
	askDO(e, "www.example", dns.TypeA)
	advance(400 * time.Second)
	up.mode.Store("servfail")
	if m := askDO(e, "www.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("turned off: %v", m)
	}

	e, up, advance = staleEngine(t, dnsconf.DefaultSettings())
	askDO(e, "www.example", dns.TypeA)
	advance(400 * time.Second)
	up.mode.Store("servfail")
	e.FlushCache("example")
	if m := askDO(e, "www.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("flushed: %v", m)
	}
}

// A name blocked since its answer was cached stays blocked.
func TestServeStaleBlocked(t *testing.T) {
	e, up, advance := staleEngine(t, dnsconf.DefaultSettings())
	askDO(e, "ads.example", dns.TypeA)
	advance(400 * time.Second)
	up.mode.Store("servfail")
	e.SetBlocker(nameBlocker("ads.example."))
	if m := askDO(e, "ads.example", dns.TypeA); m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
		t.Fatalf("blocked name: %v", m)
	}
}

// A slow upstream: the client gets the expired answer after staleAfter, and
// the refresh goes on for the next one.
func TestServeStaleClientTimer(t *testing.T) {
	e, up, advance := staleEngine(t, dnsconf.DefaultSettings())
	askDO(e, "www.example", dns.TypeA)
	advance(400 * time.Second)
	up.mode.Store("drop")
	start := time.Now()
	m := askDO(e, "www.example", dns.TypeA)
	if d := time.Since(start); d < staleAfter-50*time.Millisecond || d > staleAfter+time.Second {
		t.Fatalf("answered after %s", d)
	}
	wantStale(t, m, dns.ExtendedErrorCodeStaleAnswer)
	start = time.Now()
	wantStale(t, askDO(e, "www.example", dns.TypeA), dns.ExtendedErrorCodeStaleAnswer)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the next client waited %s", d)
	}

	time.Sleep(500 * time.Millisecond) // the end of the first refresh
	up.mode.Store("")
	up.delay.Store(int64(staleAfter + 100*time.Millisecond)) // under tryTimeout
	advance(time.Hour)
	wantStale(t, askDO(e, "www.example", dns.TypeA), dns.ExtendedErrorCodeStaleAnswer)
	time.Sleep(500 * time.Millisecond)
	if m := askDO(e, "www.example", dns.TypeA); len(m.Answer) != 1 || m.Answer[0].Header().Ttl < 290 {
		t.Fatalf("refresh lost: %v", m)
	}
}

// Expired signed data goes through validation like any answer: once its
// signatures are over, it is not served.
func TestServeStaleValidated(t *testing.T) {
	auth, _, ksk := signedPair(t, dns.ED25519, "nsec3")
	up := &brokenUpstream{next: auth}
	st := dnsconf.DefaultSettings()
	st.StaleMaxAge = 604800
	e := validatingEngine(t, up, ksk, st)
	var shift atomic.Int64
	e.cache.now = func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }
	if m := askDO(e, "www.maison.lan", dns.TypeA); !m.AuthenticatedData {
		t.Fatalf("validated answer: %v", m)
	}
	shift.Store(int64(2 * time.Hour))
	up.mode.Store("servfail")
	m := askDO(e, "www.maison.lan", dns.TypeA)
	if m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData {
		t.Fatalf("stale signed answer: %v", m)
	}
	wantStale(t, m, dns.ExtendedErrorCodeStaleAnswer)
	// The answer held is forged: validation refuses it, stale or not.
	q := dns.Question{Name: "www.maison.lan.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	forged, _, _ := e.cache.stale(q, true, true)
	forged.Answer[0].(*dns.A).A = net.IPv4(6, 6, 6, 6)
	shift.Store(0)
	e.cache.set(q, true, true, forged)
	shift.Store(int64(2 * time.Hour))
	if m := askDO(e, "www.maison.lan", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("bogus stale answer served: %v", m)
	}
}

// Expired entries count in the limits, and TTL 0 answers are not held.
func TestStaleCacheLimits(t *testing.T) {
	c := newCache()
	now := time.Unix(1e9, 0)
	c.now = func() time.Time { return now }
	c.configure(2, 0, 86400, 900, time.Hour, false)
	q := func(n string) dns.Question { return dns.Question{Name: n, Qtype: dns.TypeA, Qclass: dns.ClassINET} }
	put := func(n string, ttl uint32) {
		m := new(dns.Msg)
		m.SetQuestion(n, dns.TypeA)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: n, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IPv4(1, 1, 1, 1)}}
		c.set(q(n), false, false, m)
	}
	put("a.", 10)
	put("b.", 10)
	now = now.Add(time.Minute)
	if m, _, _ := c.stale(q("a."), false, false); m == nil {
		t.Fatal("expired entry lost")
	}
	put("c.", 10) // drops the least recently used: b
	if m, _, _ := c.stale(q("b."), false, false); m != nil || c.len() != 2 {
		t.Fatalf("limit not applied: %d entries", c.len())
	}
	put("a.", 0) // the name changed to TTL 0: the old answer goes away
	if m, _, _ := c.stale(q("a."), false, false); m != nil || c.len() != 1 {
		t.Fatal("outdated entry kept")
	}
	now = now.Add(2 * time.Hour)
	if cached(c, q("c."), false, false) != nil || c.len() != 0 || c.bytes != 0 {
		t.Fatalf("entry past the maximum age kept: %d entries, %d bytes", c.len(), c.bytes)
	}
}
