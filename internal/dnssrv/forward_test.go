package dnssrv

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// A caller that goes away (cancelled API request) must not make the other
// callers of the same merged query fail, nor count as a forwarder failure.
// DoH is used: its transport stops on cancellation.
func TestForwardSharedCallSurvivesCancel(t *testing.T) {
	srvConf, pool := tlsPair(t)
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(body) != nil {
			http.Error(w, "bad", 400)
			return
		}
		time.Sleep(400 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.9")}}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	doh.TLS = srvConf
	doh.StartTLS()
	defer doh.Close()
	port := doh.Listener.Addr().(*net.TCPAddr).Port
	e := New(quiet, 0)
	e.SetRootCAs(pool)
	f := fwd("f1", "", "doh", "127.0.0.1", port)
	f.DoHURL = "https://example.com:" + strconv.Itoa(port) + "/dns-query"
	e.Load(nil, nil, []*dnsconf.Forwarder{f}, dnsconf.DefaultSettings())

	q := new(dns.Msg)
	q.SetQuestion("slow.example.", dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan *dns.Msg, 1)
	go func() {
		r, _ := e.handle(ctx, q.Copy(), netip.MustParseAddr("192.168.1.2"))
		first <- r
	}()
	time.Sleep(50 * time.Millisecond)
	second := make(chan *dns.Msg, 1)
	go func() {
		r, _ := e.handle(context.Background(), q.Copy(), netip.MustParseAddr("192.168.1.3"))
		second <- r
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-first
	if r := <-second; r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("merged caller failed with the first one: %v", r)
	}
	if hl := e.Health()["f1"]; !hl.Healthy {
		t.Fatalf("cancellation counted as a forwarder failure: %+v", hl)
	}
}

// A local CNAME to an outside name: the target's failure is a SERVFAIL,
// its NXDOMAIN (with its SOA) is passed on.
func TestLocalCNAMEOutsideTarget(t *testing.T) {
	z, recs := testZones()
	recs["z1"] = append(recs["z1"], &dnsconf.Record{Name: "gone", Type: "CNAME", Data: dnsconf.RecordData{Target: "missing.example."}})
	q := func(e *Engine, name string) (*dns.Msg, string) {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		return e.handle(context.Background(), m, netip.MustParseAddr("192.168.1.2"))
	}

	dead := New(quiet, 0)
	dead.Load(z, recs, []*dnsconf.Forwarder{fwd("g", "", "tcp", "127.0.0.1", freePort(t))}, dnsconf.DefaultSettings())
	if m, src := q(dead, "ext.maison.lan."); m.Rcode != dns.RcodeServerFailure || src != SourceError || dead.Stats().Failed != 1 {
		t.Fatalf("unresolved target: %s %v", src, m)
	}

	e := New(quiet, 0)
	e.Load(z, recs, []*dnsconf.Forwarder{fwd("g", "", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.0.0.1"}))}, dnsconf.DefaultSettings())
	m, _ := q(e, "gone.maison.lan.")
	if m.Rcode != dns.RcodeNameError || !hasRR(m.Answer, dns.TypeCNAME) || !hasRR(m.Ns, dns.TypeSOA) {
		t.Fatalf("NXDOMAIN of the target: %v", m)
	}
	if m, _ := q(e, "ext.maison.lan."); m.Rcode != dns.RcodeSuccess || !hasRR(m.Answer, dns.TypeA) {
		t.Fatalf("resolved target: %v", m)
	}
}

// Listeners stopped right after they were started release their sockets.
func TestListenerStopRightAfterStart(t *testing.T) {
	port := freePort(t)
	hp := "127.0.0.1:" + strconv.Itoa(port)
	for i := 0; i < 20; i++ {
		e := New(quiet, port)
		e.SetListeners([]ListenAddr{{IP: netip.MustParseAddr("127.0.0.1")}})
		e.Close()
		pc, err := net.ListenPacket("udp", hp)
		if err != nil {
			t.Fatalf("try %d: udp socket still bound: %v", i, err)
		}
		pc.Close()
		ln, err := net.Listen("tcp", hp)
		if err != nil {
			t.Fatalf("try %d: tcp socket still bound: %v", i, err)
		}
		ln.Close()
	}
}

// The interface of a link-local address is not in the certificate.
func TestForwarderLinkLocalCertificateName(t *testing.T) {
	for _, in := range []dnsconf.ForwarderInput{
		{Protocol: "dot", Address: "fe80::1%eth0"},
		{Protocol: "doh", DoHURL: "https://[fe80::1%25eth0]/dns-query"},
	} {
		f, err := dnsconf.ValidateForwarder(in)
		if err != nil || f.Address != "fe80::1%eth0" {
			t.Fatalf("%+v: %q %v", in, f.Address, err)
		}
		if got := newUpstream(f, nil).tlsConf.ServerName; got != "fe80::1" {
			t.Errorf("%s: name checked %q", in.Protocol, got)
		}
	}
}

// A backup forwarder only gets traffic when the first one fails: a past
// failure must not stay on screen. The probe and the "Tester" button of a
// saved forwarder both refresh its health.
func TestBackupForwarderHealthRefreshed(t *testing.T) {
	good := startUDPTCP(t, &upstreamHandler{ip: "10.0.0.1"})
	e := New(quiet, 0)
	f1 := fwd("f1", "", "udp", "127.0.0.1", good)
	f2 := fwd("f2", "", "udp", "127.0.0.1", good)
	e.Load(nil, nil, []*dnsconf.Forwarder{f1, f2}, dnsconf.DefaultSettings())
	backup := e.st.Load().fwd.all["f2"]

	// An old failure of the backup, long ago.
	backup.record(context.DeadlineExceeded, 0)
	backup.mu.Lock()
	backup.lastCheck = time.Now().Add(-time.Hour)
	backup.mu.Unlock()
	if e.Health()["f2"].Healthy {
		t.Fatal("setup: the backup should be in failure")
	}
	e.ProbeForwarders(context.Background())
	if h := e.Health()["f2"]; !h.Healthy || h.LastError != "" {
		t.Fatalf("probe did not refresh the backup: %+v", h)
	}

	backup.record(context.DeadlineExceeded, 0)
	if r := e.TestSavedForwarder(context.Background(), *f2); !r.OK {
		t.Fatalf("test failed: %+v", r)
	}
	if h := e.Health()["f2"]; !h.Healthy {
		t.Fatalf("test did not refresh the health: %+v", h)
	}
}

// A DoH server may close a kept-alive connection just as a query is sent
// on it (idle timeout, request limit, restart). Go does not replay a POST
// by itself: the query must be sent again on a new connection instead of
// failing, here with the only forwarder.
func TestDoHRetriesOnClosedReusedConn(t *testing.T) {
	srvConf, pool := tlsPair(t)
	var n atomic.Int32
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if n.Add(1) == 2 {
			// The second request (on the kept-alive connection): cut it.
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
			return
		}
		q := new(dns.Msg)
		if q.Unpack(body) != nil {
			http.Error(w, "bad", 400)
			return
		}
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.9")}}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	doh.TLS = srvConf
	doh.StartTLS()
	defer doh.Close()
	port := doh.Listener.Addr().(*net.TCPAddr).Port
	e := New(quiet, 0)
	e.SetRootCAs(pool)
	f := fwd("f1", "", "doh", "127.0.0.1", port)
	f.DoHURL = "https://example.com:" + strconv.Itoa(port) + "/dns-query"
	e.Load(nil, nil, []*dnsconf.Forwarder{f}, dnsconf.DefaultSettings())

	for _, name := range []string{"a.example.", "b.example."} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		r, src := e.handle(context.Background(), q, netip.MustParseAddr("192.168.1.2"))
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("%s: %s (%s), want an answer", name, dns.RcodeToString[r.Rcode], src)
		}
	}
	if got := n.Load(); got != 3 {
		t.Fatalf("%d requests, want 3 (the cut one sent again)", got)
	}
}

// oldServer does not know EDNS: it refuses the queries that have it.
func oldServer(t *testing.T, rcode int, always bool) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if always || r.IsEdns0() != nil {
			m.Rcode = rcode
		} else {
			m.Answer = []dns.RR{mustRR(t, r.Question[0].Name+" 60 IN A 10.0.0.1")}
		}
		_ = w.WriteMsg(m)
	})
}

// A forwarder without EDNS is asked again without it; one that does not
// understand the query at all leaves its place to the next one.
func TestForwarderWithoutEDNS(t *testing.T) {
	next := fwd("next", "", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.0.0.2"}))
	next.Position = 1
	for _, rcode := range []int{dns.RcodeFormatError, dns.RcodeNotImplemented} {
		for _, proto := range []string{"udp", "tcp"} {
			for always, want := range map[bool]string{false: "10.0.0.1", true: "10.0.0.2"} {
				e := New(quiet, 0)
				old := fwd("old", "", proto, "127.0.0.1", startUDPTCP(t, oldServer(t, rcode, always)))
				e.Load(nil, nil, []*dnsconf.Forwarder{old, next}, dnsconf.DefaultSettings())
				if m := ask(t, e, "a.example", dns.TypeA, "192.168.1.2"); answers(m) != "a.example. A "+want {
					t.Errorf("%s %s always=%v: %v", dns.RcodeToString[rcode], proto, always, m)
				}
				if h := e.Health()["old"]; !h.Healthy {
					t.Errorf("a query not understood counts as a failure: %+v", h)
				}
			}
		}
	}
}

// The internal name of a server ends where its labels do.
func TestConditionalForwarderEscapedDot(t *testing.T) {
	f := buildForwarders([]*dnsconf.Forwarder{fwd("c", "corp.lan", "udp", "127.0.0.1", 53)}, nil, nil, false)
	if len(f.pickConditional("a.CORP.lan.")) != 1 || len(f.pickConditional(`a\.corp.lan.`)) != 0 {
		t.Fatal("conditional forwarder chosen on a part of a label")
	}
}

// relay passes TCP connections on to a server. After freeze, those open stay
// open but nothing goes through them any more, as when a router forgets them;
// new ones work.
type relay struct {
	port   int
	conns  atomic.Int32
	mu     sync.Mutex
	frozen chan struct{}
}

func newRelay(t *testing.T, to string) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{port: ln.Addr().(*net.TCPAddr).Port, frozen: make(chan struct{})}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", to)
			if err != nil {
				c.Close()
				continue
			}
			r.conns.Add(1)
			r.mu.Lock()
			frozen := r.frozen
			r.mu.Unlock()
			pass := func(dst, src net.Conn) {
				defer dst.Close()
				b := make([]byte, 32<<10)
				for {
					n, err := src.Read(b)
					if err != nil {
						return
					}
					select {
					case <-frozen:
						continue // lost
					default:
					}
					if _, err := dst.Write(b[:n]); err != nil {
						return
					}
				}
			}
			go pass(up, c)
			go pass(c, up)
		}
	}()
	return r
}

func (r *relay) freeze() {
	r.mu.Lock()
	defer r.mu.Unlock()
	close(r.frozen)
	r.frozen = make(chan struct{})
}

// dohServer answers every name after delay(name).
func dohServer(t *testing.T, http2 bool, delay func(name string) time.Duration) (addr string, pool *x509.CertPool) {
	t.Helper()
	conf, pool := tlsPair(t)
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(body) != nil {
			http.Error(w, "bad", 400)
			return
		}
		select {
		case <-time.After(delay(q.Question[0].Name)):
		case <-r.Context().Done():
			return
		}
		m := new(dns.Msg).SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.9")}}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	doh.TLS, doh.EnableHTTP2 = conf, http2
	doh.StartTLS()
	t.Cleanup(doh.Close)
	return doh.Listener.Addr().String(), pool
}

func dohEngine(pool *x509.CertPool, port int) *Engine {
	e := New(quiet, 0)
	e.SetRootCAs(pool)
	f := fwd("f1", "", "doh", "127.0.0.1", port)
	f.DoHURL = "https://example.com:" + strconv.Itoa(port) + "/dns-query"
	e.Load(nil, nil, []*dnsconf.Forwarder{f}, dnsconf.DefaultSettings())
	return e
}

// A DoH connection that goes silent is given up in a few seconds, however many
// queries keep it busy.
func TestDoHSilentConnection(t *testing.T) {
	for _, http2 := range []bool{true, false} {
		t.Run(fmt.Sprintf("http2=%v", http2), func(t *testing.T) {
			t.Parallel()
			addr, pool := dohServer(t, http2, func(string) time.Duration { return 20 * time.Millisecond })
			r := newRelay(t, addr)
			e := dohEngine(pool, r.port)
			round := func(name string) (failed int32) {
				var n atomic.Int32
				var wg sync.WaitGroup
				for c := range 4 {
					wg.Go(func() {
						if ask(t, e, fmt.Sprintf("%s-%d.example", name, c), dns.TypeA, "192.168.1.2").Rcode != dns.RcodeSuccess {
							n.Add(1)
						}
					})
				}
				wg.Wait()
				return n.Load()
			}
			if n := round("before"); n != 0 {
				t.Fatalf("%d queries failed", n)
			}
			r.freeze()
			start := time.Now()
			// Staggered, so that the connection is never idle.
			var back atomic.Bool
			var wg sync.WaitGroup
			for c := range 5 {
				wg.Go(func() {
					time.Sleep(time.Duration(c) * tryTimeout / 5)
					for i := 0; !back.Load() && time.Since(start) < 15*time.Second; i++ {
						if ask(t, e, fmt.Sprintf("after-%d-%d.example", c, i), dns.TypeA, "192.168.1.2").Rcode == dns.RcodeSuccess {
							back.Store(true)
						}
					}
				})
			}
			wg.Wait()
			if d := time.Since(start); !back.Load() || d > dohPingAfter+dohPingWait+2*tryTimeout {
				t.Fatalf("answers again: %v, after %v", back.Load(), d)
			}
			if n := round("later"); n != 0 {
				t.Fatalf("%d queries failed once back", n)
			}
		})
	}
}

// A slow DoH server is not taken for a dead connection, and a name it never
// answers does not disturb the others.
func TestDoHSlowServerKept(t *testing.T) {
	t.Parallel()
	addr, pool := dohServer(t, true, func(name string) time.Duration {
		if strings.HasPrefix(name, "never") {
			return time.Hour
		}
		return tryTimeout * 3 / 5
	})
	r := newRelay(t, addr)
	e := dohEngine(pool, r.port)
	var wg sync.WaitGroup
	start := time.Now()
	for c := range 4 {
		wg.Go(func() {
			time.Sleep(time.Duration(c) * 300 * time.Millisecond)
			for i := 0; time.Since(start) < dohPingAfter+dohPingWait; i++ {
				m := ask(t, e, fmt.Sprintf("%s-%d-%d.example", []string{"slow", "slow", "slow", "never"}[c], c, i), dns.TypeA, "192.168.1.2")
				if ok := m.Rcode == dns.RcodeSuccess; ok != (c < 3) {
					t.Errorf("client %d, query %d: %s", c, i, dns.RcodeToString[m.Rcode])
				}
			}
		})
	}
	wg.Wait()
	if n := r.conns.Load(); n != 1 {
		t.Errorf("%d connections", n)
	}
}
