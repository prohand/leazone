package dnssrv

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// Refusals anybody can cause do not flood the logs.
func TestRefusalLogsThrottled(t *testing.T) {
	var buf bytes.Buffer
	e := New(slog.New(slog.NewTextHandler(&buf, nil)), 0)
	z, r := testZones()
	e.Load(z, r, nil, dnsconf.DefaultSettings())
	for range 50 {
		q := new(dns.Msg)
		q.SetAxfr("maison.lan.")
		e.ServeDNS(&nullWriter{}, q)
		q = new(dns.Msg)
		q.SetQuestion("www.maison.lan.", dns.TypeA)
		q.SetTsig(strings.Repeat("k", 60)+"."+strings.Repeat("k", 60)+".", dns.HmacSHA256, 300, time.Now().Unix())
		e.ServeDNS(&nullWriter{status: dns.ErrSecret}, q)
	}
	if n := strings.Count(buf.String(), "\n"); n != 2 || strings.Contains(buf.String(), strings.Repeat("k", 60)+"."+strings.Repeat("k", 60)) {
		t.Fatalf("%d lines:\n%s", n, buf.String())
	}
}

// nullWriter keeps the last answer.
type nullWriter struct {
	status error
	last   *dns.Msg
}

func (w *nullWriter) LocalAddr() net.Addr         { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (w *nullWriter) RemoteAddr() net.Addr        { return &net.TCPAddr{IP: net.IPv4(192, 168, 1, 2)} }
func (w *nullWriter) WriteMsg(m *dns.Msg) error   { w.last = m; return nil }
func (w *nullWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nullWriter) Close() error                { return nil }
func (w *nullWriter) TsigStatus() error           { return w.status }
func (w *nullWriter) TsigTimersOnly(bool)         {}
func (w *nullWriter) Hijack()                     {}

// The signatures used before a restart, or on another server, are not known:
// the updates they sign are refused.
func TestUpdateReplayedAfterRestart(t *testing.T) {
	update := func(e *Engine, op int, signed time.Time) int {
		w := &nullWriter{}
		m := new(dns.Msg)
		m.SetQuestion("maison.lan.", dns.TypeSOA)
		m.Opcode = op
		m.SetTsig("k.", dns.HmacSHA256, 300, signed.Unix())
		m.IsTsig().MAC = fmt.Sprintf("%x", signed.UnixNano())
		e.ServeDNS(w, m)
		return w.last.Rcode
	}
	e := New(quiet, 0)
	e.SetTSIGKeys([]TSIGKey{{ID: "k", Name: "k.", Algorithm: dns.HmacSHA256, Secret: []byte("0123456789abcdef0123456789abcdef")}})
	e.SetUpdater(updaterFunc(func() int { return dns.RcodeSuccess }))
	z, r := testZones()
	e.Load(z, r, nil, dnsconf.DefaultSettings())
	now := time.Now()
	if rc := update(e, dns.OpcodeUpdate, now.Add(-time.Minute)); rc != dns.RcodeRefused {
		t.Fatalf("signed before the start: %s", dns.RcodeToString[rc])
	}
	if rc := update(e, dns.OpcodeUpdate, now.Add(time.Second)); rc != dns.RcodeSuccess {
		t.Fatalf("signed after the start: %s", dns.RcodeToString[rc])
	}
	// The clock of a client that only reads may be late.
	if rc := update(e, dns.OpcodeQuery, now.Add(-time.Minute)); rc != dns.RcodeSuccess {
		t.Fatalf("signed query: %s", dns.RcodeToString[rc])
	}
	e.NotWritable(now.Add(30 * time.Second))
	if rc := update(e, dns.OpcodeUpdate, now.Add(20*time.Second)); rc != dns.RcodeRefused {
		t.Fatalf("signed while secondary: %s", dns.RcodeToString[rc])
	}
	if rc := update(e, dns.OpcodeUpdate, now.Add(31*time.Second)); rc != dns.RcodeSuccess {
		t.Fatalf("signed once primary: %s", dns.RcodeToString[rc])
	}
}

// When all connections are taken, the one idle for the longest time gives its
// place; the clients from outside do not use those of the local ones.
func TestTCPConnectionReplaced(t *testing.T) {
	c := newConnLimits(2, 2)
	c.outside, c.local = newConnLimits(1, 1), netip.Addr.IsPrivate
	open := func(ip string, idle time.Duration) (*limitConn, bool) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		l, key := c.of(netip.MustParseAddr(ip))
		conn := &limitConn{Conn: a, c: l, ip: key}
		conn.used.Store(time.Now().Add(-idle).UnixNano())
		return conn, l.admit(conn)
	}
	old, _ := open("10.0.0.1", 5*time.Second)
	if _, ok := open("10.0.0.2", 3*time.Second); !ok {
		t.Fatal("setup")
	}
	if _, ok := open("203.0.113.1", 0); !ok {
		t.Fatal("outside client refused: the local ones took all")
	}
	if _, ok := open("203.0.113.2", 0); ok {
		t.Fatal("active connection replaced")
	}
	if _, ok := open("10.0.0.3", 0); !ok {
		t.Fatal("no idle connection replaced")
	}
	if _, err := old.Write([]byte("x")); err == nil {
		t.Fatal("the connection idle for the longest time is still open")
	}
	if c.total != 2 || len(c.conns) != 2 || len(c.byIP) != 2 {
		t.Fatalf("%d connections, %d held, %d clients", c.total, len(c.conns), len(c.byIP))
	}
	if _, k := c.of(netip.MustParseAddr("2001:db8:0:1234::1")); k != netip.MustParseAddr("2001:db8:0:1200::") {
		t.Fatalf("outside IPv6 client counted as %s", k)
	}
}
