package dnsmgr

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnsxfr"
	"github.com/prohand/leazone/internal/modules"
)

// ixfr asks for the changes since a serial and returns what comes.
func (s *server) ixfr(serial uint32) []dns.RR {
	s.t.Helper()
	m := new(dns.Msg)
	m.SetIxfr("maison.lan.", serial, "ns.", "h.")
	c, err := net.Dial("tcp", s.addr.String())
	if err != nil {
		s.t.Fatal(err)
	}
	defer c.Close()
	dc := &dns.Conn{Conn: c}
	if err := dc.WriteMsg(m); err != nil {
		s.t.Fatal(err)
	}
	r, err := dc.ReadMsg()
	if err != nil || r.Rcode != 0 {
		s.t.Fatal(r, err)
	}
	return r.Answer
}

func isDiff(l []dns.RR, from uint32) bool {
	if len(l) < 4 {
		return false
	}
	soa, ok := l[1].(*dns.SOA)
	return ok && soa.Serial == from
}

func text(l []dns.RR) string {
	var out []string
	for _, rr := range l {
		out = append(out, rr.String())
	}
	return strings.Join(out, "\n")
}

// The differences are only given from what this server sent to this client.
func TestIXFRServed(t *testing.T) {
	ctx := context.Background()
	a := newServer(t)
	z := a.zone("maison.lan", local)
	a.settled(z)
	serial := func() uint32 { return a.Engine.Published()[0].Serial }
	whole := func() uint32 {
		t.Helper()
		rrs, err := dnsxfr.Fetch(ctx, a.addr, "maison.lan.", nil, dnsxfr.DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		return rrs[0].(*dns.SOA).Serial
	}
	add := func(name string) {
		t.Helper()
		a.record(z, dnsconf.RecordInput{Name: name, Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.40"}})
		a.reload()
	}

	// Never sent: this server cannot tell what the client holds.
	s0 := serial()
	add("one")
	if l := a.ixfr(s0); isDiff(l, s0) || !strings.Contains(text(l), "www.maison.lan.") {
		t.Fatalf("differences from an unknown content:\n%s", text(l))
	}
	// What it was just sent, whole, is known from now on.
	s1 := serial()
	add("two")
	l := a.ixfr(s1)
	if !isDiff(l, s1) || !strings.Contains(text(l), "two.maison.lan.") || strings.Contains(text(l), "one.maison.lan.") {
		t.Fatalf("differences:\n%s", text(l))
	}
	// After differences too, and from an older version as well.
	s2 := serial()
	add("three")
	if l := a.ixfr(s2); !isDiff(l, s2) || strings.Contains(text(l), "two.maison.lan.") {
		t.Fatalf("after differences:\n%s", text(l))
	}
	if l := a.ixfr(s1); !isDiff(l, s1) || !strings.Contains(text(l), "two.maison.lan.") || !strings.Contains(text(l), "three.maison.lan.") {
		t.Fatalf("two versions late:\n%s", text(l))
	}
	if l := a.ixfr(serial()); len(l) != 1 {
		t.Fatalf("up to date:\n%s", text(l))
	}

	// The same serial for two contents (a DHCP record): from the first or from
	// the second, nobody knows.
	s3 := whole()
	setSerial := func(n uint32) {
		t.Helper()
		if _, err := a.db.ExecContext(ctx, `UPDATE zones SET serial = ? WHERE id = ?`, n, z.ID); err != nil {
			t.Fatal(err)
		}
		a.reload()
	}
	a.record(z, dnsconf.RecordInput{Name: "dhcp", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.50"}})
	setSerial(s3)
	if whole() != s3 {
		t.Fatal("setup: the serial changed")
	}
	add("four")
	if l := a.ixfr(s3); isDiff(l, s3) {
		t.Fatalf("differences from one of two contents:\n%s", text(l))
	}

	// Nor after a restart.
	s4 := whole()
	a.stop()
	a.start()
	add("five")
	if l := a.ixfr(s4); isDiff(l, s4) {
		t.Fatalf("differences after a restart:\n%s", text(l))
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// Two Leazone servers: the second one only gets what changed, has the same
// zone as after a whole copy, signed or not.
func TestSecondaryUpdatedByDifferences(t *testing.T) {
	for _, mode := range []string{"", "nsec", "nsec3"} {
		t.Run("signed "+mode, func(t *testing.T) { t.Parallel(); updatedByDifferences(t, mode) })
	}
}

func updatedByDifferences(t *testing.T, mode string) {
	ctx := context.Background()
	a, b := newServer(t), newServer(t)
	logs := &syncBuffer{}
	b.stop()
	b.log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	b.start()
	tr := local
	tr.Notify = []string{b.addr.String()}
	z := a.zone("maison.lan", tr)
	a.settled(z)
	for i := range 20 { // a small zone is sent whole: it is not longer
		a.record(z, dnsconf.RecordInput{Name: fmt.Sprint("host", i), Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.60"}})
	}
	if mode != "" {
		mods, err := modules.Get(ctx, a.db)
		if err != nil {
			t.Fatal(err)
		}
		mods.DNSSEC = true
		if err := modules.Put(ctx, a.db, mods); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DNSSEC.Enable(ctx, z.ID, 0, mode); err != nil {
			t.Fatal(err)
		}
	}
	a.reload()
	sec := b.secondary("maison.lan", a, "")
	content := func(s *server) string {
		c := map[string]bool{}
		var l []string
		if s == a {
			rrs, err := dnsxfr.Fetch(ctx, a.addr, "maison.lan.", nil, dnsxfr.DefaultLimits)
			if err != nil {
				t.Fatal(err)
			}
			for _, rr := range rrs {
				c[rr.String()] = true
			}
		} else {
			_, data, err := b.Store.LoadCopy(ctx, sec.ID)
			if err != nil {
				return err.Error()
			}
			rrs, err := dnsxfr.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			for _, rr := range rrs {
				c[rr.String()] = true
			}
		}
		for k := range c {
			l = append(l, k)
		}
		slices.Sort(l)
		return strings.Join(l, "\n")
	}
	synced := func(what string) {
		t.Helper()
		b.wait(what, func() bool { return b.SecondaryStatus(sec.ID).Serial == a.Engine.Published()[0].Serial })
		if x, y := content(a), content(b); x != y {
			t.Fatalf("%s: primary\n%s\nsecondary\n%s", what, x, y)
		}
	}
	synced("first copy")
	a.record(z, dnsconf.RecordInput{Name: "new", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.77"}})
	a.reload()
	a.wakeTransfers()
	synced("change")
	b.wait("new record", func() bool { return b.ask("new.maison.lan.", dns.TypeA).Rcode == dns.RcodeSuccess })
	if l := logs.String(); !strings.Contains(l, "DNS secondary zone updated") || !strings.Contains(l, "whole=false") {
		t.Fatalf("not by differences:\n%s", l)
	}
	if mode != "" {
		return
	}
	// The copy came from another server, replaced just before a restart: the
	// serials of this one do not continue it.
	b.stop()
	if _, err := b.db.ExecContext(ctx, `UPDATE secondary_zone_state SET primary_addr = '192.0.2.1:53'`); err != nil {
		t.Fatal(err)
	}
	a.record(z, dnsconf.RecordInput{Name: "later", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.78"}})
	a.reload()
	before := strings.Count(logs.String(), "DNS secondary zone updated")
	b.start()
	synced("after a change of primary")
	if n := strings.Count(logs.String(), "DNS secondary zone updated"); n != before {
		t.Error("differences on top of the copy of another server")
	}
}
