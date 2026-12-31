package dnsmgr

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// fakePrimary serves maison.lan with a serial and the address of www. While
// down is set, it holds each query until release, then answers SERVFAIL.
type fakePrimary struct {
	addr    string
	serial  atomic.Uint32
	www     string
	down    atomic.Bool
	asked   chan struct{}
	release chan struct{}
}

func newFakePrimary(t *testing.T, serial uint32, www string) *fakePrimary {
	t.Helper()
	f := &fakePrimary{www: www, asked: make(chan struct{}, 100), release: make(chan struct{})}
	f.serial.Store(serial)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		if f.down.Load() {
			f.asked <- struct{}{}
			<-f.release
			m.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(m)
			return
		}
		m.Authoritative = true
		h := func(n string, typ uint16) dns.RR_Header {
			return dns.RR_Header{Name: n, Rrtype: typ, Class: dns.ClassINET, Ttl: 300}
		}
		soa := &dns.SOA{Hdr: h("maison.lan.", dns.TypeSOA), Ns: "ns.maison.lan.", Mbox: "x.maison.lan.", Serial: f.serial.Load(),
			Refresh: 86400, Retry: 7200, Expire: 1209600, Minttl: 300}
		if r.Question[0].Qtype == dns.TypeSOA {
			m.Answer = []dns.RR{soa}
		} else {
			m.Answer = []dns.RR{soa, &dns.NS{Hdr: h("maison.lan.", dns.TypeNS), Ns: "ns.maison.lan."},
				&dns.A{Hdr: h("ns.maison.lan.", dns.TypeA), A: net.ParseIP("192.0.2.1")},
				&dns.A{Hdr: h("www.maison.lan.", dns.TypeA), A: net.ParseIP(f.www)}, soa}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return f
}

func (s *server) follow(primary string) *dnsconf.SecondaryZone {
	s.t.Helper()
	z, err := s.Store.CreateSecondaryZone(context.Background(), dnsconf.SecondaryInput{Name: "maison.lan", Primaries: []string{primary}})
	if err != nil {
		s.t.Fatal(err)
	}
	s.reload()
	s.wait("first copy", func() bool { return s.SecondaryStatus(z.ID).State == StateOK })
	return z
}

// A NOTIFY that comes while a check runs is honoured, also when that check
// fails: a primary that restarts fails the check, then announces its zone.
func TestNotifyDuringFailedCheck(t *testing.T) {
	p, b := newFakePrimary(t, 1, "192.0.2.10"), newServer(t)
	z := b.follow(p.addr)
	p.down.Store(true)
	b.secMu.Lock()
	b.secondaries[z.ID].next = time.Now() // the refresh of the SOA is due
	b.secMu.Unlock()
	b.wakeTransfers()
	<-p.asked
	p.serial.Store(2)
	p.down.Store(false)
	b.notified(z.ID) // the NOTIFY of the serial 2
	close(p.release)
	b.wait("failed check", func() bool { return b.SecondaryStatus(z.ID).State == StateLate })
	if in := time.Until(*b.SecondaryStatus(z.ID).NextCheckAt); in > 2*notifyGap {
		t.Fatalf("the NOTIFY is forgotten: next check in %v", in.Round(time.Minute))
	}
}

// After a change of primary, the first copy is a whole one, whatever the
// serial, also after a restart (CHANGELOG 1.13.1).
func TestPrimaryChangedThenRestart(t *testing.T) {
	for name, serial := range map[string]uint32{"same serial": 7, "older serial": 1} {
		t.Run(name, func(t *testing.T) {
			old, next, b := newFakePrimary(t, 7, "192.0.2.10"), newFakePrimary(t, serial, "192.0.2.20"), newServer(t)
			z := b.follow(old.addr)
			// The change reaches the database, then this node restarts before
			// the new primary could be copied.
			b.stop()
			if _, err := b.Store.UpdateSecondaryZone(context.Background(), z.ID, dnsconf.SecondaryInput{Primaries: []string{next.addr}}); err != nil {
				t.Fatal(err)
			}
			b.start()
			for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				if b.SecondaryStatus(z.ID).Primary == next.addr {
					return
				}
			}
			st := b.SecondaryStatus(z.ID)
			t.Fatalf("still the content of the old primary: www = %v\nstate %s, error %q, next check in %v",
				b.ask("www.maison.lan.", dns.TypeA).Answer, st.State, st.Error, time.Until(*st.NextCheckAt).Round(time.Minute))
		})
	}
}

// As TestPrimaryChangedThenRestart, but the new primary is put first and the
// old one is kept as the second.
func TestPrimaryAddedFirstThenRestart(t *testing.T) {
	for _, restart := range []bool{false, true} {
		old, next, b := newFakePrimary(t, 7, "192.0.2.10"), newFakePrimary(t, 7, "192.0.2.20"), newServer(t)
		z := b.follow(old.addr)
		if restart {
			b.stop()
		}
		if _, err := b.Store.UpdateSecondaryZone(context.Background(), z.ID, dnsconf.SecondaryInput{Primaries: []string{next.addr, old.addr}}); err != nil {
			t.Fatal(err)
		}
		if restart {
			b.start()
		} else {
			b.reload()
		}
		ok := false
		for end := time.Now().Add(3 * time.Second); !ok && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			ok = b.SecondaryStatus(z.ID).Primary == next.addr
		}
		if !ok {
			st := b.SecondaryStatus(z.ID)
			t.Errorf("restart %v: still the content of the old primary: www = %v, state %s, next check in %v", restart,
				b.ask("www.maison.lan.", dns.TypeA).Answer, st.State, time.Until(*st.NextCheckAt).Round(time.Minute))
		}
	}
}
