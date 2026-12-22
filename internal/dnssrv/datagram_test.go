package dnssrv

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// caseServer answers any A query, over UDP and (with tcp) TCP, and notes the
// names it gets.
type caseServer struct {
	lower bool // answers with the name in lower case, like some routers do

	mu       sync.Mutex
	udp, tcp []string
	addr     netip.AddrPort
}

func newCaseServer(t *testing.T, lower, tcp bool) *caseServer {
	t.Helper()
	s := &caseServer{lower: lower}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	servers := []*dns.Server{{PacketConn: pc, Handler: s}}
	if tcp {
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			t.Skip("TCP port taken")
		}
		servers = append(servers, &dns.Server{Listener: ln, Handler: s})
	}
	for _, srv := range servers {
		go srv.ActivateAndServe()
		t.Cleanup(func() { srv.Shutdown() })
	}
	return s
}

func (s *caseServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	name, ip := r.Question[0].Name, "192.0.2.1"
	s.mu.Lock()
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		s.udp = append(s.udp, name)
		ip = "192.0.2.17"
	} else {
		s.tcp = append(s.tcp, name)
	}
	s.mu.Unlock()
	m := new(dns.Msg)
	m.SetReply(r)
	if s.lower {
		m.Question[0].Name = strings.ToLower(name)
	}
	m.Compress = true
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "x." + m.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: m.Question[0].Name}}
	_ = w.WriteMsg(m)
}

func (s *caseServer) seen() (udp, tcp []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udp, s.tcp
}

func (s *caseServer) engine() *Engine {
	e := New(quiet, 0)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", int(s.addr.Port()))}, dnsconf.DefaultSettings())
	return e
}

const longName = "a-rather-long-name-with-many-letters.example."

// The name goes out with random upper case letters; the client, the cache and
// the records do not see them.
func TestRandomCaseKept(t *testing.T) {
	s := newCaseServer(t, false, true)
	e := s.engine()
	const asked = "A-Rather-long-name-with-many-letters.Example."
	for range 2 { // from the forwarder, then from the cache
		m := ask(t, e, asked, dns.TypeA, "192.168.1.2")
		if len(m.Answer) != 2 || m.Question[0].Name != asked || m.Answer[0].Header().Name != asked || m.Answer[0].(*dns.A).A.String() != "192.0.2.17" {
			t.Fatalf("answer: %v", m)
		}
		if c := m.Answer[1].(*dns.CNAME); c.Hdr.Name != "x."+asked || c.Target != asked {
			t.Fatalf("names of the answer: %v", c)
		}
	}
	udp, tcp := s.seen()
	if len(udp) != 1 || len(tcp) != 0 || udp[0] == asked || udp[0] == longName || !strings.EqualFold(udp[0], asked) {
		t.Fatalf("sent %q over UDP, %q over TCP", udp, tcp)
	}
}

// A forwarder that changes the case is asked over TCP, then without random
// case for a while.
func TestForwarderChangesCase(t *testing.T) {
	s := newCaseServer(t, true, true)
	e := s.engine()
	for i := range wrongCaseMax + 2 {
		m := ask(t, e, string(rune('a'+i))+longName, dns.TypeA, "192.168.1.2")
		want := "192.0.2.1" // what came over UDP is not used
		if i >= wrongCaseMax {
			want = "192.0.2.17"
		}
		if len(m.Answer) != 2 || m.Answer[0].(*dns.A).A.String() != want {
			t.Fatalf("query %d: %v", i, m)
		}
	}
	udp, tcp := s.seen()
	if len(udp) != wrongCaseMax+2 || len(tcp) != wrongCaseMax || udp[wrongCaseMax] != strings.ToLower(udp[wrongCaseMax]) {
		t.Fatalf("sent %q over UDP, %q over TCP", udp, tcp)
	}
	if h := e.Health()["f"]; !h.Healthy {
		t.Fatalf("health: %+v", h)
	}
	// Later, it is tried again: one query is enough to see it did not change.
	l := &e.st.Load().fwd.all["f"].letters
	l.until = time.Time{}
	ask(t, e, "y"+longName, dns.TypeA, "192.168.1.2")
	ask(t, e, "z"+longName, dns.TypeA, "192.168.1.2")
	if _, tcp := s.seen(); len(tcp) != wrongCaseMax+1 {
		t.Fatalf("sent %q over TCP", tcp)
	}
	l.note(true, time.Now())
	if l.wrong != 0 {
		t.Fatal("right answer not noted")
	}
}

// Nor does a forwarder without TCP that changes the case fail.
func TestForwarderChangesCaseWithoutTCP(t *testing.T) {
	s := newCaseServer(t, true, false)
	e := s.engine()
	for i := range wrongCaseMax + 1 {
		if m := ask(t, e, string(rune('a'+i))+longName, dns.TypeA, "192.168.1.2"); len(m.Answer) != 2 {
			t.Fatalf("query %d: %v", i, m)
		}
	}
	if udp, _ := s.seen(); len(udp) != 2*wrongCaseMax+1 {
		t.Fatalf("sent %q", udp)
	}
}

// The recursive resolver does the same with the servers of the zones.
func TestIteratorRandomCase(t *testing.T) {
	for _, lower := range []bool{false, true} {
		s := newCaseServer(t, lower, true)
		q := new(dns.Msg)
		q.SetQuestion(longName, dns.TypeA)
		r, err := exchangeUDP(context.Background(), q, s.addr)
		if err != nil || r.Id != q.Id || r.Question[0].Name != longName || len(r.Answer) != 2 || r.Answer[0].Header().Name != longName {
			t.Fatalf("lower %v: %v %v", lower, r, err)
		}
		udp, tcp := s.seen()
		if len(udp) != 1 || udp[0] == longName || lower != (len(tcp) == 1) {
			t.Fatalf("lower %v: sent %q over UDP, %q over TCP", lower, udp, tcp)
		}
	}
}
