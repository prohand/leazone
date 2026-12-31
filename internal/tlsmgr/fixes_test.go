package tlsmgr

import (
	"context"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A refused request keeps its ACME account for the next ones: Let's Encrypt
// limits the new accounts.
func TestACMEAccountKeptAfterFailure(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t)
	api := &fakeDeSEC{records: map[string][]string{}}
	apiSrv := httptest.NewServer(api.handler(t))
	defer apiSrv.Close()
	ca := newFakeACME(t, func(string) bool { return false })
	m.acmeHTTP = ca.srv.Client()
	m.acmeBases = map[string]string{"desec": apiSrv.URL}
	m.acmeFixedWait = time.Millisecond
	if _, err := m.SaveACME(ctx, ACMEInput{Provider: "desec", Zone: "example.org", Directory: ca.url("/dir"),
		Names: []string{"dhcp.example.org"}, Credentials: map[string]string{"token": "secret-token"}}); err != nil {
		t.Fatal(err)
	}
	var first string
	for i := range 2 {
		if err := m.StartACME(ctx); err != nil {
			t.Fatal(err)
		}
		m.WaitACME()
		c, err := m.loadACME(ctx)
		if err != nil || c.AccountEnc == "" {
			t.Fatalf("try %d: account not kept (%v)", i, err)
		}
		if i == 0 {
			first = c.AccountEnc
		} else if c.AccountEnc != first {
			t.Fatal("another account for the second try")
		}
		if st := m.ACMEStatus(ctx); st.LastError == "" || st.Step != StepValidation {
			t.Fatalf("status: %+v", st)
		}
	}
}

// The publication check tells "not published yet" (the servers answer) from
// "no server can be reached" (outgoing DNS blocked: fixed delay).
func TestRealDNSCheck(t *testing.T) {
	var published atomic.Bool
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		a := new(dns.Msg)
		a.SetReply(r)
		add := func(s string) {
			rr, err := dns.NewRR(r.Question[0].Name + " 60 IN " + s)
			if err != nil {
				t.Error(err)
			}
			a.Answer = append(a.Answer, rr)
		}
		switch r.Question[0].Qtype {
		case dns.TypeNS:
			add("NS ns1.example.test.")
			add("NS ns2.example.test.")
		case dns.TypeA:
			add("A 127.0.0.1")
		case dns.TypeTXT:
			if r.Question[0].Name != "_acme-challenge.a.example.test." {
				a.Rcode = dns.RcodeRefused // like a server asked for another zone
			} else if published.Load() {
				add(`TXT "value"`)
			} else {
				a.Rcode = dns.RcodeNameError
			}
		}
		_ = w.WriteMsg(a)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPort, _ := net.SplitHostPort(closed.LocalAddr().String())
	closed.Close()

	oldRes, oldPort := net.DefaultResolver, authPort
	defer func() { net.DefaultResolver, authPort = oldRes, oldPort }()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	_, authPort, _ = net.SplitHostPort(pc.LocalAddr().String())
	check := func(seen, total int, failed bool) {
		t.Helper()
		s, n, err := realDNSCheck(context.Background(), "example.test", "a.example.test", "value")
		if s != seen || n != total || (err != nil) != failed {
			t.Errorf("check: %d/%d %v, want %d/%d, error %v", s, n, err, seen, total, failed)
		}
	}
	check(0, 2, false)
	published.Store(true)
	check(2, 2, false)
	authPort = closedPort
	check(0, 2, true)
}

// Leazone stops during a renewal: the next start does not wait hours to try
// again, as it does after a real failure.
func TestACMEInterruptedRenewalResumes(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t)
	api := &fakeDeSEC{records: map[string][]string{}}
	apiSrv := httptest.NewServer(api.handler(t))
	defer apiSrv.Close()
	ca := newFakeACME(t, api.has)
	m.acmeHTTP = ca.srv.Client()
	m.acmeBases = map[string]string{"desec": apiSrv.URL}
	m.acmeFixedWait = time.Millisecond
	if _, err := m.SaveACME(ctx, ACMEInput{Provider: "desec", Zone: "example.org", Directory: ca.url("/dir"),
		Names: []string{"dhcp.example.org"}, Credentials: map[string]string{"token": "secret-token"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.StartACME(ctx); err != nil {
		t.Fatal(err)
	}
	m.WaitACME()
	first := m.Info().Fingerprint
	m.mu.Lock()
	m.info.NotBefore, m.info.NotAfter = time.Now().Add(-80*24*time.Hour), time.Now().Add(10*24*time.Hour)
	m.mu.Unlock()

	stopping, stop := context.WithCancel(ctx)
	stop()
	m.runCtx = stopping
	m.acmeRenewIfNeeded(ctx)
	m.WaitACME()
	if st := m.ACMEStatus(ctx); st.LastError != errACMEInterrupted.Error() {
		t.Errorf("status: %+v", st)
	}
	m.runCtx = ctx // started again
	m.acmeRenewIfNeeded(ctx)
	m.WaitACME()
	if st := m.ACMEStatus(ctx); st.LastError != "" || m.Info().Fingerprint == first {
		t.Fatalf("not renewed after the restart: %+v", st)
	}
}
