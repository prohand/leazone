package dnssrv

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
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
