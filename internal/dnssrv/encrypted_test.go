package dnssrv

import (
	"context"
	"crypto/tls"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

func TestDoT(t *testing.T) {
	cfg, roots := tlsPair(t)
	e := New(quiet, freePort(t))
	e.TLS, e.DoTPort = cfg, freePort(t)
	st := dnsconf.DefaultSettings()
	z, r := testZones()
	e.Load(z, r, nil, st)
	lo := []ListenAddr{{IP: netip.MustParseAddr("127.0.0.1"), Interface: "lo"}}
	t.Cleanup(e.Close)
	addr := "127.0.0.1:" + strconv.Itoa(e.DoTPort)
	ask := func() error {
		c := &dns.Client{Net: "tcp-tls", Timeout: 2 * time.Second, TLSConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"dot"}}}
		m, _, err := c.Exchange(new(dns.Msg).SetQuestion("www.maison.lan.", dns.TypeA), addr)
		if err == nil && len(m.Answer) != 1 {
			t.Fatalf("answer: %v", m)
		}
		return err
	}
	e.SetListeners(lo)
	if ask() == nil || len(e.Listeners()) != 2 {
		t.Fatal("on without being asked")
	}
	e.SetDoT(true)
	e.SetListeners(lo)
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	if l := e.Listeners(); len(l) != 3 {
		t.Fatalf("listeners: %+v", l)
	}
	// Only for the recursion networks.
	st.RecursionNetworks = []string{"10.0.0.0/8"}
	e.Load(z, r, nil, st)
	if ask() == nil {
		t.Fatal("answers a client from outside")
	}
	st.RecursionNetworks = []string{"127.0.0.0/8"}
	e.Load(z, r, nil, st)
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	e.SetDoT(false)
	e.SetListeners(lo)
	if ask() == nil {
		t.Fatal("still on")
	}
}

func TestAnswerHTTPS(t *testing.T) {
	e := New(quiet, 0)
	z, r := testZones()
	e.Load(z, r, nil, dnsconf.DefaultSettings())
	ip := netip.MustParseAddr("192.168.1.9")
	ask := func(m *dns.Msg) *dns.Msg { return e.AnswerHTTPS(context.Background(), m, ip, netip.Addr{}) }
	if m := ask(new(dns.Msg).SetQuestion("www.maison.lan.", dns.TypeA)); m == nil || len(m.Answer) != 1 {
		t.Fatalf("answer: %v", m)
	}
	for what, m := range map[string]*dns.Msg{
		"transfer": new(dns.Msg).SetAxfr("maison.lan."),
		"update":   new(dns.Msg).SetUpdate("maison.lan."),
		"answer":   new(dns.Msg).SetReply(new(dns.Msg).SetQuestion("www.maison.lan.", dns.TypeA)),
		"empty":    {},
		"signed":   new(dns.Msg).SetQuestion("www.maison.lan.", dns.TypeA).SetTsig("k.", dns.HmacSHA256, 300, time.Now().Unix()),
	} {
		if a := ask(m); a != nil {
			t.Errorf("%s taken: %v", what, a)
		}
	}
}
