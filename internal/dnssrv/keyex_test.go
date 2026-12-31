package dnssrv

import (
	"crypto/tls"
	"net"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

func health(e *Engine, id string) Health {
	for _, u := range e.st.Load().fwd.enabled() {
		if u.cfg.ID == id {
			return u.health()
		}
	}
	return Health{}
}

// A server that only knows elliptic curves still answers, and it shows.
func TestForwarderWithoutPostQuantum(t *testing.T) {
	conf, pool := tlsPair(t)
	conf.CurvePreferences = []tls.CurveID{tls.X25519}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: &upstreamHandler{ip: "10.0.0.8"}, Net: "tcp-tls"}
	go srv.ActivateAndServe()
	defer srv.Shutdown()

	e := New(quiet, 0)
	e.SetRootCAs(pool)
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("dot", "", "dot", "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)}, dnsconf.DefaultSettings())
	if k := health(e, "dot").KeyExchange; k != nil {
		t.Fatalf("known before any connection: %+v", k)
	}
	if m := ask(t, e, "a.example", dns.TypeA, "127.0.0.1"); len(m.Answer) != 1 {
		t.Fatalf("answer: %v", m)
	}
	if k := health(e, "dot").KeyExchange; k == nil || k.PostQuantum || k.Name != "X25519" {
		t.Fatalf("key exchange %+v", k)
	}
}
