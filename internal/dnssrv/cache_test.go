package dnssrv

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// set keeps an answer whatever the flushes.
func (c *cache) set(q dns.Question, do, cd bool, m *dns.Msg) {
	c.setIf(c.generation(), q, do, cd, hold(m.Copy()))
}

// cached returns the answer kept for q, nil if none.
func cached(c *cache, q dns.Question, do, cd bool) *dns.Msg {
	m, _ := c.get(q, do, cd)
	return m
}

// The client that waited for the answer gets the same TTLs as the next ones.
func TestFirstAnswerTTL(t *testing.T) {
	up := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		switch n := r.Question[0].Name; n {
		case "long.example.":
			m.Answer = []dns.RR{mustRR(t, n+" 604800 IN A 10.0.0.1")}
		case "short.example.":
			m.Answer = []dns.RR{mustRR(t, n+" 1 IN A 10.0.0.1")}
		default:
			m.Rcode = dns.RcodeNameError
			m.Ns = []dns.RR{mustRR(t, "example. 86400 IN SOA ns. h. 1 2 3 4 86400")}
		}
		_ = w.WriteMsg(m)
	})
	e := New(quiet, 0)
	st := dnsconf.DefaultSettings()
	st.CacheMinTTL, st.CacheMaxTTL, st.CacheNegativeMaxTTL = 60, 3600, 300
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", startUDPTCP(t, up))}, st)
	for name, want := range map[string]uint32{"long.example": 3600, "short.example": 60, "none.example": 300} {
		for i := range 2 {
			m := ask(t, e, name, dns.TypeA, "192.168.1.2")
			// The second one may be a second later.
			if got := append(m.Answer, m.Ns...)[0].Header().Ttl; got > want || got+1 < want {
				t.Errorf("%s, answer %d: TTL %d, want %d", name, i+1, got, want)
			}
		}
	}
}
