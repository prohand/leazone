package dnssrv

import (
	"fmt"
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
	m, _, _ := c.get(q, do, cd)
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

// Several names are flushed in one pass, as one after the other: the names, all
// that is under them, and the aliases that lead there. Nothing else.
func TestCacheFlushSeveralNames(t *testing.T) {
	names := []string{"Lan.", "a.example", "x.a.example", `d\.ot.example`}
	fill := func() *cache {
		c := newCache()
		c.configure(1000, 0, 3600, 300, 0, false)
		for name, target := range map[string]string{"lan.": "", "nas.LAN.": "", "wlan.": "", "a.example.": "", "b.a.example.": "", "ba.example.": "",
			"example.": "", "www.example.": "srv.lan.", "ftp.example.": "srv.wlan.", `d\.ot.example.`: "", "ot.example.": "", ".": ""} {
			m := new(dns.Msg)
			m.SetQuestion(name, dns.TypeA)
			m.Response = true
			if target != "" {
				m.Answer = []dns.RR{mustRR(t, name+" 300 IN CNAME "+target), mustRR(t, target+" 300 IN A 10.0.0.1")}
			} else {
				m.Answer = []dns.RR{mustRR(t, name+" 300 IN A 10.0.0.1")}
			}
			c.set(m.Question[0], false, false, m)
		}
		return c
	}
	c := fill()
	total := c.len()
	if n := c.flushAll(nil); n != 0 || c.len() != total {
		t.Fatalf("no name: %d removed", n)
	}
	if n := c.flushAll(names); n != 6 || c.len() != total-6 {
		t.Fatalf("%d removed, %d of %d left", n, c.len(), total)
	}
	for name, want := range map[string]bool{"lan.": false, "nas.lan.": false, "b.a.example.": false, "www.example.": false, `d\.ot.example.`: false,
		"wlan.": true, "ba.example.": true, "ftp.example.": true, "ot.example.": true, "example.": true, ".": true} {
		if got := cached(c, dns.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false) != nil; got != want {
			t.Errorf("%s kept: %v", name, got)
		}
	}
	if n := fill().flush("."); n != total {
		t.Errorf("root: %d removed of %d", n, total)
	}
	if n := fill().flushAll([]string{"lan", ""}); n != total {
		t.Errorf("everything: %d removed of %d", n, total)
	}
}

// Many zones loaded at once with a full cache: one pass, not one for each.
func BenchmarkCacheFlushManyZones(b *testing.B) {
	c := newCache()
	c.configure(100000, 0, 3600, 300, 0, false)
	for i := range 100000 {
		m := new(dns.Msg)
		m.SetQuestion(fmt.Sprintf("h%d.example.", i), dns.TypeA)
		m.Response = true
		rr, _ := dns.NewRR(m.Question[0].Name + " 300 IN A 10.0.0.1")
		m.Answer = []dns.RR{rr}
		c.set(m.Question[0], false, false, m)
	}
	names := make([]string, 2000)
	for i := range names {
		names[i] = fmt.Sprintf("z%d.lan", i)
	}
	for b.Loop() {
		c.flushAll(names)
	}
}
