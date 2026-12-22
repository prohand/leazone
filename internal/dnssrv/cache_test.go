package dnssrv

import "github.com/miekg/dns"

// set keeps an answer whatever the flushes.
func (c *cache) set(q dns.Question, do, cd bool, m *dns.Msg) {
	c.setIf(c.generation(), q, do, cd, hold(m.Copy()))
}

// cached returns the answer kept for q, nil if none.
func cached(c *cache, q dns.Question, do, cd bool) *dns.Msg {
	m, _ := c.get(q, do, cd)
	return m
}
