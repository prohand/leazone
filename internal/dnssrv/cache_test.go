package dnssrv

import "github.com/miekg/dns"

// set keeps an answer whatever the flushes.
func (c *cache) set(q dns.Question, do, cd bool, m *dns.Msg) {
	c.setIf(c.generation(), q, do, cd, m)
}
