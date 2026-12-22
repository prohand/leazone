package dnssrv

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// Outgoing zone transfers (AXFR, RFC 5936) and incoming NOTIFY (RFC 1996).
//
// A zone is copied as a client without view sees it, DHCP records included,
// from one immutable snapshot: a signed zone goes out signed, with its keys,
// signatures and denial chain. An IXFR gets the whole zone (RFC 1995 §4).

const (
	maxTransfers       = 8  // transfers running, all clients
	maxTransfersClient = 2  // per client address
	transferRate       = .1 // transfers per second and client, after a burst
	transferBurst      = 20
	// transferTimeout ends a transfer whose client reads too slowly.
	transferTimeout = 5 * time.Minute
	// transferMsgSize is the size aimed at for each message, before name
	// compression.
	transferMsgSize = 16000
)

// transferRule is who may copy a zone. With networks and keys, both are
// required.
type transferRule struct {
	nets []netip.Prefix
	keys []string // ids
}

func (r transferRule) allows(client netip.Addr, key *TSIGKey) bool {
	if len(r.nets) == 0 && len(r.keys) == 0 {
		return false
	}
	if len(r.nets) > 0 && !slices.ContainsFunc(r.nets, func(p netip.Prefix) bool { return p.Contains(client) }) {
		return false
	}
	return len(r.keys) == 0 || key != nil && key.Transfer && slices.Contains(r.keys, key.ID)
}

// transferRules reads the rules of the zones, by zone name.
func transferRules(zones []*dnsconf.Zone) map[string]transferRule {
	out := map[string]transferRule{}
	for _, z := range zones {
		if !z.Transfer.Enabled() {
			continue
		}
		r := transferRule{keys: z.Transfer.Keys}
		for _, n := range z.Transfer.Networks {
			p, err := netip.ParsePrefix(n)
			if err != nil {
				// Never wider than what was asked.
				r = transferRule{}
				break
			}
			r.nets = append(r.nets, p)
		}
		out[dns.Fqdn(z.Name)] = r
	}
	return out
}

// transferSlots bounds the transfers running.
type transferSlots struct {
	mu    sync.Mutex
	total int
	byIP  map[netip.Addr]int
}

func (s *transferSlots) take(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= maxTransfers || s.byIP[ip] >= maxTransfersClient {
		return false
	}
	if s.byIP == nil {
		s.byIP = map[netip.Addr]int{}
	}
	s.total++
	s.byIP[ip]++
	return true
}

func (s *transferSlots) give(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.byIP[ip]--; s.byIP[ip] <= 0 {
		delete(s.byIP, ip)
	}
}

// serveTransfer answers an AXFR or IXFR query.
func (e *Engine) serveTransfer(w dns.ResponseWriter, r *dns.Msg, client netip.Addr, udp bool) {
	m := new(dns.Msg)
	m.SetReply(r)
	t, sign, ok := e.checkTSIG(w, r, m, client, true)
	if !ok {
		return
	}
	reply := func(rcode int) {
		m.Rcode = rcode
		sign(m)
		_ = w.WriteMsg(m)
	}
	if len(r.Question) != 1 || r.Question[0].Qclass != dns.ClassINET {
		reply(dns.RcodeFormatError)
		return
	}
	name := strings.ToLower(r.Question[0].Name)
	kind := dns.TypeToString[r.Question[0].Qtype]
	st := e.st.Load()
	z := st.zones.zones[name]
	// The same answer whether the zone exists or not: nothing to learn here.
	if rule, ok := st.transfers[name]; !ok || z == nil || z.expired() || !rule.allows(client, t) {
		if n, ok := e.transferLog.pass(); ok {
			key := ""
			if t != nil {
				key = t.Name
			}
			e.log.Info("DNS transfer refused", "zone", logName(name), "type", kind, "client", client, "key", key, "similar_not_logged", n)
		}
		reply(dns.RcodeRefused)
		return
	}
	if r.Question[0].Qtype == dns.TypeIXFR {
		// Up to date, or asked over UDP: the SOA alone. The client of a UDP
		// query then asks again over TCP if it is late.
		upToDate := false
		if len(r.Ns) == 1 {
			if soa, ok := r.Ns[0].(*dns.SOA); ok {
				upToDate = !SerialNewer(z.soa.Serial, soa.Serial)
			}
		}
		if udp || upToDate {
			m.Authoritative = true
			m.Answer = []dns.RR{z.soa}
			reply(dns.RcodeSuccess)
			return
		}
	} else if udp {
		reply(dns.RcodeRefused) // not defined over UDP (RFC 5936 §4.2)
		return
	}
	key := clientKey(client)
	if !e.xfrRate.Allow(key) || !e.xfrSlots.take(key) {
		if n, ok := e.transferLog.pass(); ok {
			e.log.Warn("DNS transfer refused: too many transfers", "zone", name, "client", client, "similar_not_logged", n)
		}
		reply(dns.RcodeRefused)
		return
	}
	defer e.xfrSlots.give(key)
	start := time.Now()
	rrs := z.transferRRs()
	for i := 0; i < len(rrs); {
		size, j := 0, i
		for ; j < len(rrs) && (j == i || size+dns.Len(rrs[j]) <= transferMsgSize); j++ {
			size += dns.Len(rrs[j])
		}
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative, msg.Compress = true, true
		msg.Answer = rrs[i:j:j]
		sign(msg)
		if err := w.WriteMsg(msg); err != nil || time.Since(start) > transferTimeout {
			e.log.Warn("DNS transfer interrupted", "zone", name, "client", client, "err", err)
			_ = w.Close() // not to be taken for a whole zone
			return
		}
		w.TsigTimersOnly(true)
		i = j
	}
	e.log.Info("DNS zone transferred", "zone", name, "serial", z.soa.Serial, "records", len(rrs)-1, "client", client)
}

// transferRRs lists the zone in the order of an AXFR: the SOA, the rest, the
// SOA again.
func (z *zoneData) transferRRs() []dns.RR {
	owners := make([]string, 0, len(z.rrs))
	for o := range z.rrs {
		owners = append(owners, o)
	}
	sort.Strings(owners)
	out := []dns.RR{z.soa}
	for _, o := range owners {
		for t, set := range z.rrs[o] {
			if t != dns.TypeSOA {
				out = append(out, set...)
			}
		}
	}
	if z.sec != nil {
		for _, n := range z.sec.nsec {
			out = append(out, n)
		}
		for _, n := range z.sec.n3 {
			out = append(out, n)
		}
		for _, sets := range z.sec.sigs {
			for _, s := range sets {
				out = append(out, s...)
			}
		}
	}
	return append(out, z.soa)
}

// SerialNewer reports whether serial a is newer than b (RFC 1982).
func SerialNewer(a, b uint32) bool { return a != b && int32(a-b) > 0 }

// serveNotify answers a NOTIFY: only the primaries of a secondary zone may
// send one. It only makes this server ask the primary for its serial, so a
// forged one does no harm.
func (e *Engine) serveNotify(w dns.ResponseWriter, r *dns.Msg, client netip.Addr) {
	m := new(dns.Msg)
	m.SetReply(r)
	_, sign, ok := e.checkTSIG(w, r, m, client, false)
	if !ok {
		return
	}
	switch {
	case len(r.Question) != 1 || r.Question[0].Qtype != dns.TypeSOA || r.Question[0].Qclass != dns.ClassINET:
		m.Rcode = dns.RcodeFormatError
	default:
		name := strings.ToLower(r.Question[0].Name)
		s := e.st.Load().secondaries[name]
		switch {
		case s == nil:
			m.Rcode = dns.RcodeNotAuth
		case !slices.Contains(s.Primaries, client):
			if n, ok := e.notifyLog.pass(); ok {
				e.log.Info("DNS NOTIFY refused: not a primary of the zone", "zone", name, "client", client, "similar_not_logged", n)
			}
			m.Rcode = dns.RcodeRefused
		default:
			m.Authoritative = true
			if e.onNotify != nil {
				e.onNotify(s.ID)
			}
		}
	}
	sign(m)
	_ = w.WriteMsg(m)
}

// SetNotifyHandler installs what is called with the id of a secondary zone
// when one of its primaries announces a change (before serving). It must not
// block.
func (e *Engine) SetNotifyHandler(f func(zoneID string)) { e.onNotify = f }

// PublishedZone is a local zone some server may copy or is told about.
type PublishedZone struct {
	ID, Name string
	Serial   uint32
	// Digest changes with the content, whatever the serial: DHCP records
	// and the daily signatures do not raise it.
	Digest string
	Notify []netip.AddrPort
	Keys   []TSIGKey // keys allowed to copy the zone
}

// Published lists the zones with a transfer rule or servers to notify.
func (e *Engine) Published() []PublishedZone { return e.st.Load().published }
