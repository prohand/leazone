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
// signatures and denial chain. An IXFR gets the differences when they are
// known for sure (see ixfr.go), else the whole zone (RFC 1995 §4).

const (
	maxTransfers       = 8 // transfers running, all clients
	maxTransfersClient = 2 // per client address
	// A transfer beyond these waits for its turn: a secondary that is refused
	// only comes back after the "retry" of the SOA, and serves an old zone, or
	// nothing, until then.
	transferWait       = 10 * time.Second
	maxTransfersQueued = 16 // waiting, per client address
	// One zone for one client: enough for a copy at each NOTIFY (see
	// dnsmgr.announceGap), not to copy it in a loop.
	zoneTransferRate  = .5
	zoneTransferBurst = 10
	// All the zones of one client, in records sent: a secondary may have many
	// zones, all copied when it starts, but the work it asks for is bounded.
	// transferCost is what a transfer costs before its first record.
	transferRecords      = 20_000 // per second, after a burst
	transferRecordsBurst = 1_000_000
	transferCost         = 500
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
	mu     sync.Mutex
	total  int
	byIP   map[netip.Addr]int
	queued map[netip.Addr]int
	freed  chan struct{} // closed when a transfer ends (nil = nobody waits)
}

// take takes a slot for ip, waiting at most wait for one.
func (s *transferSlots) take(ip netip.Addr, wait time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byIP == nil {
		s.byIP, s.queued = map[netip.Addr]int{}, map[netip.Addr]int{}
	}
	if s.free(ip) {
		s.total++
		s.byIP[ip]++
		return true
	}
	if s.queued[ip] >= maxTransfersQueued {
		return false
	}
	s.queued[ip]++
	defer func() {
		if s.queued[ip]--; s.queued[ip] <= 0 {
			delete(s.queued, ip)
		}
	}()
	t := time.NewTimer(wait)
	defer t.Stop()
	for !s.free(ip) {
		if s.freed == nil {
			s.freed = make(chan struct{})
		}
		freed := s.freed
		s.mu.Unlock()
		late := false
		select {
		case <-freed:
		case <-t.C:
			late = true
		}
		s.mu.Lock()
		if late {
			return false
		}
	}
	s.total++
	s.byIP[ip]++
	return true
}

func (s *transferSlots) free(ip netip.Addr) bool {
	return s.total < maxTransfers && s.byIP[ip] < maxTransfersClient
}

func (s *transferSlots) give(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.byIP[ip]--; s.byIP[ip] <= 0 {
		delete(s.byIP, ip)
	}
	if s.freed != nil {
		close(s.freed)
		s.freed = nil
	}
}

// zoneClient is a zone copied by a client.
type zoneClient struct {
	client netip.Addr
	zone   string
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
	// zone is the zone as it is now, nil when it is refused.
	zone := func() *zoneData {
		st := e.st.Load()
		z := st.zones.zones[name]
		// The same answer whether the zone exists or not: nothing to learn here.
		if rule, ok := st.transfers[name]; ok && z != nil && !z.expired() && rule.allows(client, t) {
			return z
		}
		if n, ok := e.transferLog.pass(); ok {
			key := ""
			if t != nil {
				key = t.Name
			}
			e.log.Info("DNS transfer refused", "zone", logName(name), "type", kind, "client", client, "key", key, "similar_not_logged", n)
		}
		reply(dns.RcodeRefused)
		return nil
	}
	z := zone()
	if z == nil {
		return
	}
	var from *dns.SOA // held by the client (IXFR)
	if r.Question[0].Qtype == dns.TypeIXFR {
		// Up to date, or asked over UDP: the SOA alone. The client of a UDP
		// query then asks again over TCP if it is late.
		upToDate := false
		if len(r.Ns) == 1 {
			if soa, ok := r.Ns[0].(*dns.SOA); ok {
				from, upToDate = soa, !SerialNewer(z.soa.Serial, soa.Serial)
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
	if !e.xfrRate.Allow(zoneClient{key, name}) || !e.xfrRecords.AllowN(key, transferCost+float64(z.size())) || !e.xfrSlots.take(key, transferWait) {
		if n, ok := e.transferLog.pass(); ok {
			e.log.Warn("DNS transfer refused: too many transfers", "zone", name, "client", client, "similar_not_logged", n)
		}
		reply(dns.RcodeRefused)
		return
	}
	defer e.xfrSlots.give(key)
	if z = zone(); z == nil { // it may have changed, or its rights, while waiting
		return
	}
	start := time.Now()
	rrs := z.transferRRs()
	records, holder := recordMap(rrs), zoneHolder{client: client}
	if t != nil {
		holder.key = t.ID
	}
	sent := "whole zone"
	if from != nil {
		if old := e.sent.find(name, from.Serial, holder); old != nil && SerialNewer(z.soa.Serial, from.Serial) {
			if d := differences(old, z.soa, records); d != nil {
				rrs, sent = d, "differences"
			}
		}
	}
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
	e.sent.add(name, z.soa, records, holder)
	e.log.Info("DNS zone transferred", "zone", name, "serial", z.soa.Serial, "sent", sent, "records", len(rrs)-1, "client", client)
}

// size is the number of records of the zone, without the signatures.
func (z *zoneData) size() int {
	n := 0
	for _, sets := range z.rrs {
		for _, set := range sets {
			n += len(set)
		}
	}
	return n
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
