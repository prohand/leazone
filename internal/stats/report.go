package stats

import (
	"sort"
	"time"
)

// Report is the statistics of a period, built from hourly buckets.
type Report struct {
	From          time.Time `json:"from"`
	To            time.Time `json:"to"`
	BucketSeconds int       `json:"bucketSeconds"`
	// Since is the start of the oldest hour with data (nil: no data).
	Since *time.Time `json:"since"`
	DNS   DNSReport  `json:"dns"`
	DHCP  DHCPReport `json:"dhcp"`
}

// DNSReport is the DNS part of a report.
type DNSReport struct {
	Queries   uint64 `json:"queries"`
	Cached    uint64 `json:"cached"`
	Local     uint64 `json:"local"`
	Forwarded uint64 `json:"forwarded"`
	Blocked   uint64 `json:"blocked"`
	Refused   uint64 `json:"refused"`
	Failed    uint64 `json:"failed"`
	NXDomain  uint64 `json:"nxdomain"`
	ServFail  uint64 `json:"servfail"`
	// PeakQPS is the average rate of the busiest hour, which starts at PeakAt.
	PeakQPS      float64    `json:"peakQps"`
	PeakAt       *time.Time `json:"peakAt"`
	LatencyP50Ms float64    `json:"latencyP50Ms"`
	LatencyP95Ms float64    `json:"latencyP95Ms"`
	Series       []DNSPoint `json:"series"`
	Rcodes       []Count    `json:"rcodes"`
	Types        []Count    `json:"types"`
	TopDomains   []Count    `json:"topDomains"`
	TopClients   []Count    `json:"topClients"`
	TopBlocked   []Count    `json:"topBlocked"`
}

// DNSPoint is one bucket of the DNS series. Other = refused + errors.
type DNSPoint struct {
	T            time.Time `json:"t"`
	Queries      uint64    `json:"queries"`
	Cached       uint64    `json:"cached"`
	Local        uint64    `json:"local"`
	Forwarded    uint64    `json:"forwarded"`
	Blocked      uint64    `json:"blocked"`
	Other        uint64    `json:"other"`
	NXDomain     uint64    `json:"nxdomain"`
	ServFail     uint64    `json:"servfail"`
	LatencyP50Ms float64   `json:"latencyP50Ms"`
	LatencyP95Ms float64   `json:"latencyP95Ms"`
}

// DHCPReport is the DHCP part of a report.
type DHCPReport struct {
	Totals DHCPCounts     `json:"totals"`
	Series []DHCPPoint    `json:"series"`
	Scopes []ScopeHistory `json:"scopes"`
}

// DHCPCounts counts the DHCP events by kind.
type DHCPCounts struct {
	Offer   uint64 `json:"offer"`
	Ack     uint64 `json:"ack"`
	Nak     uint64 `json:"nak"`
	Release uint64 `json:"release"`
	Decline uint64 `json:"decline"`
	Expire  uint64 `json:"expire"`
	Ignored uint64 `json:"ignored"`
}

func (c *DHCPCounts) add(m map[string]uint64) {
	c.Offer += m["offer"]
	c.Ack += m["ack"]
	c.Nak += m["nak"]
	c.Release += m["release"]
	c.Decline += m["decline"]
	c.Expire += m["expire"]
	c.Ignored += m["ignored"]
}

// DHCPPoint is one bucket of the DHCP series.
type DHCPPoint struct {
	T time.Time `json:"t"`
	DHCPCounts
}

// ScopeHistory is the usage of a scope over the period: for each bucket,
// the highest usage seen (nil: no snapshot in this bucket).
type ScopeHistory struct {
	ID     string       `json:"id"`
	Series []ScopePoint `json:"series"`
}

// ScopePoint is the usage of a scope in one bucket.
type ScopePoint struct {
	T    time.Time `json:"t"`
	Size *int      `json:"size"`
	Used *int      `json:"used"`
}

// Merge combines saved hours with the hours in memory: an hour in memory
// replaces the saved one (it is the same hour, more recent). Oldest first.
func Merge(saved, mem []Hour) []Hour {
	by := map[int64]Hour{}
	for _, h := range saved {
		by[h.Start] = h
	}
	for _, h := range mem {
		by[h.Start] = h
	}
	out := make([]Hour, 0, len(by))
	for _, h := range by {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// Aggregate builds the report of [from, to) with buckets of the given size
// (a multiple of one hour, aligned on from), with n entries per top list.
func Aggregate(list []Hour, from, to time.Time, bucket time.Duration, n int) Report {
	bs := int64(bucket / time.Second)
	if bs < 3600 {
		bs = 3600
	}
	f, t := from.Unix(), to.Unix()
	nb := int((t - f + bs - 1) / bs)
	if nb < 0 {
		nb = 0
	}
	rep := Report{From: from.UTC(), To: to.UTC(), BucketSeconds: int(bs)}
	d, dh := &rep.DNS, &rep.DHCP
	d.Series = make([]DNSPoint, nb)
	dh.Series = make([]DHCPPoint, nb)
	lats := make([][]uint64, nb)
	for i := range nb {
		ts := time.Unix(f+int64(i)*bs, 0).UTC()
		d.Series[i].T, dh.Series[i].T = ts, ts
		lats[i] = make([]uint64, len(LatencyBounds)+1)
	}
	total := make([]uint64, len(LatencyBounds)+1)
	rc, qt := map[string]uint64{}, map[string]uint64{}
	doms, clis, blk := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	scopes := map[string][]ScopePoint{}
	for _, h := range list {
		if h.Start < f || h.Start >= t {
			continue
		}
		if rep.Since == nil {
			s := time.Unix(h.Start, 0).UTC()
			rep.Since = &s
		}
		i := int((h.Start - f) / bs)
		p := &d.Series[i]
		p.Queries += h.Queries
		p.Cached += h.Sources["cache"]
		p.Local += h.Sources["local"]
		p.Forwarded += h.Sources["forwarder"]
		p.Blocked += h.Sources["blocked"]
		p.Other += h.Sources["refused"] + h.Sources["error"]
		p.NXDomain += h.Rcodes["NXDOMAIN"]
		p.ServFail += h.Rcodes["SERVFAIL"]
		d.Refused += h.Sources["refused"]
		d.Failed += h.Failed
		if q := float64(h.Queries) / 3600; q > d.PeakQPS {
			d.PeakQPS = q
			at := time.Unix(h.Start, 0).UTC()
			d.PeakAt = &at
		}
		addHist(lats[i], h.Latency)
		addHist(total, h.Latency)
		merge(rc, h.Rcodes)
		merge(qt, h.Types)
		merge(doms, h.Domains)
		merge(clis, h.Clients)
		merge(blk, h.BlockedNames)
		dh.Series[i].add(h.DHCP)
		dh.Totals.add(h.DHCP)
		for id, u := range h.Scopes {
			sp := scopes[id]
			if sp == nil {
				sp = make([]ScopePoint, nb)
				for j := range nb {
					sp[j].T = d.Series[j].T
				}
				scopes[id] = sp
			}
			if cur := sp[i].Used; cur == nil || u.Used >= *cur {
				size, used := u.Size, u.Used
				sp[i].Size, sp[i].Used = &size, &used
			}
		}
	}
	for i := range d.Series {
		p := &d.Series[i]
		d.Queries += p.Queries
		d.Cached += p.Cached
		d.Local += p.Local
		d.Forwarded += p.Forwarded
		d.Blocked += p.Blocked
		d.NXDomain += p.NXDomain
		d.ServFail += p.ServFail
		p.LatencyP50Ms, p.LatencyP95Ms = Percentile(lats[i], 0.5), Percentile(lats[i], 0.95)
	}
	d.PeakQPS = float64(int(d.PeakQPS*10+0.5)) / 10
	d.LatencyP50Ms, d.LatencyP95Ms = Percentile(total, 0.5), Percentile(total, 0.95)
	d.Rcodes, d.Types = top(rc, 20), top(qt, 20)
	d.TopDomains, d.TopClients, d.TopBlocked = top(doms, n), top(clis, n), top(blk, n)
	dh.Scopes = make([]ScopeHistory, 0, len(scopes))
	for id, sp := range scopes {
		dh.Scopes = append(dh.Scopes, ScopeHistory{ID: id, Series: sp})
	}
	sort.Slice(dh.Scopes, func(i, j int) bool { return dh.Scopes[i].ID < dh.Scopes[j].ID })
	return rep
}

func addHist(dst, src []uint64) {
	for i := range min(len(dst), len(src)) {
		dst[i] += src[i]
	}
}

// Percentile estimates the p-quantile (0..1) of a latency histogram, in
// milliseconds (0 without data), by linear interpolation inside the
// bucket. The overflow bucket counts as its lower bound.
func Percentile(hist []uint64, p float64) float64 {
	var n uint64
	for _, c := range hist {
		n += c
	}
	if n == 0 {
		return 0
	}
	rank := p * float64(n)
	var acc float64
	for i, c := range hist {
		if c == 0 {
			continue
		}
		if acc+float64(c) >= rank {
			lo := 0.0
			if i > 0 {
				lo = LatencyBounds[i-1]
			}
			if i >= len(LatencyBounds) {
				return round2(lo)
			}
			hi := LatencyBounds[i]
			return round2(lo + (hi-lo)*(rank-acc)/float64(c))
		}
		acc += float64(c)
	}
	return round2(LatencyBounds[len(LatencyBounds)-1])
}

func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }
