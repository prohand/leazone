package stats

import (
	"encoding/json"
	"slices"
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
	Stale     uint64 `json:"stale"`
	Local     uint64 `json:"local"`
	Forwarded uint64 `json:"forwarded"`
	Blocked   uint64 `json:"blocked"`
	// SafeSearch: search engine names answered with their filtered version.
	SafeSearch uint64 `json:"safeSearch"`
	Refused    uint64 `json:"refused"`
	Failed     uint64 `json:"failed"`
	NXDomain   uint64 `json:"nxdomain"`
	ServFail   uint64 `json:"servfail"`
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
	// TypeSeries: queries by type in each bucket, for the most frequent
	// types (TypeNames, in that order; OTHER sums the others).
	TypeNames  []string    `json:"typeNames"`
	TypeSeries []TypePoint `json:"typeSeries"`
	// Forwarders: health checks of each forwarder over the period.
	Forwarders []FwdReport `json:"forwarders"`
}

// TypePoint is one bucket of the series by query type.
type TypePoint struct {
	T      time.Time         `json:"t"`
	Counts map[string]uint64 `json:"counts"`
}

// FwdReport is the health of a forwarder over a period. UpPct and AvgMs are
// nil without a sample.
type FwdReport struct {
	ID      string     `json:"id"`
	Samples int        `json:"samples"`
	UpPct   *float64   `json:"upPct"`
	AvgMs   *float64   `json:"avgMs"`
	Series  []FwdPoint `json:"series"`
}

// FwdPoint is the health of a forwarder in one bucket.
type FwdPoint struct {
	T     time.Time `json:"t"`
	UpPct *float64  `json:"upPct"`
	AvgMs *float64  `json:"avgMs"`
}

// HAPoint is the cluster state of a node in one bucket (nil: no sample).
type HAPoint struct {
	T          time.Time `json:"t"`
	PrimaryPct *float64  `json:"primaryPct"`
	PeerUpPct  *float64  `json:"peerUpPct"`
	WitnessPct *float64  `json:"witnessPct"`
	Leases     *int      `json:"leases"`
	Total      *int      `json:"total"`
}

// HAReport sums the cluster samples of a node over a period.
type HAReport struct {
	Samples    int      `json:"samples"`
	PrimaryPct *float64 `json:"primaryPct"`
	PeerUpPct  *float64 `json:"peerUpPct"`
	// WitnessPct: share of the samples taken as primary where the witness
	// answered (nil: never primary in the period).
	WitnessPct *float64  `json:"witnessPct"`
	Series     []HAPoint `json:"series"`
	// Primary and PW: the sample counts behind WitnessPct, to add up nodes.
	Primary int `json:"primary"`
	PW      int `json:"pw"`
}

// DNSPoint is one bucket of the DNS series. Other = refused + errors.
type DNSPoint struct {
	T            time.Time `json:"t"`
	Queries      uint64    `json:"queries"`
	Cached       uint64    `json:"cached"`
	Stale        uint64    `json:"stale"` // expired cache entries, the upstreams did not answer
	Local        uint64    `json:"local"`
	Forwarded    uint64    `json:"forwarded"`
	Blocked      uint64    `json:"blocked"`
	SafeSearch   uint64    `json:"safeSearch"`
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

// Local returns the hours of this node in [from, to): the saved ones (JSON
// rows; unreadable ones skipped), replaced by those in memory (rec may be
// nil).
func Local(rows [][]byte, rec *Recorder, from, to int64) []Hour {
	var saved []Hour
	for _, b := range rows {
		var h Hour
		if json.Unmarshal(b, &h) == nil {
			saved = append(saved, h)
		}
	}
	var mem []Hour
	if rec != nil {
		for _, h := range rec.Hours(from) {
			if h.Start < to {
				mem = append(mem, h)
			}
		}
	}
	return Merge(saved, mem)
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

// Buckets cut a period: each one ends where the next one starts. Days do not
// all last 24 hours, where the clock changes.
type Buckets struct {
	Starts []int64 // Unix seconds, oldest first
	End    int64
	Size   int64 // usual length, in seconds
}

// Uniform returns the buckets of [from, to), all of the given size (one hour
// at least), aligned on from.
func Uniform(from, to time.Time, bucket time.Duration) Buckets {
	b := Buckets{End: to.Unix(), Size: max(int64(bucket/time.Second), 3600)}
	for t := from.Unix(); t < b.End; t += b.Size {
		b.Starts = append(b.Starts, t)
	}
	return b
}

// From and To are the limits of the period (To is not in it).
func (b Buckets) From() time.Time {
	if len(b.Starts) == 0 {
		return b.To()
	}
	return time.Unix(b.Starts[0], 0).UTC()
}

func (b Buckets) To() time.Time { return time.Unix(b.End, 0).UTC() }

// index returns the bucket of a time, false when it is out of the period.
func (b Buckets) index(at int64) (int, bool) {
	i, found := slices.BinarySearch(b.Starts, at)
	if !found {
		i--
	}
	return i, i >= 0 && at < b.End
}

// Aggregate is AggregateIn with buckets of one size.
func Aggregate(list []Hour, from, to time.Time, bucket time.Duration, n int) Report {
	rep := AggregateIn(list, Uniform(from, to, bucket), n)
	rep.From, rep.To = from.UTC(), to.UTC()
	return rep
}

// AggregateIn builds the report of a period, with n entries per top list.
func AggregateIn(list []Hour, b Buckets, n int) Report {
	nb := len(b.Starts)
	rep := Report{From: b.From(), To: b.To(), BucketSeconds: int(b.Size)}
	d, dh := &rep.DNS, &rep.DHCP
	d.Series = make([]DNSPoint, nb)
	dh.Series = make([]DHCPPoint, nb)
	lats := make([][]uint64, nb)
	for i := range nb {
		ts := time.Unix(b.Starts[i], 0).UTC()
		d.Series[i].T, dh.Series[i].T = ts, ts
		lats[i] = make([]uint64, len(LatencyBounds)+1)
	}
	total := make([]uint64, len(LatencyBounds)+1)
	rc, qt := map[string]uint64{}, map[string]uint64{}
	doms, clis, blk := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	scopes := map[string][]ScopePoint{}
	typesBy := make([]map[string]uint64, nb)
	fwdBy := map[string][]FwdUse{}
	for _, h := range list {
		i, ok := b.index(h.Start)
		if !ok {
			continue
		}
		if rep.Since == nil {
			s := time.Unix(h.Start, 0).UTC()
			rep.Since = &s
		}
		p := &d.Series[i]
		p.Queries += h.Queries
		p.Cached += h.Sources["cache"]
		p.Stale += h.Sources["stale"]
		p.Local += h.Sources["local"]
		p.Forwarded += h.Sources["forwarder"]
		p.Blocked += h.Sources["blocked"]
		p.SafeSearch += h.Sources["safesearch"]
		d.SafeSearch += h.Sources["safesearch"]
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
		if typesBy[i] == nil {
			typesBy[i] = map[string]uint64{}
		}
		merge(typesBy[i], h.Types)
		for id, u := range h.Fwd {
			if fwdBy[id] == nil {
				fwdBy[id] = make([]FwdUse, nb)
			}
			fwdBy[id][i] = addFwd(fwdBy[id][i], u)
		}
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
		d.Stale += p.Stale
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
	// Series by type: the 6 most frequent types, the rest as OTHER.
	d.TypeNames = []string{}
	for _, c := range top(qt, 6) {
		d.TypeNames = append(d.TypeNames, c.Name)
	}
	d.TypeSeries = make([]TypePoint, nb)
	for i := range nb {
		counts := map[string]uint64{}
		for k, v := range typesBy[i] {
			if slices.Contains(d.TypeNames, k) {
				counts[k] += v
			} else {
				counts["OTHER"] += v
			}
		}
		d.TypeSeries[i] = TypePoint{T: d.Series[i].T, Counts: counts}
	}
	if len(qt) > len(d.TypeNames) {
		d.TypeNames = append(d.TypeNames, "OTHER")
	}
	d.Forwarders = []FwdReport{}
	for id, per := range fwdBy {
		fr := FwdReport{ID: id, Series: make([]FwdPoint, nb)}
		var all FwdUse
		for i, u := range per {
			all = addFwd(all, u)
			fr.Series[i] = FwdPoint{T: d.Series[i].T, UpPct: upPct(u), AvgMs: avgMs(u)}
		}
		fr.Samples, fr.UpPct, fr.AvgMs = all.N, upPct(all), avgMs(all)
		d.Forwarders = append(d.Forwarders, fr)
	}
	sort.Slice(d.Forwarders, func(i, j int) bool { return d.Forwarders[i].ID < d.Forwarders[j].ID })
	dh.Scopes = make([]ScopeHistory, 0, len(scopes))
	for id, sp := range scopes {
		dh.Scopes = append(dh.Scopes, ScopeHistory{ID: id, Series: sp})
	}
	sort.Slice(dh.Scopes, func(i, j int) bool { return dh.Scopes[i].ID < dh.Scopes[j].ID })
	return rep
}

func addFwd(a, b FwdUse) FwdUse { return FwdUse{N: a.N + b.N, Up: a.Up + b.Up, Ms: a.Ms + b.Ms} }

func pctOf(part, n int) *float64 {
	if n == 0 {
		return nil
	}
	v := float64(int(float64(part)*1000/float64(n)+0.5)) / 10
	return &v
}

func upPct(u FwdUse) *float64 { return pctOf(u.Up, u.N) }

func avgMs(u FwdUse) *float64 {
	if u.Up == 0 {
		return nil
	}
	v := round2(u.Ms / float64(u.Up))
	return &v
}

// Forwarders24h is the forwarder part of the last 24 hours (hourly
// points, oldest first), light enough for the live dashboard. The live
// samples (state now, not stored) count as one more sample of the current
// hour: the figures follow the state without waiting for the next stored
// sample (one per minute), and a new forwarder has figures at once.
func (r *Recorder) Forwarders24h(live ...FwdSample) []FwdReport {
	now := r.Now().Unix()
	end := now - now%3600 + 3600
	from := end - hours*3600
	r.mu.Lock()
	per := map[string][]FwdUse{}
	for _, h := range r.hours {
		if h == nil || h.Start < from || h.Start >= end {
			continue
		}
		i := int((h.Start - from) / 3600)
		for id, u := range h.Fwd {
			if per[id] == nil {
				per[id] = make([]FwdUse, hours)
			}
			per[id][i] = u
		}
	}
	r.mu.Unlock()
	for _, f := range live {
		if per[f.ID] == nil {
			per[f.ID] = make([]FwdUse, hours)
		}
		u := &per[f.ID][hours-1]
		u.N++
		if f.Healthy {
			u.Up++
			u.Ms += f.LatencyMs
		}
	}
	out := make([]FwdReport, 0, len(per))
	for id, list := range per {
		fr := FwdReport{ID: id, Series: make([]FwdPoint, hours)}
		var all FwdUse
		for i, u := range list {
			all = addFwd(all, u)
			fr.Series[i] = FwdPoint{T: time.Unix(from+int64(i)*3600, 0).UTC(), UpPct: upPct(u), AvgMs: avgMs(u)}
		}
		fr.Samples, fr.UpPct, fr.AvgMs = all.N, upPct(all), avgMs(all)
		out = append(out, fr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// AggregateHA builds the cluster report of one node over [from, to) from
// its own hours (same buckets as Aggregate). See AggregateHANodes.
func AggregateHA(list []Hour, from, to time.Time, bucket time.Duration) HAReport {
	return AggregateHANodes([][]Hour{list}, Uniform(from, to, bucket))[0]
}

// AggregateHANodes builds the cluster report of each node (one list of
// hours per node). The time as primary is a share of the time the cluster
// was observed (the most samples of any node in the bucket): a node that
// was down took no sample, so its share drops instead of the others'
// rising. Peer and witness shares are of the node's own samples.
func AggregateHANodes(lists [][]Hour, b Buckets) []HAReport {
	nb := len(b.Starts)
	per := make([][]HAUse, len(lists))
	ref := make([]int, nb)
	for k, list := range lists {
		per[k] = make([]HAUse, nb)
		last := make([]int64, nb) // hour of the lease snapshot kept
		for _, h := range list {
			i, ok := b.index(h.Start)
			if h.HA == nil || !ok {
				continue
			}
			u := &per[k][i]
			u.N += h.HA.N
			u.Primary += h.HA.Primary
			u.PeerUp += h.HA.PeerUp
			u.Witness += h.HA.Witness
			u.PW += h.HA.PW
			if h.Start >= last[i] {
				last[i], u.Leases, u.Total = h.Start, h.HA.Leases, h.HA.Total
			}
		}
		for i := range nb {
			ref[i] = max(ref[i], per[k][i].N)
		}
	}
	refAll := 0
	for _, r := range ref {
		refAll += r
	}
	out := make([]HAReport, len(lists))
	for k := range lists {
		rep := HAReport{Series: make([]HAPoint, nb)}
		var all HAUse
		for i, u := range per[k] {
			p := &rep.Series[i]
			p.T = time.Unix(b.Starts[i], 0).UTC()
			all.N += u.N
			all.Primary += u.Primary
			all.PeerUp += u.PeerUp
			all.PW += u.PW
			if ref[i] > 0 {
				p.PrimaryPct = pctOf(u.Primary, ref[i])
			}
			if u.N == 0 {
				continue
			}
			p.PeerUpPct, p.WitnessPct = pctOf(u.PeerUp, u.N), pctOf(u.PW, u.Primary)
			l, tot := u.Leases, u.Total
			p.Leases, p.Total = &l, &tot
		}
		rep.Samples = all.N
		rep.PrimaryPct, rep.PeerUpPct, rep.WitnessPct = pctOf(all.Primary, refAll), pctOf(all.PeerUp, all.N), pctOf(all.PW, all.Primary)
		rep.Primary, rep.PW = all.Primary, all.PW
		out[k] = rep
	}
	return out
}

// Sum adds up the hours of several nodes, hour by hour: counters and
// histograms are added, the scope usage is the highest (the leases are
// shared, each node sees them all), the cluster samples are dropped (they
// describe one node; see AggregateHA). Oldest first.
func Sum(lists ...[]Hour) []Hour {
	by := map[int64]*Hour{}
	for _, list := range lists {
		for _, h := range list {
			a := by[h.Start]
			if a == nil {
				a = newHour(h.Start)
				by[h.Start] = a
			}
			a.Queries += h.Queries
			a.Cached += h.Cached
			a.Blocked += h.Blocked
			a.Failed += h.Failed
			for _, m := range [][2]map[string]uint64{{a.Sources, h.Sources}, {a.Rcodes, h.Rcodes}, {a.Types, h.Types},
				{a.Domains, h.Domains}, {a.Clients, h.Clients}, {a.BlockedNames, h.BlockedNames}, {a.DHCP, h.DHCP}} {
				merge(m[0], m[1])
			}
			addHist(a.Latency, h.Latency)
			for id, u := range h.Scopes {
				if cur, ok := a.Scopes[id]; !ok || u.Used > cur.Used {
					a.Scopes[id] = u
				}
			}
			for id, u := range h.Fwd {
				if a.Fwd == nil {
					a.Fwd = map[string]FwdUse{}
				}
				a.Fwd[id] = addFwd(a.Fwd[id], u)
			}
		}
	}
	out := make([]Hour, 0, len(by))
	for _, h := range by {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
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
