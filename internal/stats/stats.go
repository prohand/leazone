// Package stats keeps the DNS and DHCP statistics in memory: a one-hour
// series (10-second buckets) for the dashboard and 24 hourly buckets
// (Hour) with counters by origin, response code and query type, a latency
// histogram, DHCP event counts, scope usage and the top domains, clients
// and blocked domains. Maps are bounded, so memory stays small whatever the
// traffic. The hours are saved by the caller (Hours, Restore) and turned
// into reports over longer periods by Aggregate.
package stats

import (
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bucket      = 10 * time.Second
	seriesLen   = 366 // one hour of complete 10 s buckets, the current one and a margin
	hours       = 24
	topCapacity = 2000 // entries per map per hour
)

// Query is what the DNS server reports for each answer.
type Query struct {
	Time    time.Time
	Client  string
	Name    string
	Source  string // local, cache, forwarder, blocked, safesearch, refused, error
	Failed  bool   // SERVFAIL or error
	Type    string // A, AAAA... (empty: not counted)
	Rcode   string // NOERROR, NXDOMAIN... (empty: not counted)
	Latency time.Duration
}

// smallCapacity bounds the maps of a few known keys (origins, response
// codes, query types, DHCP events, scopes) against odd input.
const smallCapacity = 64

// LatencyBounds are the upper bounds (milliseconds) of the latency
// histogram buckets; the last bucket holds everything slower.
var LatencyBounds = []float64{0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000}

// ScopeUse is the usage of a DHCP scope (last snapshot of the hour).
type ScopeUse struct {
	Size int `json:"s"`
	Used int `json:"u"`
}

// Hour is one hourly bucket, also the form saved to the database (short
// JSON names: one row per hour, kept for months).
type Hour struct {
	Start   int64  `json:"t"` // unix seconds, multiple of 3600
	Queries uint64 `json:"q"`
	Cached  uint64 `json:"c"`
	Blocked uint64 `json:"b"`
	Failed  uint64 `json:"f"`
	// Sources counts the answers by origin (local, cache, forwarder...).
	Sources map[string]uint64 `json:"src,omitempty"`
	Rcodes  map[string]uint64 `json:"rc,omitempty"`
	Types   map[string]uint64 `json:"qt,omitempty"`
	// Latency is the histogram over LatencyBounds (+1 overflow bucket).
	Latency      []uint64            `json:"lat,omitempty"`
	Domains      map[string]uint64   `json:"dom,omitempty"`
	Clients      map[string]uint64   `json:"cli,omitempty"`
	BlockedNames map[string]uint64   `json:"blk,omitempty"`
	DHCP         map[string]uint64   `json:"dhcp,omitempty"`
	Scopes       map[string]ScopeUse `json:"sc,omitempty"`
	// Fwd: health checks of each forwarder (one sample per minute), by id.
	Fwd map[string]FwdUse `json:"fw,omitempty"`
	// HA: cluster samples of this node (one per minute); nil on a single node.
	HA *HAUse `json:"ha,omitempty"`
}

// FwdUse sums the health samples of a forwarder over an hour.
type FwdUse struct {
	N  int     `json:"n"`  // samples
	Up int     `json:"up"` // healthy samples
	Ms float64 `json:"ms"` // sum of the latencies of the healthy samples
}

// HAUse sums the cluster samples of a node over an hour (one per minute);
// Leases and Total are the last snapshot of the hour.
type HAUse struct {
	N       int `json:"n"`
	Primary int `json:"p"`    // samples where this node was primary
	PeerUp  int `json:"peer"` // samples where every peer was online
	Witness int `json:"w"`    // samples where the witness was reachable
	// PW: samples where this node was primary and reached the witness (a
	// secondary does not contact a witness container: only the samples
	// taken as primary measure it).
	PW     int `json:"pw"`
	Leases int `json:"l"`  // active leases last given or renewed by this node
	Total  int `json:"lt"` // active leases in all
}

// FwdSample is one health check result of a forwarder.
type FwdSample struct {
	ID        string
	Healthy   bool
	LatencyMs float64
}

// HASample is the cluster state of this node at one moment.
type HASample struct {
	Primary, PeerUp, Witness bool
	Leases, Total            int
}

func newHour(start int64) *Hour {
	return &Hour{Start: start, Sources: map[string]uint64{}, Rcodes: map[string]uint64{}, Types: map[string]uint64{},
		Latency: make([]uint64, len(LatencyBounds)+1), Domains: map[string]uint64{}, Clients: map[string]uint64{},
		BlockedNames: map[string]uint64{}, DHCP: map[string]uint64{}, Scopes: map[string]ScopeUse{}}
}

// fill gives the nil maps of a decoded hour their empty value.
func (h *Hour) fill() {
	for _, m := range []*map[string]uint64{&h.Sources, &h.Rcodes, &h.Types, &h.Domains, &h.Clients, &h.BlockedNames, &h.DHCP} {
		if *m == nil {
			*m = map[string]uint64{}
		}
	}
	if h.Scopes == nil {
		h.Scopes = map[string]ScopeUse{}
	}
	if len(h.Latency) != len(LatencyBounds)+1 {
		h.Latency = make([]uint64, len(LatencyBounds)+1)
	}
}

// Copy returns a deep copy of the hour.
func (h *Hour) Copy() Hour {
	c := *h
	c.Sources, c.Rcodes, c.Types = maps.Clone(h.Sources), maps.Clone(h.Rcodes), maps.Clone(h.Types)
	c.Domains, c.Clients, c.BlockedNames = maps.Clone(h.Domains), maps.Clone(h.Clients), maps.Clone(h.BlockedNames)
	c.DHCP, c.Scopes, c.Latency = maps.Clone(h.DHCP), maps.Clone(h.Scopes), slices.Clone(h.Latency)
	c.Fwd = maps.Clone(h.Fwd)
	if h.HA != nil {
		ha := *h.HA
		c.HA = &ha
	}
	return c
}

// Trimmed returns the hour to save: the top lists cut to n entries, or
// left out when names is false (DNS query log turned off: no domain or
// client name is kept on disk).
func (h Hour) Trimmed(n int, names bool) Hour {
	cut := func(m map[string]uint64) map[string]uint64 {
		if !names {
			return nil
		}
		out := map[string]uint64{}
		for _, c := range top(m, n) {
			out[c.Name] = c.Count
		}
		return out
	}
	h.Domains, h.Clients, h.BlockedNames = cut(h.Domains), cut(h.Clients), cut(h.BlockedNames)
	return h
}

func latencyBucket(d time.Duration) int {
	ms := float64(d.Microseconds()) / 1000
	for i, b := range LatencyBounds {
		if ms <= b {
			return i
		}
	}
	return len(LatencyBounds)
}

type slot struct {
	start                    int64 // unix seconds of the bucket start, 0 = empty
	queries, cached, blocked uint64
}

// Recorder aggregates queries. It is safe for concurrent use.
type Recorder struct {
	mu     sync.Mutex
	series [seriesLen]slot
	hours  [hours]*Hour
	past   *past // see Summary; nil: to compute
	start  time.Time
	Now    func() time.Time
}

// past sums the hours of the last 24 before the current one. They hold
// nearly all the names and no longer change (or past is dropped), while the
// dashboard asks for a summary every 2 seconds.
type past struct {
	start           int64 // of the current hour
	sum             *Hour // counters, latency and types only
	doms, clis, blk ranked
}

// ranked is a counter map with its entries, most frequent first.
type ranked struct {
	all  map[string]uint64
	list []Count
}

func rank(m map[string]uint64) ranked { return ranked{m, top(m, len(m))} }

// top returns the n most frequent names of r and m together: those of m, and
// the first ones of r that m does not have.
func (r ranked) top(m map[string]uint64, n int) []Count {
	out := make([]Count, 0, len(m)+n)
	for k, v := range m {
		out = append(out, Count{k, v + r.all[k]})
	}
	size := len(out) + n
	for _, c := range r.list {
		if len(out) == size {
			break
		}
		if _, ok := m[c.Name]; !ok {
			out = append(out, c)
		}
	}
	return first(out, n)
}

// New returns an empty recorder.
func New() *Recorder { return &Recorder{start: time.Now(), Now: time.Now} }

// Started returns when the recorder started.
func (r *Recorder) Started() time.Time { return r.start }

// Record adds a query.
func (r *Recorder) Record(q Query) {
	sec := q.Time.Unix()
	bs := sec - sec%int64(bucket/time.Second)
	hs := sec - sec%3600
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	r.mu.Lock()
	defer r.mu.Unlock()
	// A late (older) query never overwrites a newer bucket.
	s := &r.series[(bs/10)%seriesLen]
	if s.start > bs {
		s = &slot{}
	} else if s.start != bs {
		*s = slot{start: bs}
	}
	s.queries++
	h := r.hourAt(hs)
	if h == nil {
		return
	}
	h.Queries++
	switch q.Source {
	case "cache":
		s.cached++
		h.Cached++
	case "blocked":
		s.blocked++
		h.Blocked++
		bump(h.BlockedNames, name, topCapacity)
	}
	if q.Failed {
		h.Failed++
	}
	if q.Source != "" {
		bump(h.Sources, q.Source, smallCapacity)
	}
	if q.Rcode != "" {
		bump(h.Rcodes, q.Rcode, smallCapacity)
	}
	if q.Type != "" {
		bump(h.Types, q.Type, smallCapacity)
	}
	h.Latency[latencyBucket(q.Latency)]++
	if name != "" {
		bump(h.Domains, name, topCapacity)
	}
	if q.Client != "" {
		bump(h.Clients, q.Client, topCapacity)
	}
}

// hourAt returns the bucket of the hour starting at hs, created when
// needed; nil for an hour older than the one in its slot (r.mu held).
func (r *Recorder) hourAt(hs int64) *Hour {
	if r.past != nil && hs != r.past.start {
		r.past = nil
	}
	i := (hs / 3600) % hours
	h := r.hours[i]
	if h != nil && h.Start > hs {
		return nil
	}
	if h == nil || h.Start != hs {
		h = newHour(hs)
		r.hours[i] = h
	}
	return h
}

// RecordDHCP counts a DHCP event (offer, ack, nak, release, decline,
// expire, ignored).
func (r *Recorder) RecordDHCP(t time.Time, kind string) {
	sec := t.Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.hourAt(sec - sec%3600); h != nil {
		bump(h.DHCP, kind, smallCapacity)
	}
}

// SetScopes records the usage of the DHCP scopes in the current hour (the
// last snapshot of an hour is kept).
func (r *Recorder) SetScopes(t time.Time, use map[string]ScopeUse) {
	sec := t.Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hourAt(sec - sec%3600)
	if h == nil {
		return
	}
	h.Scopes = map[string]ScopeUse{}
	for id, u := range use {
		if len(h.Scopes) >= smallCapacity*16 {
			break
		}
		h.Scopes[id] = u
	}
}

// SampleForwarders adds one health sample of each forwarder to the current hour.
func (r *Recorder) SampleForwarders(t time.Time, list []FwdSample) {
	sec := t.Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hourAt(sec - sec%3600)
	if h == nil {
		return
	}
	if h.Fwd == nil {
		h.Fwd = map[string]FwdUse{}
	}
	for _, f := range list {
		u, ok := h.Fwd[f.ID]
		if !ok && len(h.Fwd) >= smallCapacity {
			continue
		}
		u.N++
		if f.Healthy {
			u.Up++
			u.Ms += f.LatencyMs
		}
		h.Fwd[f.ID] = u
	}
}

// SampleHA adds one cluster sample of this node to the current hour.
func (r *Recorder) SampleHA(t time.Time, s HASample) {
	sec := t.Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hourAt(sec - sec%3600)
	if h == nil {
		return
	}
	if h.HA == nil {
		h.HA = &HAUse{}
	}
	h.HA.N++
	if s.Primary {
		h.HA.Primary++
	}
	if s.PeerUp {
		h.HA.PeerUp++
	}
	if s.Witness {
		h.HA.Witness++
		if s.Primary {
			h.HA.PW++
		}
	}
	h.HA.Leases, h.HA.Total = s.Leases, s.Total
}

// Hours returns a copy of the hourly buckets that start at or after since
// (unix seconds), oldest first.
func (r *Recorder) Hours(since int64) []Hour {
	var out []Hour
	for i := range r.hours {
		// One at a time: every DNS answer waits for this lock (Record).
		r.mu.Lock()
		if h := r.hours[i]; h != nil && h.Start >= since {
			out = append(out, h.Copy())
		}
		r.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// ForgetNames empties the top lists (domains, clients, blocked domains) of
// every hour, counters kept: used when the logs are purged.
func (r *Recorder) ForgetNames() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.past = nil
	for _, h := range r.hours {
		if h != nil {
			h.Domains, h.Clients, h.BlockedNames = map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
		}
	}
}

// Restore puts saved hours back (after a restart): the hours of the last
// 24 hours, when their slot is empty or holds an older hour.
func (r *Recorder) Restore(list []Hour) {
	now := r.Now().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.past = nil
	for _, h := range list {
		if h.Start%3600 != 0 || now-h.Start >= hours*3600 || h.Start > now {
			continue
		}
		i := (h.Start / 3600) % hours
		if cur := r.hours[i]; cur != nil && cur.Start >= h.Start {
			continue
		}
		c := h.Copy()
		c.fill()
		r.hours[i] = &c
	}
}

// bump increments a bounded counter map. When it is full, prune drops at
// least half of the entries, so the O(n) pass runs at most once every n/2
// new keys: O(1) amortized per call, whatever the traffic.
func bump(m map[string]uint64, k string, capacity int) {
	if _, ok := m[k]; !ok && len(m) >= capacity {
		prune(m)
	}
	m[k]++
}

// prunes counts prune passes (tests).
var prunes atomic.Int64

// prune drops the entries counted at most the median count (at least half
// of them): rare names go, the frequent ones (the top lists) stay.
func prune(m map[string]uint64) {
	prunes.Add(1)
	counts := make([]uint64, 0, len(m))
	for _, v := range m {
		counts = append(counts, v)
	}
	med := nth(counts, len(counts)/2)
	for k, v := range m {
		if v <= med {
			delete(m, k)
		}
	}
}

// nth returns the k-th smallest value of a (reordered), in linear
// expected time (quickselect).
func nth(a []uint64, k int) uint64 {
	lo, hi := 0, len(a)-1
	for lo < hi {
		p := a[lo+(hi-lo)/2]
		i, j := lo, hi
		for i <= j {
			for a[i] < p {
				i++
			}
			for a[j] > p {
				j--
			}
			if i <= j {
				a[i], a[j] = a[j], a[i]
				i++
				j--
			}
		}
		switch {
		case k <= j:
			hi = j
		case k >= i:
			lo = i
		default:
			return a[k]
		}
	}
	return a[k]
}

// Point is one minute of the series.
type Point struct {
	T       time.Time `json:"t"`
	Queries uint64    `json:"queries"`
	Cached  uint64    `json:"cached"`
	Blocked uint64    `json:"blocked"`
}

// Count is a top list entry.
type Count struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// Summary is the DNS part of the dashboard.
type Summary struct {
	QPS          float64 `json:"qps"`
	Queries24h   uint64  `json:"queries24h"`
	CacheHitRate float64 `json:"cacheHitRate"`
	Blocked24h   uint64  `json:"blocked24h"`
	Failed24h    uint64  `json:"failed24h"`
	Series       []Point `json:"series"`
	TopDomains   []Count `json:"topDomains"`
	TopClients   []Count `json:"topClients"`
	TopBlocked   []Count `json:"topBlocked"`
	// NXDomain24h counts the NXDOMAIN answers; LatencyP50Ms and
	// LatencyP95Ms are estimated from the histogram (24 h).
	NXDomain24h uint64 `json:"nxdomain24h"`
	// Types24h counts the queries by type (most frequent first).
	Types24h     []Count `json:"types24h"`
	LatencyP50Ms float64 `json:"latencyP50Ms"`
	LatencyP95Ms float64 `json:"latencyP95Ms"`
}

// Summary computes the dashboard numbers (n entries per top list).
func (r *Recorder) Summary(n int) Summary {
	now := r.Now().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := Summary{Series: make([]Point, 0, 60)}
	// Series: 60 points of 60 s each, the last one ending where the current
	// (incomplete) 10 s bucket starts. An incomplete minute would show as a
	// drop at the end of the chart; this way the chart moves every 10 s and
	// each point is a full minute.
	curBucket := now - now%10
	from := curBucket - 3600
	for i := 0; i < 60; i++ {
		out.Series = append(out.Series, Point{T: time.Unix(from+int64(i)*60, 0).UTC()})
	}
	// Queries per second over the last ~minute: the current bucket and the
	// five before it, divided by the time they really cover.
	qpsFrom := curBucket - 50
	var lastMin, hourQ, hourC uint64
	for _, s := range r.series {
		if s.start == 0 {
			continue
		}
		if s.start >= from && s.start < curBucket {
			p := &out.Series[(s.start-from)/60]
			p.Queries += s.queries
			p.Cached += s.cached
			p.Blocked += s.blocked
		}
		if now-s.start >= 3600 {
			continue
		}
		if s.start >= qpsFrom {
			lastMin += s.queries
		}
		hourQ += s.queries
		hourC += s.cached
	}
	out.QPS = float64(int(float64(lastMin)/float64(max(now-qpsFrom, 1))*10+0.5)) / 10
	if hourQ > 0 {
		out.CacheHitRate = float64(int(float64(hourC)/float64(hourQ)*1000+0.5)) / 10
	}
	curHour := now - now%3600
	if r.past == nil || r.past.start != curHour {
		sum := newHour(curHour)
		r.addHours(sum, now-24*3600+1, curHour)
		r.past = &past{start: curHour, sum: sum, doms: rank(sum.Domains), clis: rank(sum.Clients), blk: rank(sum.BlockedNames)}
	}
	p, cur := r.past, newHour(curHour)
	r.addHours(cur, curHour, math.MaxInt64)
	out.Queries24h = p.sum.Queries + cur.Queries
	out.Blocked24h = p.sum.Blocked + cur.Blocked
	out.Failed24h = p.sum.Failed + cur.Failed
	out.NXDomain24h = p.sum.Rcodes["NXDOMAIN"] + cur.Rcodes["NXDOMAIN"]
	addHist(cur.Latency, p.sum.Latency)
	merge(cur.Types, p.sum.Types)
	out.LatencyP50Ms, out.LatencyP95Ms = Percentile(cur.Latency, 0.5), Percentile(cur.Latency, 0.95)
	out.Types24h = top(cur.Types, 12)
	out.TopDomains, out.TopClients, out.TopBlocked = p.doms.top(cur.Domains, n), p.clis.top(cur.Clients, n), p.blk.top(cur.BlockedNames, n)
	return out
}

// addHours adds to dst what Summary shows of the hours that start in
// [from, to) (r.mu held).
func (r *Recorder) addHours(dst *Hour, from, to int64) {
	for _, h := range r.hours {
		if h == nil || h.Start < from || h.Start >= to {
			continue
		}
		dst.Queries += h.Queries
		dst.Blocked += h.Blocked
		dst.Failed += h.Failed
		addHist(dst.Latency, h.Latency)
		merge(dst.Rcodes, h.Rcodes)
		merge(dst.Types, h.Types)
		merge(dst.Domains, h.Domains)
		merge(dst.Clients, h.Clients)
		merge(dst.BlockedNames, h.BlockedNames)
	}
}

func merge(dst, src map[string]uint64) {
	for k, v := range src {
		dst[k] += v
	}
}

func top(m map[string]uint64, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	return first(out, n)
}

// first sorts out, most frequent first, and cuts it to n entries.
func first(out []Count, n int) []Count {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
