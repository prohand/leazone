package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/querylog"
	"github.com/prohand/leazone/internal/stats"
)

// statsPeriods: number of buckets and bucket size of each period.
var statsPeriods = map[string]struct {
	n      int
	bucket time.Duration
}{
	"24h": {24, time.Hour},
	"7d":  {7 * 24, time.Hour},
	"30d": {30, 24 * time.Hour},
	"90d": {90, 24 * time.Hour},
}

type statsResp struct {
	stats.Report
	Node   string `json:"node"`
	Period string `json:"period"`
	// Scope is "all" (every node of the cluster), "self" or a node id.
	Scope string `json:"scope"`
	// Cluster: this node is in a cluster (the node choice applies).
	Cluster bool `json:"cluster"`
	// Nodes lists the nodes of the cluster and whether their statistics
	// are in the report.
	Nodes []statsNode `json:"nodes"`
	// RetentionDays is how long the hourly statistics are kept.
	RetentionDays int `json:"retentionDays"`
	// Names is false when the DNS query log is off: no domain or client
	// name is kept beyond the last 24 hours (memory).
	Names bool `json:"names"`
	// ClientNames maps the top clients to the name given to the device, else
	// to the host name of their active DHCP lease.
	ClientNames map[string]string `json:"clientNames"`
	// Scopes are the DHCP scopes now (names, current usage); their history
	// is in dhcp.scopes, by id.
	Scopes []dashScope `json:"scopes"`
	// HA: cluster samples of each included node; Failovers: the changes of
	// primary in the period (newest first).
	HA        []haNode           `json:"ha"`
	Failovers []proto.EpochStart `json:"failovers"`
	// Previous: totals of the period of the same length just before, for
	// the comparison (since is nil when there is no data then).
	Previous statsPrev `json:"previous"`
}

type statsPrev struct {
	From  time.Time        `json:"from"`
	To    time.Time        `json:"to"`
	Since *time.Time       `json:"since"`
	DNS   statsPrevDNS     `json:"dns"`
	DHCP  stats.DHCPCounts `json:"dhcp"`
}

type statsPrevDNS struct {
	Queries      uint64  `json:"queries"`
	Cached       uint64  `json:"cached"`
	Blocked      uint64  `json:"blocked"`
	Failed       uint64  `json:"failed"`
	NXDomain     uint64  `json:"nxdomain"`
	PeakQPS      float64 `json:"peakQps"`
	LatencyP50Ms float64 `json:"latencyP50Ms"`
	LatencyP95Ms float64 `json:"latencyP95Ms"`
}

func prevOf(r stats.Report) statsPrev {
	d := r.DNS
	return statsPrev{From: r.From, To: r.To, Since: r.Since, DHCP: r.DHCP.Totals, DNS: statsPrevDNS{Queries: d.Queries,
		Cached: d.Cached, Blocked: d.Blocked, Failed: d.Failed, NXDomain: d.NXDomain, PeakQPS: d.PeakQPS,
		LatencyP50Ms: d.LatencyP50Ms, LatencyP95Ms: d.LatencyP95Ms}}
}

type statsNode struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Self     bool   `json:"self"`
	Included bool   `json:"included"`
	Error    string `json:"error,omitempty"`
}

type haNode struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Self bool   `json:"self"`
	stats.HAReport
}

// statsBuckets returns the buckets of a period that ends now. Daily buckets
// start at midnight in loc: one lasts 23 or 25 hours when the clock changes.
func statsBuckets(now time.Time, period string, loc *time.Location) stats.Buckets {
	p := statsPeriods[period]
	if p.bucket == time.Hour {
		end := now.Truncate(time.Hour).Add(time.Hour)
		return stats.Uniform(end.Add(-time.Duration(p.n)*time.Hour), end, p.bucket)
	}
	y, m, d := now.In(loc).Date()
	b := stats.Buckets{End: dayStart(y, m, d+1, loc).Unix(), Size: int64(p.bucket / time.Second)}
	for i := range p.n {
		b.Starts = append(b.Starts, dayStart(y, m, d+1-p.n+i, loc).Unix())
	}
	return b
}

// dayStart returns the first instant of a day in loc. It is not always
// midnight, which some time zones skip or have twice when the clock changes:
// time.Date may then give an instant of the day before, or the second one.
func dayStart(y int, m time.Month, d int, loc *time.Location) time.Time {
	want := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	before := func(t time.Time) bool {
		y, m, d := t.In(loc).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Before(want)
	}
	const step = 15 * time.Minute // every offset in use is a multiple of it
	t := time.Date(y, m, d, 0, 0, 0, 0, loc)
	for i := 0; i < 100 && before(t); i++ {
		t = t.Add(step)
	}
	for i := 0; i < 100 && !before(t.Add(-step)); i++ {
		t = t.Add(-step)
	}
	return t
}

// statsZone reads the time zone of the daily buckets: timeZone (its name, as
// browsers give it), else utcOffset, minutes east of UTC now. The offset also
// serves for a name unknown here: a browser may know newer ones.
func statsZone(q url.Values, errs dnsconf.Validation) *time.Location {
	loc := time.UTC
	offset := q.Get("utcOffset")
	if offset != "" {
		off, err := strconv.Atoi(offset)
		if err != nil || off < -14*60 || off > 14*60 {
			errs["utcOffset"] = "minutes entre -840 et 840"
			return loc
		}
		loc = time.FixedZone(fmt.Sprintf("UTC%+d", off), off*60)
	}
	name := q.Get("timeZone")
	if name == "" {
		return loc
	}
	if zoneName.MatchString(name) && name != "Local" { // "Local": the zone of the server
		if l, err := time.LoadLocation(name); err == nil {
			return l
		}
	}
	if offset == "" || !zoneName.MatchString(name) {
		errs["timeZone"] = "fuseau horaire inconnu (ex : Europe/Paris)"
	}
	return loc
}

var zoneName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,31}(/[A-Za-z0-9_+-]{1,31}){0,2}$`)

func (s *Server) getStats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	period := q.Get("period")
	if period == "" {
		period = "24h"
	}
	errs := dnsconf.Validation{}
	if _, ok := statsPeriods[period]; !ok {
		errs["period"] = "24h, 7d, 30d ou 90d"
	}
	loc := statsZone(q, errs)
	if len(errs) > 0 {
		s.fail(w, r, errs)
		return
	}
	scope := q.Get("node")
	if scope == "" {
		scope = "all"
	}
	if statsPeriods[period].bucket == time.Hour {
		loc = time.UTC // no effect on hourly buckets
	}
	out, err := s.sharedStats(r, period, loc, scope)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

const (
	// statsMaxAge is how long a report serves the same request again, and
	// statsKept the number of reports kept meanwhile.
	statsMaxAge = 5 * time.Second
	statsKept   = 32
	// statsTimeout ends a build, which goes on without the one who asked.
	statsTimeout = 2 * time.Minute
)

// sharedReports keeps the last reports. They hold nothing that depends on
// the caller: every role that reads the statistics sees the same ones.
type sharedReports struct {
	flight singleflight.Group
	mu     sync.Mutex
	gen    int // changes with forget: a build in progress is not kept
	m      map[string]keptReport
}

type keptReport struct {
	at  time.Time // start of the build
	out *statsResp
}

func (c *sharedReports) get(key string) *statsResp {
	c.mu.Lock()
	defer c.mu.Unlock()
	if k, ok := c.m[key]; ok && time.Since(k.at) < statsMaxAge {
		return k.out
	}
	return nil
}

func (c *sharedReports) put(gen int, key string, at time.Time, out *statsResp) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return
	}
	for k, v := range c.m {
		if time.Since(v.at) >= statsMaxAge {
			delete(c.m, k)
		}
	}
	if c.m == nil {
		c.m = map[string]keptReport{}
	}
	if len(c.m) < statsKept {
		c.m[key] = keptReport{at, out}
	}
}

// forget drops the reports (the statistics were erased).
func (c *sharedReports) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.m = nil
}

// sharedStats returns the report asked, built once for all those who ask for
// the same one at the same time or just after.
func (s *Server) sharedStats(r *http.Request, period string, loc *time.Location, scope string) (*statsResp, error) {
	c := &s.reports
	c.mu.Lock()
	gen := c.gen
	c.mu.Unlock()
	names := s.qlog == nil || s.qlog.Settings().DNSQueries
	key := fmt.Sprintf("%d|%t|%s|%s|%s", gen, names, period, loc, scope)
	if out := c.get(key); out != nil {
		return out, nil
	}
	ctx := r.Context()
	leave, err := statsGate.enter(ctx, gateKey(r))
	if err != nil {
		return nil, err
	}
	defer leave()
	done := c.flight.DoChan(key, func() (any, error) {
		if out := c.get(key); out != nil {
			return out, nil
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statsTimeout)
		defer cancel()
		leave, err := statsBuilds.enter(ctx, "")
		if err != nil {
			return nil, err
		}
		defer leave()
		at := time.Now()
		out, err := s.buildStats(ctx, period, loc, scope)
		if err != nil {
			return nil, err
		}
		c.put(gen, key, at, out)
		return out, nil
	})
	select {
	case res := <-done:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*statsResp), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) buildStats(ctx context.Context, period string, loc *time.Location, scope string) (*statsResp, error) {
	buckets := statsBuckets(time.Now(), period, loc)
	from, to := buckets.From(), buckets.To()
	// The hours of the previous period too (same length, just before): one
	// read for both, split by Aggregate.
	prevFrom := from.Add(-to.Sub(from))
	self, err := s.localStatsHours(ctx, prevFrom.Unix(), to.Unix())
	if err != nil {
		return nil, err
	}
	names := true
	if s.qlog != nil {
		names = s.qlog.Settings().DNSQueries
	}
	out := &statsResp{Node: s.cfg.NodeName, Period: period, Scope: scope, Nodes: []statsNode{},
		RetentionDays: int(querylog.StatsRetention / (24 * time.Hour)), Names: names, ClientNames: map[string]string{},
		Scopes: []dashScope{}, HA: []haNode{}, Failovers: []proto.EpochStart{}}
	selfNode := statsNode{Name: s.cfg.NodeName, Self: true}
	type part struct {
		node  statsNode
		hours []stats.Hour
	}
	var parts []part
	if s.cluster == nil {
		out.Scope = "self"
		parts = []part{{selfNode, self}}
	} else {
		out.Cluster = true
		v := s.cluster.Status(ctx)
		for _, n := range v.Nodes {
			if n.Self {
				selfNode.ID, selfNode.Name = n.ID, n.Name
			}
		}
		for _, e := range v.History {
			if !e.At.Before(from) && e.At.Before(to) {
				out.Failovers = append(out.Failovers, e)
			}
		}
		sort.Slice(out.Failovers, func(i, j int) bool { return out.Failovers[i].At.After(out.Failovers[j].At) })
		if scope == "all" || scope == "self" || scope == selfNode.ID {
			parts = append(parts, part{selfNode, self})
		}
		known := scope == "all" || scope == "self" || scope == selfNode.ID
		var peers []cluster.PeerHours
		if scope != "self" && scope != selfNode.ID {
			peers = s.cluster.PeerStats(ctx, prevFrom.Unix(), to.Unix())
		}
		for _, p := range peers {
			if scope != "all" && scope != p.ID {
				continue
			}
			known = true
			n := statsNode{ID: p.ID, Name: p.Name, Error: p.Err}
			if p.Err == "" {
				parts = append(parts, part{n, p.Hours})
			} else {
				parts = append(parts, part{n, nil})
			}
		}
		if !known {
			return nil, dnsconf.Validation{"node": "nœud inconnu"}
		}
	}
	var lists [][]stats.Hour
	var included []statsNode
	for i := range parts {
		p := &parts[i]
		p.node.Included = p.node.Error == ""
		out.Nodes = append(out.Nodes, p.node)
		if p.node.Included {
			lists = append(lists, p.hours)
			included = append(included, p.node)
		}
	}
	if out.Cluster {
		for i, rep := range stats.AggregateHANodes(lists, buckets) {
			n := included[i]
			out.HA = append(out.HA, haNode{ID: n.ID, Name: n.Name, Self: n.Self, HAReport: rep})
		}
	}
	all := stats.Sum(lists...)
	out.Report = stats.AggregateIn(all, buckets, 20)
	out.Previous = prevOf(stats.Aggregate(all, prevFrom, from, time.Duration(buckets.Size)*time.Second, 1))
	if s.dhcp != nil {
		out.ClientNames = s.clientNames(ctx, out.DNS.TopClients)
		scopes, err := s.dhcp.Conf.Scopes(ctx)
		if err != nil {
			return nil, err
		}
		usage := s.dhcp.Engine.Usage()
		for _, sc := range scopes {
			u := usageOf(sc, usage[sc.ID])
			out.Scopes = append(out.Scopes, dashScope{ID: sc.ID, Name: sc.Name, Network: sc.Network, VLANID: sc.VLANID,
				Size: u.Size, Used: u.Used, Percent: u.Percent, AlertThreshold: u.AlertThreshold, Alert: u.Alert})
		}
	}
	return out, nil
}

// localStatsHours returns the hours of this node in [from, to).
func (s *Server) localStatsHours(ctx context.Context, from, to int64) ([]stats.Hour, error) {
	var rows [][]byte
	if s.qlog != nil {
		var err error
		if rows, err = s.qlog.StatsHours(ctx, from, to); err != nil {
			return nil, err
		}
	}
	return stats.Local(rows, s.stats, from, to), nil
}
