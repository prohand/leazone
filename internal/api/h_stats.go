package api

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"time"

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

// statsRange returns the period [from, to) and its bucket size. Daily
// buckets start at midnight in the browser's time zone (utcOffset, minutes
// east of UTC).
func statsRange(now time.Time, period string, utcOffset int) (from, to time.Time, bucket time.Duration) {
	p := statsPeriods[period]
	sec := now.Unix()
	if p.bucket == time.Hour {
		end := sec - sec%3600 + 3600
		return time.Unix(end-int64(p.n)*3600, 0).UTC(), time.Unix(end, 0).UTC(), p.bucket
	}
	off := int64(utcOffset) * 60
	local := sec + off
	end := local - ((local%86400)+86400)%86400 + 86400 - off
	return time.Unix(end-int64(p.n)*86400, 0).UTC(), time.Unix(end, 0).UTC(), p.bucket
}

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
	off := 0
	if v := q.Get("utcOffset"); v != "" {
		var err error
		if off, err = strconv.Atoi(v); err != nil || off < -14*60 || off > 14*60 {
			errs["utcOffset"] = "minutes entre -840 et 840"
		}
	}
	if len(errs) > 0 {
		s.fail(w, r, errs)
		return
	}
	scope := q.Get("node")
	if scope == "" {
		scope = "all"
	}
	ctx := r.Context()
	leave, err := statsGate.enter(ctx, gateKey(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer leave()
	from, to, bucket := statsRange(time.Now(), period, off)
	// The hours of the previous period too (same length, just before): one
	// read for both, split by Aggregate.
	prevFrom := from.Add(-to.Sub(from))
	self, err := s.localStatsHours(ctx, prevFrom.Unix(), to.Unix())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names := true
	if s.qlog != nil {
		names = s.qlog.Settings().DNSQueries
	}
	out := statsResp{Node: s.cfg.NodeName, Period: period, Scope: scope, Nodes: []statsNode{},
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
			s.fail(w, r, dnsconf.Validation{"node": "nœud inconnu"})
			return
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
		for i, rep := range stats.AggregateHANodes(lists, from, to, bucket) {
			n := included[i]
			out.HA = append(out.HA, haNode{ID: n.ID, Name: n.Name, Self: n.Self, HAReport: rep})
		}
	}
	all := stats.Sum(lists...)
	out.Report = stats.Aggregate(all, from, to, bucket, 20)
	out.Previous = prevOf(stats.Aggregate(all, prevFrom, from, bucket, 1))
	leave() // a client that reads slowly does not hold the others
	if s.dhcp != nil {
		out.ClientNames = s.clientNames(ctx, out.DNS.TopClients)
		scopes, err := s.dhcp.Conf.Scopes(ctx)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		usage := s.dhcp.Engine.Usage()
		for _, sc := range scopes {
			u := usageOf(sc, usage[sc.ID])
			out.Scopes = append(out.Scopes, dashScope{ID: sc.ID, Name: sc.Name, Network: sc.Network, VLANID: sc.VLANID,
				Size: u.Size, Used: u.Used, Percent: u.Percent, AlertThreshold: u.AlertThreshold, Alert: u.Alert})
		}
	}
	writeJSON(w, http.StatusOK, out)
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
