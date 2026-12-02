package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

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
	// RetentionDays is how long the hourly statistics are kept.
	RetentionDays int `json:"retentionDays"`
	// Names is false when the DNS query log is off: no domain or client
	// name is kept beyond the last 24 hours (memory).
	Names bool `json:"names"`
	// ClientNames maps the top clients to the host name of their active
	// DHCP lease.
	ClientNames map[string]string `json:"clientNames"`
	// Scopes are the DHCP scopes now (names, current usage); their history
	// is in dhcp.scopes, by id.
	Scopes []dashScope `json:"scopes"`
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
	ctx := r.Context()
	from, to, bucket := statsRange(time.Now(), period, off)
	var saved []stats.Hour
	names := true
	if s.qlog != nil {
		rows, err := s.qlog.StatsHours(ctx, from.Unix(), to.Unix())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, b := range rows {
			var h stats.Hour
			if json.Unmarshal(b, &h) == nil {
				saved = append(saved, h)
			}
		}
		names = s.qlog.Settings().DNSQueries
	}
	var mem []stats.Hour
	if s.stats != nil {
		mem = s.stats.Hours(from.Unix())
	}
	out := statsResp{Report: stats.Aggregate(stats.Merge(saved, mem), from, to, bucket, 20), Node: s.cfg.NodeName, Period: period,
		RetentionDays: int(querylog.StatsRetention / (24 * time.Hour)), Names: names, ClientNames: map[string]string{}, Scopes: []dashScope{}}
	if s.dhcp != nil {
		out.ClientNames = s.leaseNames(out.DNS.TopClients)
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
