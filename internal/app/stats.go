package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/querylog"
	"github.com/prohand/leazone/internal/stats"
)

// statsTopKept is the length of each top list saved per hour.
const statsTopKept = 100

// restoreStats loads the saved statistics of the last 24 hours.
func restoreStats(ctx context.Context, rec *stats.Recorder, qlog *querylog.Log, log *slog.Logger) {
	now := time.Now().Unix()
	rows, err := qlog.StatsHours(ctx, now-now%3600-23*3600, now+3600)
	if err != nil {
		log.Warn("statistics: cannot read the saved hours", "err", err)
		return
	}
	var list []stats.Hour
	for _, b := range rows {
		var h stats.Hour
		if json.Unmarshal(b, &h) == nil {
			list = append(list, h)
		}
	}
	rec.Restore(list)
}

// saveStats writes the current and the previous hour (the previous one may
// have changed since the last save) with the usage of the DHCP scopes.
func saveStats(ctx context.Context, rec *stats.Recorder, qlog *querylog.Log, dhcp *dhcpsrv.Engine, log *slog.Logger) {
	now := time.Now()
	if dhcp != nil {
		use := map[string]stats.ScopeUse{}
		for id, u := range dhcp.Usage() {
			use[id] = stats.ScopeUse{Size: u.Size, Used: u.Used}
		}
		rec.SetScopes(now, use)
	}
	sec := now.Unix()
	// No domain or client name on disk when the DNS query log is off.
	names := qlog.Settings().DNSQueries
	rows := map[int64][]byte{}
	for _, h := range rec.Hours(sec - sec%3600 - 3600) {
		b, err := json.Marshal(h.Trimmed(statsTopKept, names))
		if err == nil {
			rows[h.Start] = b
		}
	}
	if err := qlog.SaveStatsHours(ctx, rows); err != nil {
		log.Warn("statistics: save failed", "err", err)
	}
}

// saveStatsEvery saves the statistics every interval until ctx is done.
// The returned function stops it and saves one last time.
func saveStatsEvery(ctx context.Context, every time.Duration, rec *stats.Recorder, qlog *querylog.Log, dhcp *dhcpsrv.Engine, log *slog.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				saveStats(ctx, rec, qlog, dhcp, log)
			}
		}
	}()
	return func() {
		cancel()
		wg.Wait()
		c, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		saveStats(c, rec, qlog, dhcp, log)
	}
}
