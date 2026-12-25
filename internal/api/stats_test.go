package api

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/stats"
)

func TestStatsEndpoint(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	if _, err := h.auth.CreateUser(t.Context(), "lecteur", auth.RoleReadonly, adminPass); err != nil {
		t.Fatal(err)
	}
	ro := h.client()
	ro.login("lecteur", adminPass)

	now := time.Now()
	// In memory: this hour.
	for i := 0; i < 10; i++ {
		h.stats.Record(stats.Query{Time: now, Client: "192.168.20.5", Name: "www.example.com.", Source: "cache", Type: "A", Rcode: "NOERROR", Latency: time.Millisecond})
	}
	h.stats.Record(stats.Query{Time: now, Client: "192.168.20.6", Name: "nope.lan.", Source: "local", Type: "AAAA", Rcode: "NXDOMAIN"})
	h.stats.RecordDHCP(now, "ack")
	h.stats.SampleForwarders(now, []stats.FwdSample{{ID: "fw1", Healthy: true, LatencyMs: 12}})
	// Saved: three days ago (not in memory).
	old := now.Add(-72 * time.Hour).Unix()
	old -= old % 3600
	b, _ := json.Marshal(stats.Hour{Start: old, Queries: 500, Sources: map[string]uint64{"forwarder": 500}, Domains: map[string]uint64{"old.example": 500}})
	// Saved: 33 days ago, only in the period before "30 days" (comparison).
	older := now.Add(-33 * 24 * time.Hour).Unix()
	older -= older % 3600
	b2, _ := json.Marshal(stats.Hour{Start: older, Queries: 200, Sources: map[string]uint64{"blocked": 200}})
	if err := h.qlog.SaveStatsHours(context.Background(), map[int64][]byte{old: b, older: b2}); err != nil {
		t.Fatal(err)
	}

	type resp struct {
		Period        string
		Scope         string
		Cluster       bool
		Nodes         []struct{ Self, Included bool }
		HA            []any
		BucketSeconds int
		RetentionDays int
		Names         bool
		DNS           struct {
			Queries, Cached, Local, Forwarded, NXDomain uint64
			Series                                      []struct{ Queries uint64 }
			Types                                       []struct{ Name string }
			TopDomains                                  []struct{ Name string }
			TypeNames                                   []string
			TypeSeries                                  []struct{ Counts map[string]uint64 }
			Forwarders                                  []struct {
				ID    string
				AvgMs *float64
			}
		}
		DHCP     struct{ Totals struct{ Ack uint64 } }
		Previous struct {
			From, To time.Time
			Since    *time.Time
			DNS      struct{ Queries, Blocked uint64 }
		}
	}
	var r24 resp
	if s := ro.do("GET", "/api/v1/stats", nil, &r24); s != 200 {
		t.Fatalf("stats: %d", s)
	}
	if r24.Period != "24h" || r24.BucketSeconds != 3600 || len(r24.DNS.Series) != 24 || r24.RetentionDays != 90 || !r24.Names {
		t.Fatalf("24h: %+v", r24)
	}
	if r24.Scope != "self" || r24.Cluster || len(r24.Nodes) != 1 || !r24.Nodes[0].Self || !r24.Nodes[0].Included || len(r24.HA) != 0 {
		t.Fatalf("single node: %+v", r24)
	}
	if len(r24.DNS.TypeNames) != 2 || r24.DNS.TypeSeries[23].Counts["AAAA"] != 1 || len(r24.DNS.Forwarders) != 1 || *r24.DNS.Forwarders[0].AvgMs != 12 {
		t.Fatalf("types / forwarders: %+v", r24.DNS)
	}
	if r24.DNS.Queries != 11 || r24.DNS.Cached != 10 || r24.DNS.NXDomain != 1 || r24.DNS.Forwarded != 0 || r24.DHCP.Totals.Ack != 1 {
		t.Fatalf("24h totals: %+v", r24.DNS)
	}
	if r24.Previous.Since != nil || r24.Previous.DNS.Queries != 0 || !r24.Previous.To.Equal(r24.Previous.From.Add(24*time.Hour)) {
		t.Fatalf("24h previous: %+v", r24.Previous)
	}
	var r7 resp
	if s := c.do("GET", "/api/v1/stats?period=7d&utcOffset=60", nil, &r7); s != 200 {
		t.Fatalf("stats 7d: %d", s)
	}
	if len(r7.DNS.Series) != 168 || r7.DNS.Queries != 511 || r7.DNS.Forwarded != 500 || r7.DNS.TopDomains[0].Name != "old.example" {
		t.Fatalf("7d: %+v", r7.DNS)
	}
	var r30 resp
	if s := c.do("GET", "/api/v1/stats?period=30d&utcOffset=60", nil, &r30); s != 200 || r30.BucketSeconds != 86400 || len(r30.DNS.Series) != 30 || r30.DNS.Queries != 511 {
		t.Fatalf("30d: %d %+v", s, r30)
	}
	if r30.Previous.Since == nil || r30.Previous.DNS.Queries != 200 || r30.Previous.DNS.Blocked != 200 {
		t.Fatalf("30d previous: %+v", r30.Previous)
	}
	for _, q := range []string{"period=1y", "utcOffset=abc", "utcOffset=9999"} {
		if s := c.do("GET", "/api/v1/stats?"+q, nil, nil); s != 400 && s != 422 {
			t.Fatalf("%s: %d", q, s)
		}
	}
}

func TestStatsRange(t *testing.T) {
	now := time.Date(2026, 11, 26, 23, 30, 0, 0, time.UTC)
	limits := func(period string, minutes int) (from, to time.Time, b time.Duration) {
		x := statsBuckets(now, period, time.FixedZone("", minutes*60))
		return x.From(), x.To(), time.Duration(x.Size) * time.Second
	}
	from, to, b := limits("24h", 0)
	if b != time.Hour || !to.Equal(time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)) || to.Sub(from) != 24*time.Hour {
		t.Fatalf("24h: %v %v", from, to)
	}
	// 23:30 UTC is 00:30 the next day at UTC+1: the last day bucket is the
	// 27th, starting at 23:00 UTC.
	from, to, b = limits("30d", 60)
	if b != 24*time.Hour || !to.Equal(time.Date(2026, 11, 27, 23, 0, 0, 0, time.UTC)) || to.Sub(from) != 30*24*time.Hour {
		t.Fatalf("30d: %v %v", from, to)
	}
	// West of UTC.
	_, to, _ = limits("90d", -300)
	if !to.Equal(time.Date(2026, 11, 27, 5, 0, 0, 0, time.UTC)) {
		t.Fatalf("90d west: %v", to)
	}
}

// Each daily bucket starts with its day, also on the other side of a change of
// the clock, and in the zones that change it at midnight.
func TestStatsDaysAcrossClockChange(t *testing.T) {
	for _, c := range []struct {
		zone  string
		now   time.Time
		short string // day of another length
		hours int
	}{
		{"Europe/Paris", time.Date(2026, 4, 5, 10, 0, 0, 0, time.UTC), "2026-03-29", 23},
		{"Europe/Paris", time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC), "2026-10-25", 25},
		{"America/Santiago", time.Date(2025, 9, 20, 10, 0, 0, 0, time.UTC), "2025-09-07", 23}, // no midnight that day
		{"America/Santiago", time.Date(2025, 4, 20, 10, 0, 0, 0, time.UTC), "2025-04-05", 25},
		{"America/Havana", time.Date(2025, 11, 20, 10, 0, 0, 0, time.UTC), "2025-11-02", 25}, // midnight twice
		{"Asia/Kolkata", time.Date(2026, 4, 5, 20, 0, 0, 0, time.UTC), "", 0},
	} {
		loc, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Fatal(err)
		}
		b := statsBuckets(c.now, "30d", loc)
		if len(b.Starts) != 30 || b.Size != 86400 || c.now.Unix() < b.Starts[29] || c.now.Unix() >= b.End {
			t.Fatalf("%s: %+v", c.zone, b)
		}
		today := c.now.In(loc)
		for i, s := range b.Starts {
			start, end := time.Unix(s, 0).In(loc), b.End
			if i < 29 {
				end = b.Starts[i+1]
			}
			day := start.Format(time.DateOnly)
			if want := today.AddDate(0, 0, i-29).Format(time.DateOnly); day != want {
				t.Errorf("%s: bucket %d starts on %s, want %s", c.zone, i, start, want)
			}
			if prev := start.Add(-time.Second).Format(time.DateOnly); prev == day {
				t.Errorf("%s: %s is not the start of the day", c.zone, start)
			}
			want := 24
			if day == c.short {
				want = c.hours
			}
			if got := int(end-s) / 3600; got != want {
				t.Errorf("%s: %s lasts %d h, want %d", c.zone, day, got, want)
			}
		}
	}
}

func TestStatsZone(t *testing.T) {
	for in, want := range map[string]string{
		"": "UTC", "utcOffset=60": "UTC+60", "timeZone=Europe/Paris": "Europe/Paris", "timeZone=Europe/Paris&utcOffset=120": "Europe/Paris",
		"timeZone=Mars/Base&utcOffset=60": "UTC+60", // a name newer than the ones known here
		"timeZone=Mars/Base":              "!", "timeZone=Local": "!", "timeZone=../etc/passwd&utcOffset=60": "!",
		"timeZone=/etc/localtime": "!", "timeZone=Europe/Paris&utcOffset=9999": "!", "utcOffset=abc": "!",
	} {
		q, err := url.ParseQuery(in)
		if err != nil {
			t.Fatal(err)
		}
		errs := dnsconf.Validation{}
		got := statsZone(q, errs).String()
		if len(errs) > 0 {
			got = "!"
		}
		if got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

// Two builds at most run at once, all users together; the same report serves
// those who ask for it at the same time and just after, until a purge.
func TestStatsShared(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	if _, err := h.auth.CreateUser(t.Context(), "lecteur", auth.RoleReadonly, adminPass); err != nil {
		t.Fatal(err)
	}
	ro := h.client()
	ro.login("lecteur", adminPass)
	h.stats.Record(stats.Query{Time: time.Now(), Client: "192.168.20.5", Name: "a.example.", Source: "cache"})

	var leave []func()
	for range 2 {
		l, err := statsBuilds.enter(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		leave = append(leave, l)
	}
	type resp struct{ DNS struct{ Queries uint64 } }
	got := make(chan uint64, 2)
	for _, cl := range []*testClient{c, ro} {
		go func() {
			var r resp
			if s := cl.do("GET", "/api/v1/stats", nil, &r); s != 200 {
				t.Errorf("stats: %d", s)
			}
			got <- r.DNS.Queries
		}()
	}
	select {
	case <-got:
		t.Error("a third build runs at the same time")
	case <-time.After(150 * time.Millisecond):
	}
	h.stats.Record(stats.Query{Time: time.Now(), Client: "192.168.20.5", Name: "a.example.", Source: "cache"})
	for _, l := range leave {
		l()
	}
	if a, b := <-got, <-got; a != 2 || b != 2 {
		t.Fatalf("got %d and %d queries", a, b)
	}
	count := func(q string) uint64 {
		t.Helper()
		var r resp
		if s := ro.do("GET", "/api/v1/stats"+q, nil, &r); s != 200 {
			t.Fatalf("stats: %d", s)
		}
		return r.DNS.Queries
	}
	h.stats.Record(stats.Query{Time: time.Now(), Client: "192.168.20.5", Name: "a.example.", Source: "cache"})
	if n := count("?utcOffset=60"); n != 2 {
		t.Fatalf("not shared: %d queries", n)
	}
	if n := count("?period=7d"); n != 3 {
		t.Fatalf("another period: %d queries", n)
	}
	h.srv.reports.forget()
	if n := count(""); n != 3 {
		t.Fatalf("after a purge: %d queries", n)
	}
}
