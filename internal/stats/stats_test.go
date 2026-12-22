package stats

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestSummary(t *testing.T) {
	r := New()
	now := time.Date(2026, 11, 26, 12, 30, 15, 0, time.UTC)
	r.Now = func() time.Time { return now }
	for i := 0; i < 120; i++ { // 2 queries/s over the last minute
		r.Record(Query{Time: now.Add(-time.Duration(i) * 500 * time.Millisecond), Client: "10.0.0.1", Name: "a.example.", Source: "cache"})
	}
	r.Record(Query{Time: now.Add(-2 * time.Hour), Client: "10.0.0.2", Name: "old.example", Source: "forwarder"})
	r.Record(Query{Time: now.Add(-25 * time.Hour), Client: "10.0.0.3", Name: "too-old.example", Source: "forwarder"})
	r.Record(Query{Time: now, Client: "10.0.0.2", Name: "ads.example", Source: "blocked"})
	s := r.Summary(5)
	if s.QPS != 2 {
		t.Fatalf("qps %v", s.QPS)
	}
	if s.Queries24h != 122 || s.Blocked24h != 1 {
		t.Fatalf("24h: %+v", s)
	}
	if len(s.Series) != 60 || s.Series[59].Queries == 0 {
		t.Fatalf("series: %+v", s.Series[58:])
	}
	if s.TopDomains[0].Name != "a.example" || s.TopClients[0].Name != "10.0.0.1" || s.TopBlocked[0].Name != "ads.example" {
		t.Fatalf("tops: %+v", s)
	}
	for _, d := range s.TopDomains {
		if d.Name == "too-old.example" {
			t.Fatal("entry older than 24 h")
		}
	}
	if s.CacheHitRate < 99 {
		t.Fatalf("cache rate %v", s.CacheHitRate)
	}
}

func TestBoundedMaps(t *testing.T) {
	r := New()
	now := time.Now()
	for i := 0; i < 3*topCapacity; i++ {
		r.Record(Query{Time: now, Client: "10.0.0.1", Name: fmt.Sprintf("n%d.example", i)})
	}
	h := r.hours[(now.Unix()-now.Unix()%3600)/3600%hours]
	if len(h.Domains) > topCapacity {
		t.Fatalf("map grew to %d", len(h.Domains))
	}
}

// Once the map is full of names seen several times, new names must not
// cost a full pass each (the pass runs at most once per topCapacity/2 new
// names), and the frequent names stay.
func TestBumpAmortized(t *testing.T) {
	m := map[string]uint64{}
	for i := 0; i < topCapacity; i++ {
		m[fmt.Sprintf("heavy%d", i)] = uint64(5 + i%7)
	}
	m["top"] = 1000
	before := prunes.Load()
	n := 4 * topCapacity
	for i := 0; i < n; i++ {
		bump(m, fmt.Sprintf("new%d", i), topCapacity)
		if len(m) > topCapacity {
			t.Fatalf("map grew to %d", len(m))
		}
	}
	if p := prunes.Load() - before; p > int64(2*n/topCapacity+1) {
		t.Fatalf("%d full passes for %d new names", p, n)
	}
	if m["top"] != 1000 {
		t.Fatal("frequent name dropped")
	}
}

func TestNth(t *testing.T) {
	for _, a := range [][]uint64{{5}, {3, 1, 2}, {1, 1, 1, 1}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}} {
		for k := range a {
			b := append([]uint64(nil), a...)
			c := append([]uint64(nil), a...)
			slices.Sort(c)
			if got := nth(b, k); got != c[k] {
				t.Fatalf("nth(%v, %d) = %d, want %d", a, k, got, c[k])
			}
		}
	}
}

// Every point of the series is a full minute: a steady load gives a flat
// line, without a drop at the end for the minute in progress.
func TestSummarySeriesFullMinutes(t *testing.T) {
	r := New()
	now := time.Date(2026, 11, 26, 12, 30, 25, 0, time.UTC)
	r.Now = func() time.Time { return now }
	for s := 0; s < 3700; s++ { // 1 query/s for more than an hour
		r.Record(Query{Time: now.Add(-time.Duration(s) * time.Second), Name: "a.example"})
	}
	s := r.Summary(5)
	if len(s.Series) != 60 {
		t.Fatalf("points %d", len(s.Series))
	}
	for i, p := range s.Series {
		if p.Queries != 60 {
			t.Fatalf("point %d (%s): %d queries, want 60", i, p.T, p.Queries)
		}
	}
	// The last point ends where the current 10 s bucket starts (12:30:20).
	if got := s.Series[59].T; !got.Equal(time.Date(2026, 11, 26, 12, 29, 20, 0, time.UTC)) {
		t.Fatalf("last point %s", got)
	}
}

// The state now counts as one more sample: a forwarder without stored
// samples has figures at once.
func TestForwarders24hLive(t *testing.T) {
	r := New()
	now := time.Date(2026, 11, 26, 12, 30, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	r.SampleForwarders(now, []FwdSample{{ID: "q9", Healthy: true, LatencyMs: 10}})
	fw := r.Forwarders24h(FwdSample{ID: "q9", Healthy: false}, FwdSample{ID: "new", Healthy: true, LatencyMs: 4})
	if len(fw) != 2 || fw[0].ID != "new" || *fw[0].UpPct != 100 || *fw[0].AvgMs != 4 || *fw[1].UpPct != 50 || *fw[1].AvgMs != 10 {
		t.Fatalf("forwarders %+v", fw)
	}
	// Not stored.
	if fw := r.Forwarders24h(); len(fw) != 1 || *fw[0].UpPct != 100 {
		t.Fatalf("stored %+v", fw)
	}
}

// The hours already summed for the dashboard give the same summary as a
// fresh sum, whatever happens to them meanwhile.
func TestSummaryKeepsPastHours(t *testing.T) {
	now := time.Date(2026, 5, 4, 12, 30, 0, 0, time.UTC)
	r := New()
	r.Now = func() time.Time { return now }
	rnd := rand.New(rand.NewPCG(1, 2))
	add := func(at time.Time, k int) {
		for range k {
			r.Record(Query{Time: at, Client: fmt.Sprintf("10.0.0.%d", rnd.IntN(40)), Name: fmt.Sprintf("h%d.lan", rnd.IntN(300)),
				Source: []string{"cache", "blocked", "local"}[rnd.IntN(3)], Failed: rnd.IntN(9) == 0, Type: "A",
				Rcode: []string{"NOERROR", "NXDOMAIN"}[rnd.IntN(2)], Latency: time.Duration(rnd.IntN(5000)) * time.Microsecond})
		}
	}
	check := func(what string) Summary {
		t.Helper()
		got := r.Summary(10)
		r.past = nil
		if want := r.Summary(10); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s:\n got %+v\nwant %+v", what, got, want)
		}
		return got
	}
	for h := range 24 {
		add(now.Add(-time.Duration(h)*time.Hour), 500)
	}
	if s := check("24 hours"); s.Queries24h != 12000 || len(s.TopDomains) != 10 {
		t.Fatalf("summary: %+v", s)
	}
	kept := r.past
	add(now, 700)
	if s := check("current hour"); s.Queries24h != 12700 {
		t.Fatalf("queries: %d", s.Queries24h)
	}
	r.past = kept
	add(now, 1)
	if r.Summary(10); r.past != kept {
		t.Fatal("past hours summed again without a change")
	}
	add(now.Add(-time.Hour), 50) // late answers
	check("late queries")
	now = now.Add(time.Hour)
	if s := check("next hour"); s.Queries24h != 12251 {
		t.Fatalf("queries: %d", s.Queries24h)
	}
	add(now, 300)
	check("new hour")
	r.ForgetNames()
	if s := check("names forgotten"); len(s.TopDomains) != 0 || s.Queries24h != 12551 {
		t.Fatalf("after ForgetNames: %+v", s)
	}
	h := newHour(now.Add(-23*time.Hour).Unix() / 3600 * 3600)
	r.hours[(h.Start/3600)%hours] = nil
	h.Queries, h.Domains["back.lan"] = 5, 5
	r.Summary(10)
	r.Restore([]Hour{*h})
	if s := check("restored hour"); len(s.TopDomains) != 1 {
		t.Fatalf("restored: %+v", s)
	}
}
