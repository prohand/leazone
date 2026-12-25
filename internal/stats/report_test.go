package stats

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	h := make([]uint64, len(LatencyBounds)+1)
	if Percentile(h, 0.5) != 0 {
		t.Fatal("empty histogram")
	}
	// 100 answers between 1 and 2 ms (bucket 4): the median is in the middle.
	h[4] = 100
	if got := Percentile(h, 0.5); math.Abs(got-1.5) > 0.01 {
		t.Fatalf("p50 %v", got)
	}
	// 5 % slower than 5 s: p99 is the overflow bucket (its lower bound).
	h[len(h)-1] = 6
	if got := Percentile(h, 0.99); got != 5000 {
		t.Fatalf("p99 %v", got)
	}
}

func TestRecordHourAndSummary(t *testing.T) {
	r := New()
	now := time.Date(2026, 11, 26, 12, 30, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	for i := 0; i < 90; i++ {
		r.Record(Query{Time: now, Client: "10.0.0.1", Name: "a.lan.", Source: "local", Type: "A", Rcode: "NOERROR", Latency: 150 * time.Microsecond})
	}
	for i := 0; i < 10; i++ {
		r.Record(Query{Time: now, Client: "10.0.0.2", Name: "x.lan.", Source: "local", Type: "AAAA", Rcode: "NXDOMAIN", Latency: 30 * time.Millisecond})
	}
	r.RecordDHCP(now, "ack")
	r.RecordDHCP(now, "ack")
	r.RecordDHCP(now, "nak")
	s := r.Summary(5)
	if s.NXDomain24h != 10 || s.LatencyP50Ms <= 0.1 || s.LatencyP50Ms > 0.25 || s.LatencyP95Ms < 20 || s.LatencyP95Ms > 50 {
		t.Fatalf("summary %+v", s)
	}
	hs := r.Hours(0)
	if len(hs) != 1 {
		t.Fatalf("hours %d", len(hs))
	}
	h := hs[0]
	if h.Sources["local"] != 100 || h.Types["AAAA"] != 10 || h.Rcodes["NXDOMAIN"] != 10 || h.DHCP["ack"] != 2 || h.DHCP["nak"] != 1 {
		t.Fatalf("hour %+v", h)
	}
	// Hours returns a copy.
	h.Sources["local"] = 0
	if r.Hours(0)[0].Sources["local"] != 100 {
		t.Fatal("Hours shares its maps")
	}
}

func TestSaveAndRestore(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 30, 0, 0, time.UTC)
	a := New()
	a.Now = func() time.Time { return now }
	a.Record(Query{Time: now.Add(-3 * time.Hour), Client: "10.0.0.1", Name: "old.lan", Source: "cache", Rcode: "NOERROR"})
	a.Record(Query{Time: now, Client: "10.0.0.1", Name: "new.lan", Source: "blocked", Rcode: "NOERROR"})
	a.SetScopes(now, map[string]ScopeUse{"s1": {Size: 100, Used: 42}})
	var saved [][]byte
	for _, h := range a.Hours(0) {
		b, err := json.Marshal(h.Trimmed(10, true))
		if err != nil {
			t.Fatal(err)
		}
		saved = append(saved, b)
	}
	// An hour older than 24 h is not restored.
	old, _ := json.Marshal(Hour{Start: now.Unix() - now.Unix()%3600 - 30*3600, Queries: 99})
	saved = append(saved, old)

	b := New()
	b.Now = func() time.Time { return now }
	var list []Hour
	for _, raw := range saved {
		var h Hour
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatal(err)
		}
		list = append(list, h)
	}
	b.Restore(list)
	s := b.Summary(5)
	if s.Queries24h != 2 || s.Blocked24h != 1 || len(s.TopDomains) != 2 || s.TopBlocked[0].Name != "new.lan" {
		t.Fatalf("restored summary %+v", s)
	}
	// Recording goes on in a restored hour (its maps are usable).
	b.Record(Query{Time: now, Client: "10.0.0.9", Name: "more.lan", Source: "local", Type: "A"})
	if got := b.Hours(0); got[len(got)-1].Queries != 2 || got[len(got)-1].Scopes["s1"].Used != 42 {
		t.Fatalf("after restore: %+v", got[len(got)-1])
	}
}

func TestTrimmedWithoutNames(t *testing.T) {
	h := newHour(3600)
	h.Domains["a"], h.Clients["b"], h.BlockedNames["c"], h.Queries = 1, 1, 1, 3
	tr := h.Trimmed(10, false)
	if tr.Domains != nil || tr.Clients != nil || tr.BlockedNames != nil || tr.Queries != 3 {
		t.Fatalf("%+v", tr)
	}
	for i := 0; i < 50; i++ {
		h.Domains[string(rune('a'+i))] = uint64(i)
	}
	if got := len(h.Trimmed(10, true).Domains); got != 10 {
		t.Fatalf("trimmed to %d", got)
	}
}

func TestAggregate(t *testing.T) {
	day := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	var list []Hour
	for i := 0; i < 48; i++ {
		h := newHour(day.Unix() + int64(i)*3600)
		h.Queries = 100
		h.Sources["cache"], h.Sources["local"], h.Sources["forwarder"], h.Sources["blocked"], h.Sources["error"] = 50, 20, 20, 8, 2
		h.Rcodes["NOERROR"], h.Rcodes["NXDOMAIN"], h.Rcodes["SERVFAIL"] = 95, 3, 2
		h.Types["A"], h.Types["AAAA"] = 70, 30
		h.Failed = 2
		h.Latency[3] = 100 // 0.5..1 ms
		h.Domains["a.lan"] = 60
		h.Clients["10.0.0.1"] = 100
		h.DHCP["ack"], h.DHCP["nak"] = 4, 1
		h.Scopes["s1"] = ScopeUse{Size: 50, Used: 10 + i%5}
		list = append(list, *h)
	}
	list[30].Queries = 7200 // the busiest hour: 2 queries/s

	r := Aggregate(list, day, day.Add(48*time.Hour), 24*time.Hour, 5)
	if r.BucketSeconds != 86400 || len(r.DNS.Series) != 2 || len(r.DHCP.Series) != 2 {
		t.Fatalf("buckets %+v", r)
	}
	d := r.DNS
	if d.Queries != 47*100+7200 || d.Cached != 48*50 || d.Local != 48*20 || d.Forwarded != 48*20 || d.Blocked != 48*8 {
		t.Fatalf("dns totals %+v", d)
	}
	if d.NXDomain != 48*3 || d.ServFail != 48*2 || d.Failed != 48*2 || d.Series[0].Other != 24*2 {
		t.Fatalf("errors %+v", d)
	}
	if d.PeakQPS != 2 || d.PeakAt == nil || !d.PeakAt.Equal(day.Add(30*time.Hour)) {
		t.Fatalf("peak %v %v", d.PeakQPS, d.PeakAt)
	}
	if d.LatencyP50Ms < 0.5 || d.LatencyP50Ms > 1 || d.Series[1].LatencyP95Ms < 0.5 {
		t.Fatalf("latency %+v", d)
	}
	if d.Rcodes[0].Name != "NOERROR" || d.Types[0].Name != "A" || d.TopDomains[0].Count != 48*60 || d.TopClients[0].Name != "10.0.0.1" {
		t.Fatalf("tops %+v", d)
	}
	if r.DHCP.Totals.Ack != 48*4 || r.DHCP.Series[1].Nak != 24 {
		t.Fatalf("dhcp %+v", r.DHCP)
	}
	if len(r.DHCP.Scopes) != 1 || *r.DHCP.Scopes[0].Series[0].Used != 14 || *r.DHCP.Scopes[0].Series[0].Size != 50 {
		t.Fatalf("scopes %+v", r.DHCP.Scopes)
	}
	if r.Since == nil || !r.Since.Equal(day) {
		t.Fatalf("since %v", r.Since)
	}

	// Hours outside the period are ignored; empty buckets are zero.
	r = Aggregate(list, day.Add(-24*time.Hour), day.Add(24*time.Hour), 3600*time.Second, 5)
	if len(r.DNS.Series) != 48 || r.DNS.Series[0].Queries != 0 || r.DNS.Queries != 24*100 {
		t.Fatalf("partial %d %d", len(r.DNS.Series), r.DNS.Queries)
	}
	if r.DHCP.Scopes[0].Series[0].Used != nil {
		t.Fatal("scope point without snapshot")
	}
}

func TestMerge(t *testing.T) {
	saved := []Hour{{Start: 7200, Queries: 1}, {Start: 3600, Queries: 1}}
	mem := []Hour{{Start: 7200, Queries: 5}}
	m := Merge(saved, mem)
	if len(m) != 2 || m[0].Start != 3600 || m[1].Queries != 5 {
		t.Fatalf("%+v", m)
	}
}

func TestSamplesAndSum(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 30, 0, 0, time.UTC)
	r := New()
	r.Now = func() time.Time { return now }
	for i := 0; i < 4; i++ {
		r.SampleForwarders(now, []FwdSample{{ID: "q9", Healthy: true, LatencyMs: 10}, {ID: "isp", Healthy: i%2 == 0, LatencyMs: 40}})
		r.SampleHA(now, HASample{Primary: i < 3, PeerUp: true, Witness: i != 0, Leases: 10 + i, Total: 20})
	}
	r.Record(Query{Time: now, Name: "a.lan", Source: "local", Type: "A"})
	h := r.Hours(0)[0]
	if h.Fwd["q9"] != (FwdUse{N: 4, Up: 4, Ms: 40}) || h.Fwd["isp"].Up != 2 || h.HA.N != 4 || h.HA.Primary != 3 || h.HA.Leases != 13 {
		t.Fatalf("samples %+v %+v", h.Fwd, h.HA)
	}
	// Copy does not share the HA samples.
	h.HA.N = 99
	if r.Hours(0)[0].HA.N != 4 {
		t.Fatal("HA shared")
	}

	fw := r.Forwarders24h()
	if len(fw) != 2 || fw[0].ID != "isp" || *fw[0].UpPct != 50 || *fw[1].AvgMs != 10 || len(fw[1].Series) != 24 || fw[1].Series[23].AvgMs == nil {
		t.Fatalf("forwarders 24h %+v", fw)
	}

	// A second node: counters added, scopes = highest, HA dropped.
	other := newHour(h.Start)
	other.Queries, other.Sources["local"], other.Types["AAAA"] = 5, 5, 5
	other.Scopes["s1"] = ScopeUse{Size: 50, Used: 30}
	other.Fwd = map[string]FwdUse{"q9": {N: 2, Up: 2, Ms: 30}}
	mine := r.Hours(0)[0]
	mine.Scopes["s1"] = ScopeUse{Size: 50, Used: 20}
	sum := Sum([]Hour{mine}, []Hour{*other})
	if len(sum) != 1 || sum[0].Queries != 6 || sum[0].Types["AAAA"] != 5 || sum[0].Scopes["s1"].Used != 30 || sum[0].Fwd["q9"].N != 6 || sum[0].HA != nil {
		t.Fatalf("sum %+v", sum)
	}

	rep := Aggregate(sum, now.Add(-30*time.Minute), now.Add(30*time.Minute), time.Hour, 5)
	if len(rep.DNS.TypeNames) != 2 || rep.DNS.TypeSeries[0].Counts["AAAA"] != 5 || rep.DNS.TypeSeries[0].Counts["A"] != 1 {
		t.Fatalf("types %+v %+v", rep.DNS.TypeNames, rep.DNS.TypeSeries)
	}
	if len(rep.DNS.Forwarders) != 2 || *rep.DNS.Forwarders[1].AvgMs != 11.67 {
		t.Fatalf("forwarders %+v", rep.DNS.Forwarders[1])
	}

	ha := AggregateHA(r.Hours(0), now.Add(-30*time.Minute), now.Add(30*time.Minute), time.Hour)
	// Witness: 2 of the 3 samples taken as primary (i = 1, 2).
	if ha.Samples != 4 || *ha.PrimaryPct != 75 || *ha.WitnessPct != 66.7 || ha.PW != 2 || ha.Primary != 3 || *ha.Series[0].Leases != 13 || *ha.Series[0].Total != 20 {
		t.Fatalf("ha %+v", ha)
	}
}

func TestTypeSeriesOther(t *testing.T) {
	h := newHour(0)
	for i, k := range []string{"A", "AAAA", "HTTPS", "PTR", "SRV", "TXT", "MX", "NS"} {
		h.Types[k] = uint64(100 - i)
	}
	rep := Aggregate([]Hour{*h}, time.Unix(0, 0), time.Unix(3600, 0), time.Hour, 5)
	if len(rep.DNS.TypeNames) != 7 || rep.DNS.TypeNames[6] != "OTHER" || rep.DNS.TypeSeries[0].Counts["OTHER"] != 94+93 {
		t.Fatalf("%+v %+v", rep.DNS.TypeNames, rep.DNS.TypeSeries[0])
	}
}

// A node that was down took no sample: its share of time as primary drops,
// the other node's does not exceed 100 %.
func TestAggregateHANodesDownNode(t *testing.T) {
	var a, b []Hour
	for i := 0; i < 4; i++ {
		start := int64(i) * 3600
		hb := newHour(start)
		hb.HA = &HAUse{N: 60}
		if i == 2 { // node a down for this hour: b primary
			hb.HA.Primary = 60
		} else {
			ha := newHour(start)
			ha.HA = &HAUse{N: 60, Primary: 60, PeerUp: 60, Witness: 60, PW: 60}
			a = append(a, *ha)
			hb.HA.PeerUp = 60
		}
		b = append(b, *hb)
	}
	r := AggregateHANodes([][]Hour{a, b}, Uniform(time.Unix(0, 0), time.Unix(4*3600, 0), 4*time.Hour))
	if *r[0].PrimaryPct != 75 || *r[1].PrimaryPct != 25 || *r[0].Series[0].PrimaryPct+*r[1].Series[0].PrimaryPct != 100 {
		t.Fatalf("a %v b %v", *r[0].PrimaryPct, *r[1].PrimaryPct)
	}
	if *r[1].PeerUpPct != 75 || *r[1].WitnessPct != 0 || *r[0].WitnessPct != 100 {
		t.Fatalf("peer/witness %+v %+v", r[0], r[1])
	}
}

// Hours go to the bucket that holds them when a day lasts 23 hours.
func TestAggregateUnevenBuckets(t *testing.T) {
	const h = int64(3600)
	b := Buckets{Starts: []int64{0, 24 * h, 47 * h}, End: 71 * h, Size: 86400}
	var list []Hour
	for i := int64(-1); i <= 71; i++ {
		list = append(list, Hour{Start: i * h, Queries: 1, HA: &HAUse{N: 60, Primary: 60}})
	}
	r := AggregateIn(list, b, 5)
	if s := r.DNS.Series; len(s) != 3 || s[0].Queries != 24 || s[1].Queries != 23 || s[2].Queries != 24 || r.DNS.Queries != 71 || s[2].T.Unix() != 47*h {
		t.Fatalf("%+v", s)
	}
	if s := AggregateHANodes([][]Hour{list}, b)[0]; s.Samples != 71*60 || len(s.Series) != 3 || s.Series[2].T.Unix() != 47*h {
		t.Fatalf("%+v", s)
	}
}
