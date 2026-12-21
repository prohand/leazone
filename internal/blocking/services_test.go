package blocking

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

func TestCatalogue(t *testing.T) {
	ids, doms := map[string]bool{}, map[string]string{}
	for _, s := range Services {
		if s.ID == "" || s.Name == "" || ids[s.ID] || len(s.Domains) == 0 {
			t.Errorf("service %+v", s)
		}
		ids[s.ID] = true
		for _, d := range s.Domains {
			if n, ok := NormalizeDomain(d); !ok || n != d {
				t.Errorf("%s: domain %q", s.ID, d)
			}
			if doms[d] != "" {
				t.Errorf("%s in %s and %s", d, doms[d], s.ID)
			}
			doms[d] = s.ID
			// ICANN ones only: discordsays.com is in the private part of the list.
			if ps, icann := publicsuffix.PublicSuffix(d); icann && ps == d {
				t.Errorf("%s: %s is a public suffix", s.ID, d)
			}
		}
	}
	// A redirection target that is itself redirected would loop.
	for _, ss := range []SafeSearch{{Google: true, Bing: true, DuckDuckGo: true, YouTube: YouTubeStrict}, {YouTube: YouTubeModerate}} {
		for p := range providerNames {
			if _, ok := safeHosts[ss.target(provider(p))]; ok {
				t.Errorf("target of %s is a search engine name", providerNames[p])
			}
		}
	}
	for _, n := range []string{"www.google.com", "www.google.fr", "www.google.co.uk", "www.google.cat"} {
		if p, ok := safeHosts[n]; !ok || p != provGoogle {
			t.Errorf("%s missing", n)
		}
	}
	for _, n := range []string{"google.com", "mail.google.com", "www.google.evil", "x.www.google.com"} {
		if _, ok := safeHosts[n]; ok {
			t.Errorf("%s must not be rewritten", n)
		}
	}
}

var everyNight = &Schedule{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "21:00", To: "07:00"}

// servicesEngine: the lists apply everywhere but on 192.168.1.9 and VLAN 50;
// TikTok is blocked at night on VLAN 30, YouTube everywhere.
func servicesEngine(now *time.Time) *Engine {
	e := NewEngine()
	e.Now = func() time.Time { return *now }
	e.Load(Config{Enabled: true, Settings: DefaultSettings(),
		Lists: []NamedList{{Name: "Pubs", Parsed: Parsed{Deny: []string{"ads.example"}, Allow: []string{"youtube.com"}}}},
		Rules: []*Rule{{Domain: "music.youtube.com", Kind: "allow"}, {Domain: "www.google.de", Kind: "allow"}},
		Policies: []*Policy{
			{TargetKind: "network", Target: "192.168.1.9/32", Enabled: false},
			{TargetKind: "network", Target: "192.168.30.9/32", Enabled: false},
			{TargetKind: "vlan", Target: "50", Enabled: false},
		},
		Services: ServiceConfig{
			Global: ServiceSet{Services: []string{"youtube", "from-a-newer-version"}, SafeSearch: SafeSearch{Google: true, YouTube: YouTubeModerate}},
			Rules: []*ServiceRule{
				{TargetKind: "vlan", Target: "30", Enabled: true, ServiceSet: ServiceSet{Services: []string{"tiktok"}}, Schedule: everyNight},
				{TargetKind: "vlan", Target: "50", Enabled: true, ServiceSet: ServiceSet{Services: []string{"roblox"}, SafeSearch: SafeSearch{YouTube: YouTubeStrict}}},
				{TargetKind: "all", Enabled: false, ServiceSet: ServiceSet{Services: []string{"netflix"}}},
			},
		},
	})
	e.SetLocals(map[netip.Addr]IfInfo{
		netip.MustParseAddr("192.168.30.1"): {Name: "eth0.30", VLAN: 30, Prefix: netip.MustParsePrefix("192.168.30.0/24")},
		netip.MustParseAddr("192.168.50.1"): {Name: "eth0.50", VLAN: 50, Prefix: netip.MustParsePrefix("192.168.50.0/24")},
		netip.MustParseAddr("192.168.1.1"):  {Name: "eth0", Prefix: netip.MustParsePrefix("192.168.1.0/24")},
	})
	return e
}

func TestServicesByTargetAndHour(t *testing.T) {
	noon := time.Date(2026, 12, 18, 12, 0, 0, 0, time.Local)
	night := time.Date(2026, 12, 18, 22, 0, 0, 0, time.Local)
	now := noon
	e := servicesEngine(&now)
	for _, c := range []struct {
		at      time.Time
		client  string
		local   string
		name    string
		blocked bool
	}{
		{night, "192.168.30.5", "192.168.30.1", "v16.TikTokCDN.com.", true},
		{noon, "192.168.30.5", "192.168.30.1", "www.tiktok.com", false},
		{night, "192.168.1.5", "192.168.1.1", "www.tiktok.com", false}, // another network
		{noon, "192.168.30.5", "192.168.30.1", "ads.example", true},    // the lists still apply at any hour
		{noon, "192.168.1.5", "192.168.1.1", "www.youtube.com", true},  // before the exception of a list
		{noon, "192.168.1.5", "192.168.1.1", "music.youtube.com", false},
		{noon, "192.168.1.5", "192.168.1.1", "notyoutube.com", false},
		{noon, "192.168.1.5", "192.168.1.1", "netflix.com", false}, // rule off
		// Left out of the blocking by a more precise policy.
		{noon, "192.168.1.9", "192.168.1.1", "www.youtube.com", false},
		{night, "192.168.30.9", "192.168.30.1", "www.tiktok.com", false},
		// Lists off on VLAN 50: its own rule applies, not the wider one.
		{noon, "192.168.50.5", "192.168.50.1", "ads.example", false},
		{noon, "192.168.50.5", "192.168.50.1", "www.roblox.com", true},
		{noon, "192.168.50.5", "192.168.50.1", "www.youtube.com", false},
	} {
		now = c.at
		client := netip.MustParseAddr(c.client)
		if b, _ := e.Filter(c.name, client, netip.MustParseAddr(c.local), true); b != c.blocked {
			t.Errorf("%s from %s at %s: %v", c.name, c.client, c.at.Format("15:04"), b)
		}
		// The "test a domain" tool finds the VLAN from the address and agrees.
		if d, applies := e.Explain(c.name, client); (d.Blocked && applies) != c.blocked {
			t.Errorf("explain %s from %s at %s: %+v %v", c.name, c.client, c.at.Format("15:04"), d, applies)
		}
	}
	now = noon
	d, _ := e.Explain("www.tiktok.com", netip.MustParseAddr("192.168.30.5"))
	if d.Blocked || len(d.Other) != 1 || !strings.Contains(d.Other[0], "TikTok") || !strings.Contains(d.Other[0], "VLAN 30") {
		t.Errorf("rule outside its hours not shown: %+v", d)
	}
	if d, _ := e.Explain("www.youtube.com", netip.Addr{}); d.Reason != "service « YouTube » (partout)" || d.Matched != "youtube.com" {
		t.Errorf("reason: %+v", d)
	}
}

func TestSafeSearchRules(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.Local)
	e := servicesEngine(&now)
	lan, vlan50 := netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("192.168.50.1")
	pc, exempt, kid := netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("192.168.1.9"), netip.MustParseAddr("192.168.50.5")
	for _, c := range []struct {
		name          string
		client, local netip.Addr
		want          string
	}{
		{"WWW.google.fr.", pc, lan, "forcesafesearch.google.com"},
		{"google.fr", pc, lan, ""},
		{"www.bing.com", pc, lan, ""},                              // not asked
		{"www.google.de", pc, lan, ""},                             // whitelist
		{"www.google.fr", exempt, lan, ""},                         // left out
		{"m.youtube.com", pc, lan, "restrictmoderate.youtube.com"}, // everywhere
		{"m.youtube.com", kid, vlan50, "restrict.youtube.com"},     // its own rule
		{"www.google.fr", kid, vlan50, ""},                         // wider rule, blocking off here
		{"forcesafesearch.google.com", pc, lan, ""},                // the target
	} {
		if got, ok := e.Rewrite(c.name, c.client, c.local); got != c.want || ok != (c.want != "") {
			t.Errorf("%s from %s: %q", c.name, c.client, got)
		}
	}
	if d, _ := e.Explain("www.google.fr", pc); d.Blocked || d.Rewrite != "forcesafesearch.google.com" || d.Reason != "recherche sécurisée Google (partout)" {
		t.Errorf("explain: %+v", d)
	}
	if e.Status(1).Rewritten != 3 {
		t.Errorf("rewritten: %d", e.Status(1).Rewritten)
	}
	// Pause and module off.
	e.setPause(now.Add(time.Minute))
	if _, ok := e.Rewrite("www.google.fr", pc, lan); ok {
		t.Error("rewritten while paused")
	}
	if b, _ := e.Filter("www.youtube.com", pc, lan, true); b {
		t.Error("service blocked while paused")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := e.Rewrite("www.google.fr", pc, lan); !ok {
		t.Error("pause over")
	}
	// Two rules for the same client: strict wins, in any order.
	for _, levels := range [][2]string{{YouTubeStrict, YouTubeModerate}, {YouTubeModerate, YouTubeStrict}} {
		e.Load(Config{Enabled: true, Settings: DefaultSettings(), Services: ServiceConfig{Rules: []*ServiceRule{
			{TargetKind: "all", Enabled: true, ServiceSet: ServiceSet{SafeSearch: SafeSearch{YouTube: levels[0]}}},
			{TargetKind: "all", Enabled: true, ServiceSet: ServiceSet{SafeSearch: SafeSearch{YouTube: levels[1]}}}}}})
		if got, _ := e.Rewrite("www.youtube.com", pc, lan); got != "restrict.youtube.com" {
			t.Errorf("%v: %s", levels, got)
		}
	}
}

func TestServiceStore(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	s := NewStore(db)
	field := func(err error) string {
		var v dnsconf.Validation
		if !errors.As(err, &v) {
			return ""
		}
		for k := range v {
			return k
		}
		return ""
	}
	for want, r := range map[string]ServiceRule{
		"target":             {TargetKind: "vlan", Target: "5000", ServiceSet: ServiceSet{Services: []string{"tiktok"}}},
		"targetKind":         {TargetKind: "x", ServiceSet: ServiceSet{Services: []string{"tiktok"}}},
		"services":           {TargetKind: "all"},
		"safeSearch.youtube": {TargetKind: "all", ServiceSet: ServiceSet{SafeSearch: SafeSearch{YouTube: "max"}}},
		"schedule.to":        {TargetKind: "all", ServiceSet: ServiceSet{Services: []string{"x"}}, Schedule: &Schedule{Days: []int{1}, From: "08:00", To: "x"}},
	} {
		if _, err := s.SaveServiceRule(ctx, "", r); field(err) != want {
			t.Errorf("want error on %s: %v", want, err)
		}
	}
	if _, err := s.SetGlobalServices(ctx, ServiceSet{Services: []string{"myspace"}}); field(err) != "services" {
		t.Errorf("unknown service: %v", err)
	}
	r, err := s.SaveServiceRule(ctx, "", ServiceRule{TargetKind: "network", Target: "192.168.30.7/24", Enabled: true,
		ServiceSet: ServiceSet{Services: []string{"tiktok", "roblox", "tiktok"}}, Schedule: everyNight})
	if err != nil || r.Target != "192.168.30.0/24" || len(r.Services) != 2 {
		t.Fatalf("save: %+v %v", r, err)
	}
	if _, err := s.SetGlobalServices(ctx, ServiceSet{Services: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	r.Enabled = false
	if _, err := s.SaveServiceRule(ctx, r.ID, *r); err != nil {
		t.Fatal(err)
	}
	c, err := s.Services(ctx)
	if err != nil || len(c.Rules) != 1 || c.Rules[0].Enabled || c.Rules[0].Schedule.String() != everyNight.String() || c.Global.Services[0] != "x" {
		t.Fatalf("read back: %+v %v", c, err)
	}
	if err := s.DeleteServiceRule(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.DeleteServiceRule(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
}

// The notes are shown by the interface through its translations.
func TestCatalogueNotesTranslated(t *testing.T) {
	en, err := os.ReadFile("../../web/src/locales/en/services.ts")
	if err != nil {
		t.Skip(err)
	}
	for _, s := range Services {
		if s.Note != "" && !strings.Contains(string(en), "\""+s.Note+"\":") {
			t.Errorf("%s: no English text for its note", s.ID)
		}
	}
}
