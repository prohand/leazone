package blocking

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

func TestRegexpRules(t *testing.T) {
	e := NewEngine()
	e.Load(Config{Enabled: true, Settings: DefaultSettings(), Rules: []*Rule{
		{Kind: "deny", Domain: `/^ads?[0-9]*\./`},
		{Kind: "deny", Domain: `/Tracker/`},
		{Kind: "deny", Domain: `/(/`}, // not valid: left out, the others still apply
		{Kind: "allow", Domain: `/\.good\.example$/`},
		{Kind: "deny", Domain: "bad.good.example"},
		{Kind: "allow", Domain: "ads.known.example"},
	}})
	cli := netip.MustParseAddr("192.168.1.2")
	for name, want := range map[string]string{
		"ads12.example.com.":        `/^ads?[0-9]*\./`,
		"AD.example.com":            `/^ads?[0-9]*\./`,
		"my-tracker.example.com":    `/Tracker/`,
		"www.ads12.example.com":     "", // the expression says where the name starts
		"example.com":               "",
		"tracker.good.example":      "", // the whitelist wins
		"x.bad.good.example":        "",
		"ads.known.example":         "",
		"ads.www.ads.known.example": "",
	} {
		b, _ := e.Filter(name, cli, netip.Addr{}, true)
		d, _ := e.Explain(name, cli)
		if b != (want != "") || d.Blocked != b || b && (d.Matched != want || d.Reason != "liste noire") {
			t.Errorf("%s: blocked %v, %+v, want %q", name, b, d, want)
		}
	}
	// What follows an allowed name (CNAME) is not filtered either.
	if !e.Allowed("tracker.good.example.") || e.Allowed("good.example") {
		t.Error("Allowed")
	}
	// Not where the blocking is off.
	e.Load(Config{Enabled: true, Settings: DefaultSettings(), Rules: []*Rule{{Kind: "deny", Domain: `/ads/`}},
		Policies: []*Policy{{TargetKind: "network", Target: "192.168.1.0/24"}}})
	if b, _ := e.Filter("ads.example", cli, netip.Addr{}, true); b {
		t.Error("blocked where the blocking is off")
	}
}

func TestAddRegexpRule(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.Migrate(ctx, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	s := NewStore(db)
	r, err := s.AddRule(ctx, `  /^Ads\D+\.example$/ `, "deny", "")
	if err != nil || r.Domain != `/^Ads\D+\.example$/` {
		t.Fatalf("%+v %v", r, err)
	}
	var conflict dnsconf.ErrConflict
	if _, err := s.AddRule(ctx, `/^Ads\D+\.example$/`, "deny", ""); !errors.As(err, &conflict) {
		t.Errorf("twice: %v", err)
	}
	for _, bad := range []string{`/(/`, `//`, `/a*/`, `/(ads)?/`, `/ads|/`, `/(?=x)y/`, `/(\w{100}){9}/`, "/" + strings.Repeat("a", 201) + "/", `/`, `/abc`} {
		var v dnsconf.Validation
		if _, err := s.AddRule(ctx, bad, "deny", ""); !errors.As(err, &v) || v["domain"] == "" {
			t.Errorf("%s: %v", bad, err)
		}
	}
	for i := 1; i < maxRegexps; i++ {
		if _, err := s.AddRule(ctx, fmt.Sprintf("/x%d/", i), []string{"allow", "deny"}[i%2], ""); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := s.AddRule(ctx, "/one-more/", "allow", ""); err == nil {
		t.Error("no limit")
	}
	if _, err := s.AddRule(ctx, "example.com", "allow", ""); err != nil {
		t.Errorf("a domain is not concerned: %v", err)
	}
}

// The largest rules on the longest name: a query must not wait for them.
func TestRegexpCost(t *testing.T) {
	var rules []*Rule
	for i := range maxRegexps + 50 { // those over the limit are left out
		rules = append(rules, &Rule{Kind: "deny", Domain: fmt.Sprintf(`/(\w+\d*[a-z-]*){12}!%d$/`, i)})
	}
	if _, problem := compileRegexp(rules[0].Domain); problem != "" {
		t.Fatal(problem)
	}
	e := NewEngine()
	e.Load(Config{Enabled: true, Settings: DefaultSettings(), Rules: rules})
	if n := len(e.snap.Load().denyRe); n != maxRegexps {
		t.Fatalf("%d expressions", n)
	}
	name := strings.Repeat(strings.Repeat("a", 61)+".", 4)
	best := time.Hour
	for range 3 {
		start := time.Now()
		e.Filter(name, netip.MustParseAddr("192.168.1.2"), netip.Addr{}, true)
		best = min(best, time.Since(start))
	}
	t.Log("longest filter:", best)
	if best > time.Second {
		t.Errorf("a query waits %v", best)
	}
}
