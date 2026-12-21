package blocking

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/store"
)

// A captive portal or an error page is not a list of domains.
func TestParseHTMLPage(t *testing.T) {
	page := "<html>\n<head>\n<title>Login</title>\n</head>\n<body>\nWelcome to the portal\n</body>\n</html>\n"
	for _, f := range []string{FormatAuto, FormatDomains, FormatHosts} {
		if p, _ := Parse(strings.NewReader(page), f); len(p.Deny)+len(p.Allow) != 0 {
			t.Errorf("%s: %v", f, p)
		}
	}
	for d, want := range map[string]bool{"_dmarc.example.com": true, "bücher.example": true, "*.a-b.example": true,
		"a<b.example": false, "a*.example": false, `a\046b.example`: false, "a..b": false} {
		if _, ok := NormalizeDomain(d); ok != want {
			t.Errorf("%s: %v, want %v", d, ok, want)
		}
	}
}

func TestAllowed(t *testing.T) {
	e := NewEngine()
	e.Load(Config{Enabled: true, Settings: DefaultSettings(), Rules: []*Rule{{Domain: "shop.example", Kind: "allow"}, {Domain: "ads.example", Kind: "deny"}}})
	for name, want := range map[string]bool{"WWW.Shop.example.": true, "shop.example": true, "myshop.example": false, "ads.example": false, ".": false} {
		if got := e.Allowed(name); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

// The address of a list changed on the other node (only the configuration
// is replicated, not the download state): this node downloads it again.
func TestReloadListAddressChanged(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	m := NewManager(db, NewEngine(), t.TempDir(), log)
	l, err := m.Store.CreateList(ctx, ListInput{Name: "l", URL: "https://a.example/list", Format: FormatAuto})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	reload := func() *List {
		t.Helper()
		if err := m.Store.SetListState(ctx, l.ID, &now, 3, ""); err != nil {
			t.Fatal(err)
		}
		m.noteFailure(l.ID)
		if err := m.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := m.Store.List(ctx, l.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for range 2 {
		if got := reload(); got.FetchedAt == nil || !m.recentFailure(l.ID) {
			t.Fatalf("download state lost without a change: %+v", got)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE block_lists SET url = 'https://b.example/list' WHERE id = ?`, l.ID); err != nil {
		t.Fatal(err)
	}
	if got := reload(); got.FetchedAt != nil || m.recentFailure(l.ID) {
		t.Fatalf("new address not due for download: %+v", got)
	}
}
