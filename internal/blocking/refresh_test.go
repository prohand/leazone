package blocking

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/modules"
	"github.com/prohand/leazone/internal/store"
)

func newManager(t *testing.T) *Manager {
	t.Helper()
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	if err := modules.Put(ctx, db, modules.Modules{Blocking: true}); err != nil {
		t.Fatal(err)
	}
	return NewManager(db, NewEngine(), t.TempDir(), log)
}

// The address of a list is corrected (or the list deleted) while the old one
// is being downloaded: what comes from the old address, content or failure,
// is not taken for the new one, which is downloaded next.
func TestListChangedDuringDownload(t *testing.T) {
	ctx := context.Background()
	for _, fails := range []bool{false, true} {
		for _, deleted := range []bool{false, true} {
			m := newManager(t)
			started, release := make(chan struct{}), make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/old" {
					fmt.Fprintln(w, "new.example")
					return
				}
				close(started)
				<-release
				if fails {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				fmt.Fprintln(w, "old.example")
			}))
			t.Cleanup(srv.Close)
			m.Client = srv.Client()
			l, err := m.Store.CreateList(ctx, ListInput{Name: "l", URL: srv.URL + "/old"})
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Reload(ctx); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := m.Refresh(ctx, false)
				done <- err
			}()
			<-started
			if deleted {
				err = m.Store.DeleteList(ctx, l.ID)
			} else {
				_, err = m.Store.UpdateList(ctx, l.ID, ListInput{Name: "l", URL: srv.URL + "/new"})
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Reload(ctx); err != nil {
				t.Fatal(err)
			}
			for len(m.wakeup) > 0 {
				<-m.wakeup
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if left, _ := os.ReadDir(m.dir); len(left) != 0 {
				t.Fatalf("fails=%v deleted=%v: files left: %v", fails, deleted, left)
			}
			if deleted {
				continue
			}
			if len(m.wakeup) == 0 {
				t.Fatalf("fails=%v: new address not asked for", fails)
			}
			if _, err := m.Refresh(ctx, false); err != nil {
				t.Fatal(err)
			}
			got, err := m.Store.List(ctx, l.ID)
			if err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(m.file(l.ID)); strings.TrimSpace(string(b)) != "new.example" || got.Error != "" || got.FetchedAt == nil {
				t.Fatalf("fails=%v: content %q, state %+v", fails, b, got)
			}
		}
	}
}

// Accented domains match the queries, which have their "xn--" form, in the
// rules (those saved before included) and in the lists.
func TestAccentedDomains(t *testing.T) {
	ctx := context.Background()
	m := newManager(t)
	r, err := m.Store.AddRule(ctx, "*.Bücher.example", "deny", "")
	if err != nil || r.Domain != "xn--bcher-kva.example" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := m.Store.db.Exec(`INSERT INTO block_rules(id, domain, kind, comment, created_at) VALUES ('old', 'économie.example', 'deny', '', 1),
		('odd', 'x..é', 'deny', '', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("10.0.0.1")
	for name, want := range map[string]bool{"xn--bcher-kva.example.": true, "www.XN--bcher-kva.example.": true,
		"xn--conomie-9xa.example.": true, "bucher.example.": false} {
		if got, _ := m.Engine.Filter(name, client, client, true); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	p, err := Parse(strings.NewReader("0.0.0.0 pub-été.example\n||réclame.example^\nplain.example\n"), FormatAuto)
	if err != nil || strings.Join(p.Deny, " ") != "xn--pub-t-esab.example xn--rclame-bva.example plain.example" {
		t.Fatalf("%v %v", p.Deny, err)
	}
	for d, want := range map[string]string{"_x.bücher.example": "_x.xn--bcher-kva.example", "ａ．example": "a.example", "é／b.example": "", "é..b": "", "\xff.example": ""} {
		if got, ok := NormalizeDomain(d); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", d, got, ok)
		}
	}
}

// A reload that does not change the lists reuses their set; another order,
// or a list less, does not.
func TestReloadReusesLists(t *testing.T) {
	ctx := context.Background()
	m := newManager(t)
	if err := os.MkdirAll(m.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for name, content := range map[string]string{"a": "both.example\nonly-a.example\n", "b": "both.example\nonly-b.example\n@@||ok.example^\n"} {
		l, err := m.Store.CreateList(ctx, ListInput{Name: name, URL: "https://" + name + ".example/list"})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = l.ID
		if err := os.WriteFile(m.file(l.ID), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name, reason string) {
		t.Helper()
		if err := m.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		if d, _ := m.Engine.Explain(name, netip.Addr{}); d.Reason != reason {
			t.Fatalf("%s: %+v, want %q", name, d, reason)
		}
	}
	check("both.example", "liste « a »")
	set := &m.Engine.snap.Load().deny.keys[0]
	if _, err := m.Store.AddRule(ctx, "manual.example", "deny", ""); err != nil {
		t.Fatal(err)
	}
	check("manual.example", "liste noire")
	check("only-b.example", "liste « b »")
	check("ok.example", "exception de la liste « b »")
	if &m.Engine.snap.Load().deny.keys[0] != set {
		t.Fatal("set built again for a rule")
	}
	if n := m.Engine.Status(0).Domains; n != 4 {
		t.Fatalf("%d domains", n)
	}
	update := func(id, name string, on bool) {
		t.Helper()
		if _, err := m.Store.UpdateList(ctx, id, ListInput{Name: name, URL: "https://" + map[string]string{ids["a"]: "a", ids["b"]: "b"}[id] + ".example/list", Enabled: &on}); err != nil {
			t.Fatal(err)
		}
	}
	update(ids["a"], "z", true) // renamed: now after b
	check("both.example", "liste « b »")
	check("only-a.example", "liste « z »")
	update(ids["b"], "b", false)
	check("both.example", "liste « z »")
	check("only-b.example", "")
}

// The address of a list is corrected after its first download failed, or while
// this node was stopped (on the other node): the new one is downloaded at once,
// not after the delay of a failure or at the next daily refresh.
func TestCorrectedListDownloadedAtOnce(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wrong" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, r.URL.Path[1:]+".example")
	}))
	defer srv.Close()
	m := newManager(t)
	m.Client = srv.Client()
	refresh := func() {
		t.Helper()
		if _, err := m.Refresh(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	content := func(id, want string) {
		t.Helper()
		if b, _ := os.ReadFile(m.file(id)); strings.TrimSpace(string(b)) != want {
			t.Fatalf("content %q, want %q", b, want)
		}
	}
	// Created and downloaded without a reload in between, as the API does.
	l, err := m.Store.CreateList(ctx, ListInput{Name: "l", URL: srv.URL + "/wrong"})
	if err != nil {
		t.Fatal(err)
	}
	refresh()
	if _, err := m.Store.UpdateList(ctx, l.ID, ListInput{Name: "l", URL: srv.URL + "/right"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if len(m.wakeup) == 0 {
		t.Fatal("download not asked for")
	}
	refresh()
	content(l.ID, "right.example")

	// This node stops, the address changes on the other one: only the row of
	// the list comes with the replication.
	if _, err := m.db.ExecContext(ctx, `UPDATE block_lists SET url = ? WHERE id = ?`, srv.URL+"/moved", l.ID); err != nil {
		t.Fatal(err)
	}
	again := NewManager(m.db, NewEngine(), filepath.Dir(m.dir), m.log)
	again.Client, m = m.Client, again
	if err := m.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	refresh()
	content(l.ID, "moved.example")
	m.Forget(l.ID)
	if left, _ := os.ReadDir(m.dir); len(left) != 0 {
		t.Fatalf("files left: %v", left)
	}
}
