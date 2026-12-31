package blocking

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"
)

// The message "liste non appliquée" goes away once the list is applied.
func TestLeftOutListAppliedAgain(t *testing.T) {
	ctx := context.Background()
	m := newManager(t)
	mk := func(name string, h *hashedList) *List {
		t.Helper()
		l, err := m.Store.CreateList(ctx, ListInput{Name: name, URL: "https://" + name + ".example/list", Format: FormatAuto})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(m.dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(m.file(l.ID), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(m.file(l.ID))
		m.cache[l.ID] = cachedList{mod: fi.ModTime(), size: fi.Size(), format: l.Format, parsed: h}
		now := time.Now()
		if err := m.Store.SetListState(ctx, l.ID, &now, len(h.deny), ""); err != nil {
			t.Fatal(err)
		}
		return l
	}
	big := mk("a", &hashedList{deny: make([]uint64, maxTotal)}) // stands for several big lists
	small := mk("b", &hashedList{deny: []uint64{hashOf("ads.example")}})
	small2 := func() *List {
		l, err := m.Store.List(ctx, small.ID)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if err := m.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if small2().Error == "" {
		t.Fatal("setup: the list should be left out")
	}
	// The administrator turns the big one off: the small one is applied.
	off := false
	if _, err := m.Store.UpdateList(ctx, big.ID, ListInput{Name: "a", URL: big.URL, Format: big.Format, Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if d, _ := m.Engine.Explain("ads.example", netip.Addr{}); !d.Blocked {
		t.Fatalf("setup: the list should be applied now: %+v", d)
	}
	if e := small2().Error; e != "" {
		t.Errorf("list applied, but still shown as: %q", e)
	}
}

// A list corrected while it was off is downloaded when it is turned on: the
// content of the old address is not used in its place.
func TestCorrectedWhileOff(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, r.URL.Path[1:]+".example")
	}))
	defer srv.Close()
	m := newManager(t)
	m.Client = srv.Client()
	l, err := m.Store.CreateList(ctx, ListInput{Name: "l", URL: srv.URL + "/old"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Refresh(ctx, false); err != nil {
		t.Fatal(err)
	}
	put := func(path string, on bool) {
		t.Helper()
		if _, err := m.Store.UpdateList(ctx, l.ID, ListInput{Name: "l", URL: srv.URL + path, Enabled: &on}); err != nil {
			t.Fatal(err)
		}
		if err := m.Reload(ctx); err != nil { // as the handler does
			t.Fatal(err)
		}
		select { // what the background loop does
		case <-m.wakeup:
			if _, err := m.Refresh(ctx, false); err != nil {
				t.Fatal(err)
			}
		default:
		}
	}
	put("/old", false)
	put("/new", false)
	put("/new", true)
	b, _ := os.ReadFile(m.file(l.ID))
	if string(b) != "new.example\n" {
		t.Errorf("content in use after turning the list on: %q, want the new address", b)
	}
}
