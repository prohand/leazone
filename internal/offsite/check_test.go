package offsite

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/backup"
)

func TestCopyChecked(t *testing.T) {
	s, a := newTest(t)
	ctx, dir := t.Context(), t.TempDir()
	now := time.Date(2026, 6, 2, 3, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	var bad error
	checks := 0
	s.Check = func(_ context.Context, data []byte, pw string) error {
		checks++
		if string(data) != "one" || pw == "" {
			t.Errorf("checked %q", data)
		}
		return bad
	}
	v, err := s.Save(ctx, "", Input{Fields: Fields{Type: TypeFolder, Name: "NAS", Path: dir, Keep: 3, Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	state := func() State { l, _ := s.List(ctx); return l[0].State }
	daily(t, s, "20260602", "one")
	s.Tick(ctx)
	s.Tick(ctx)
	if checks != 0 || state().Name == "" {
		t.Fatalf("checked at once (%d), or not sent: %+v", checks, state())
	}
	now = now.Add(checkAfter)
	s.Tick(ctx)
	s.Tick(ctx)
	if checks != 1 || state().CheckedAt.IsZero() || state().CheckError != "" {
		t.Fatalf("%d checks: %+v", checks, state())
	}
	// The password was changed since the copy: nothing wrong with it.
	now, bad = now.Add(checkEvery), backup.ErrPassword
	s.Tick(ctx)
	if e, _ := a.get("check:" + v.ID); checks != 2 || e != nil {
		t.Fatalf("other password: %v", e)
	}
	now, bad = now.Add(checkEvery), errors.New("table inconnue")
	s.Tick(ctx)
	if e, _ := a.get("check:" + v.ID); checks != 3 || e == nil || state().CheckError == "" {
		t.Fatalf("cannot be restored: %v", e)
	}
	// Changed on the destination.
	now, bad = now.Add(checkEvery), nil
	if err := os.WriteFile(filepath.Join(dir, state().Name), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	if e, _ := a.get("check:" + v.ID); checks != 3 || e == nil {
		t.Fatalf("changed file: %v", e)
	}
	// A new copy replaces the bad one: looked at soon.
	daily(t, s, "20260630", "one")
	now = time.Date(2026, 6, 30, 3, 0, 0, 0, time.UTC)
	s.Tick(ctx)
	now = now.Add(checkAfter)
	s.Tick(ctx)
	if e, _ := a.get("check:" + v.ID); checks != 4 || e != nil || state().CheckError != "" {
		t.Fatalf("good copy: %d %v %+v", checks, e, state())
	}
}
