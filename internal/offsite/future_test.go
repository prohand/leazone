package offsite

import (
	"slices"
	"testing"
	"time"
)

// Copies sent while the clock was ahead count as the newest: each real copy
// deletes the one of the day before.
func TestFutureCopiesDoNotPushOutRealOnes(t *testing.T) {
	s, _ := newTest(t)
	srv := newFakeS3(t)
	ctx := t.Context()
	now := time.Date(2030, 1, 4, 8, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	f := srv.fields()
	f.Keep = 3
	if _, err := s.Save(ctx, "", Input{Fields: f, Secret: testSecret}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"20300104", "20300105", "20300106"} {
		daily(t, s, d, "wrong clock")
		s.Tick(ctx)
		now = now.AddDate(0, 0, 1)
	}
	now = time.Date(2026, 1, 4, 8, 0, 0, 0, time.UTC)
	for _, d := range []string{"20260104", "20260105", "20260106"} {
		daily(t, s, d, "real")
		s.Tick(ctx)
		now = now.AddDate(0, 0, 1)
	}
	got := srv.names()
	if !slices.Contains(got, "maison/dns/"+s.copyName("20260105")) {
		t.Fatalf("keep=3, yet the real copy of yesterday is gone: %v", got)
	}
}
