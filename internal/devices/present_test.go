package devices

import (
	"context"
	"testing"
	"time"
)

// A device with a long lease is not forgotten between two renewals.
func TestPresentNotStale(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	s := &Store{DB: testDB(t), Now: func() time.Time { return now }}
	seen := []Seen{{MAC: "02:bb:cc:00:00:01", IP: "10.0.0.10", At: now}} // 365-day lease: next renewal after 182 days
	for d := 0; d < 180; d++ {
		fresh, err := s.Learn(context.Background(), seen)
		if err != nil || len(fresh) != 0 {
			t.Fatalf("day %d: active device reported as new: %+v %v", d, fresh, err)
		}
		now = now.Add(24 * time.Hour)
	}
}
