package offsite

import (
	"testing"
	"time"
)

// "Envoyer maintenant" fails although the copy of the day was sent before:
// like any failure it is tried again after the delay, as the alert says.
func TestFailedSendNowRetried(t *testing.T) {
	s, a := newTest(t)
	srv := newFakeS3(t)
	ctx := t.Context()
	now := time.Date(2026, 1, 4, 8, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	v, err := s.Save(ctx, "", Input{Fields: srv.fields(), Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	state := func() State { return stateOf(t, s) }
	daily(t, s, "20260104", "morning")
	s.Tick(ctx)
	if st := state(); st.Fails != 0 || st.Name == "" {
		t.Fatalf("copy of the day not sent: %+v", st)
	}

	fail := func(status int) {
		srv.mu.Lock()
		srv.fail = status
		srv.mu.Unlock()
	}
	fail(503)
	if _, err := s.SendNow(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); state().Fails == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the send did not fail")
		}
	}
	for l, _ := s.List(ctx); l[0].Sending; l, _ = s.List(ctx) {
		time.Sleep(10 * time.Millisecond)
	}
	fail(0) // the server is back

	// All the rest of the day, one look every 5 minutes.
	for end := now.Add(15 * time.Hour); now.Before(end); now = now.Add(5 * time.Minute) {
		s.Tick(ctx)
	}
	err, _ = a.get(v.ID)
	if st := state(); st.Fails != 0 || st.Error != "" || err != nil {
		t.Errorf("15 h after the failure, server back: never tried again (fails %d, tried %s, error %q), alert still open: %v",
			st.Fails, st.TriedAt.Format("15:04"), st.Error, err)
	}
	// Not the daily file: a copy sent by hand may be newer than it.
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for name, body := range srv.objects {
		if string(body) != "fresh" {
			t.Errorf("%s holds %q, want a new backup", name, body)
		}
	}
}

func stateOf(t *testing.T, s *Service) State {
	t.Helper()
	l, err := s.List(t.Context())
	if err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	return l[0].State
}
