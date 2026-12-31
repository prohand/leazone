package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func (h *hook) answer(status int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status, h.bodies = status, nil
}

// later moves the clock and runs what is due.
func later(s *Service, now *time.Time, d time.Duration) {
	s.Wait()
	*now = now.Add(d)
	s.mu.Lock()
	s.pump()
	s.mu.Unlock()
	s.Wait()
}

// An alert the receiver refuses is tried again until it accepts it, once, and
// not sent again to the channel that had accepted it.
func TestFailedAlertRetried(t *testing.T) {
	ctx := context.Background()
	s, bad, now, _ := monitored(t)
	good := newHook(t)
	out, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(bad.srv.URL, "", ""), webhookInput(good.srv.URL, "", "")}})
	if err != nil {
		t.Fatal(err)
	}
	bad.answer(http.StatusTooManyRequests)
	s.Raise(ctx, Event{Type: EvPeer, Key: "p", Severity: SevCritical, Title: "Nœud injoignable", Text: "Panne."})
	s.Wait()
	st, err := s.Status(ctx)
	if err != nil || len(st) != 2 || st[0].ID != out.Channels[0].ID || st[0].Waiting != 1 || st[0].NextTry == nil || !strings.Contains(st[0].LastError, "429") ||
		st[1].Waiting != 0 || st[1].LastSuccess == nil {
		t.Fatalf("status %+v %v", st, err)
	}
	later(s, now, time.Minute)
	later(s, now, time.Minute) // not due
	if n := len(bad.got()); n != 2 {
		t.Fatalf("%d tries", n)
	}
	bad.answer(200)
	later(s, now, 5*time.Minute)
	later(s, now, 24*time.Hour)
	b := bad.got()
	if len(b) != 1 || b[0].Key != "p" || !strings.Contains(b[0].Text, "envoyée en retard") || len(good.got()) != 1 || strings.Contains(good.got()[0].Text, "retard") {
		t.Fatalf("%d and %d messages: %+v", len(b), len(good.got()), b)
	}
	if st, _ := s.Status(ctx); st[0].Waiting != 0 || st[0].LastError != "" || st[0].Lost != 0 || st[0].LastSuccess == nil {
		t.Fatalf("status %+v", st)
	}
}

// The error shown never repeats the hidden part of the address.
func TestErrorHidesAddress(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		if strings.HasPrefix(r.URL.Path, "/hidden") {
			fmt.Fprintf(w, "Cannot POST %s", r.URL)
		} else {
			fmt.Fprint(w, "unknown address")
		}
	}))
	defer srv.Close()
	for path, want := range map[string]bool{"/hidden/s3cret-a1?k=s3cret-b2": false, "/other/s3cret-a1": true} {
		out, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(srv.URL+path, "", "")}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Test(ctx, out.Channels[0].ID)
		if err == nil || !strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "unknown address") != want {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// Tries end; the loss is counted.
func TestAlertGivenUp(t *testing.T) {
	ctx := context.Background()
	s, h, now, _ := monitored(t)
	h.answer(500)
	s.Notify(ctx, Event{Type: EvFailover, Key: "failover", Severity: SevCritical, Title: "Bascule"})
	for range 20 {
		later(s, now, 5*time.Hour)
	}
	if n := len(h.got()); n != 1+len(retryDelays) {
		t.Fatalf("%d tries", n)
	}
	if st, _ := s.Status(ctx); st[0].Waiting != 0 || st[0].Lost != 1 || st[0].LastError == "" {
		t.Fatalf("status %+v", st)
	}
}

// The end of a problem that could not be told takes its place.
func TestLateAlertReplaced(t *testing.T) {
	ctx := context.Background()
	s, h, now, _ := monitored(t)
	h.answer(500)
	ev := Event{Type: EvPeer, Key: "p", Title: "Panne"}
	s.Raise(ctx, ev)
	s.Wait()
	ev.Title = "Rétabli"
	s.Resolve(ctx, ev)
	s.Wait()
	h.answer(200)
	later(s, now, time.Hour)
	later(s, now, 24*time.Hour)
	b := h.got()
	if len(b) != 1 || !b[0].Resolved || !strings.Contains(b[0].Text, "« Panne »") {
		t.Fatalf("%+v", b)
	}
}

// While a receiver is down the queue stays bounded: new devices do not push
// the alerts out, and critical alerts go first once it is back.
func TestQueueBounded(t *testing.T) {
	ctx := context.Background()
	s, h, now, m := monitored(t)
	in := Input{Channels: []ChannelInput{webhookInput(h.srv.URL, "", "")}, Events: map[string]bool{EvDevice: true}}
	if _, err := s.Save(ctx, in); err != nil {
		t.Fatal(err)
	}
	h.answer(500)
	for i := range maxQueue - maxQueueDevice - 1 {
		s.Notify(ctx, Event{Type: EvForwarder, Key: fmt.Sprint(i), Title: "Redirecteur"})
	}
	s.Notify(ctx, Event{Type: EvFailover, Key: "failover", Severity: SevCritical, Title: "Bascule"})
	n := 0
	m.Src = Sources{NewDevices: func(context.Context) ([]DeviceState, error) {
		n++
		return []DeviceState{{MAC: fmt.Sprintf("02:00:00:00:00:%02x", n)}}, nil
	}}
	for range 30 {
		m.Check(ctx)
	}
	s.Wait()
	st, _ := s.Status(ctx)
	if st[0].Waiting != maxQueue {
		t.Fatalf("%+v", st)
	}
	for i := range 20 { // more alerts than places: the devices leave first
		s.Notify(ctx, Event{Type: EvForwarder, Key: fmt.Sprint("x", i), Title: "Redirecteur"})
	}
	s.Wait()
	h.answer(200)
	later(s, now, 24*time.Hour)
	got := events(h)
	if len(got) != maxQueue || got[0] != "cluster.failover:failover" || slices.ContainsFunc(got, func(e string) bool { return strings.HasPrefix(e, EvDevice) }) {
		t.Fatalf("%d messages: %v", len(got), got)
	}
}

// A channel turned off or corrected meanwhile: the next try follows.
func TestRetryUsesCurrentSettings(t *testing.T) {
	ctx := context.Background()
	s, h, now, _ := monitored(t)
	h.answer(500)
	s.Notify(ctx, Event{Type: EvFailover, Key: "a", Title: "Bascule"})
	s.Wait()
	cur, err := s.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fixed := newHook(t)
	in := webhookInput(fixed.srv.URL, "", "")
	in.ID = cur.Channels[0].ID
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{in}}); err != nil {
		t.Fatal(err)
	}
	later(s, now, time.Minute)
	if len(fixed.got()) != 1 {
		t.Fatal("not sent to the corrected address")
	}
	fixed.answer(500)
	s.Notify(ctx, Event{Type: EvFailover, Key: "b", Title: "Bascule"})
	s.Wait()
	in.Enabled = false
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{in}}); err != nil {
		t.Fatal(err)
	}
	later(s, now, time.Minute)
	if st, _ := s.Status(ctx); st[0].Waiting != 0 || len(fixed.got()) != 1 {
		t.Fatalf("%+v, %d messages", st, len(fixed.got()))
	}
}

// The retries need no call from outside.
func TestRetryTimer(t *testing.T) {
	old := retryDelays
	retryDelays = []time.Duration{20 * time.Millisecond}
	defer func() { retryDelays = old }()
	s := newService(t)
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if calls++; calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	if _, err := s.Save(context.Background(), Input{Channels: []ChannelInput{webhookInput(srv.URL, "", "")}}); err != nil {
		t.Fatal(err)
	}
	s.Notify(context.Background(), Event{Type: EvFailover, Key: "a", Title: "Bascule"})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, _ := s.Status(context.Background()); st[0].LastSuccess != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never tried again")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Wait()
}

// A flood over days leaves room in the daily quota of the receiver.
func TestNewDevicesPerDay(t *testing.T) {
	s, h, now, m := monitored(t)
	ctx := context.Background()
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(h.srv.URL, "", "")}, Events: map[string]bool{EvDevice: true}}); err != nil {
		t.Fatal(err)
	}
	n := 0
	m.Src = Sources{NewDevices: func(context.Context) ([]DeviceState, error) {
		n++
		return []DeviceState{{MAC: fmt.Sprintf("02:00:00:00:%02x:%02x", n/256, n%256)}}, nil
	}}
	for range 24 * 12 {
		m.Check(ctx)
		s.Wait()
		*now = now.Add(5 * time.Minute)
	}
	if got := len(h.got()); got < maxDevicePerDay || got > maxDevicePerDay+12 {
		t.Fatalf("%d messages in a day", got)
	}
}

func TestDiskAlert(t *testing.T) {
	s, h, _, m := monitored(t)
	low := true
	m.Src = Sources{Disk: func() (bool, int64) { return low, 90 << 20 }}
	m.Check(context.Background())
	m.Check(context.Background())
	low = false
	m.Check(context.Background())
	s.Wait()
	if got := events(h); !same(got, []string{"system.disk:data", "system.disk:data:resolved"}) {
		t.Fatalf("events: %v", got)
	}
}

// While a slow channel sends a message, a problem ends then comes back: its
// messages arrive in the order of the facts, the last one tells the truth.
func TestSameProblemInOrder(t *testing.T) {
	ctx := context.Background()
	s, _, _, _ := monitored(t)
	var mu sync.Mutex
	var got []string
	first, release := make(chan struct{}, 10), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b webhookBody
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		got = append(got, fmt.Sprint(b.Key, " ", b.Resolved))
		mu.Unlock()
		first <- struct{}{}
		<-release
	}))
	defer srv.Close()
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(srv.URL, "", "")}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	c, err := s.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.dispatch(c, Message{Event: EvDisk, Key: "other", Severity: SevWarning})
	s.mu.Unlock()
	<-first
	s.mu.Lock()
	for _, resolved := range []bool{false, true, false} {
		m := Message{Event: EvPeer, Key: "p", Severity: SevCritical, Resolved: resolved}
		if resolved {
			m.Severity = SevResolved
		}
		s.dispatch(c, m)
	}
	s.mu.Unlock()
	close(release)
	s.Wait()
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"other false", "p false", "p true", "p false"}; !slices.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
}
