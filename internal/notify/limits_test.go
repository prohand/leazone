package notify

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A host that makes new devices without end gets a few messages an hour; what
// it hides is still listed.
func TestNewDevicesLimited(t *testing.T) {
	s, h, now, m := monitored(t)
	ctx := context.Background()
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(h.srv.URL, "", "")}, Events: map[string]bool{EvDevice: true}}); err != nil {
		t.Fatal(err)
	}
	n := 0
	var fresh []DeviceState
	m.Src = Sources{NewDevices: func(context.Context) ([]DeviceState, error) { return fresh, nil }}
	for range 119 { // almost one hour of checks
		fresh = nil
		for range 5 {
			n++
			fresh = append(fresh, DeviceState{MAC: fmt.Sprintf("02:00:00:00:%02x:%02x", n/256, n%256)})
		}
		m.Check(ctx)
		s.Wait()
		*now = now.Add(30 * time.Second)
	}
	s.Wait()
	if got := len(h.got()); got != maxDevicePerHour {
		t.Fatalf("%d messages in an hour", got)
	}
	fresh = nil
	*now = now.Add(time.Hour)
	m.Check(ctx)
	m.Check(ctx)
	s.Wait()
	got := h.got()
	if len(got) != maxDevicePerHour+1 {
		t.Fatalf("%d messages after the flood", len(got))
	}
	last := got[len(got)-1]
	if last.Key != "many" || last.Title != fmt.Sprintf("%d nouveaux appareils sur le réseau", n-maxDevicePerHour) || len(last.Text) > 4000 {
		t.Fatalf("summary: %+v", last)
	}
}

// saved returns the channel as stored.
func saved(t *testing.T, s *Service, i int) ChannelFields {
	t.Helper()
	c, err := s.load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c.Channels[i].ChannelFields
}

// The address of a webhook and the topic of ntfy are never shown in full; sent
// back as shown, the saved ones stay.
func TestAddressesMasked(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	const addr, topic = "https://hooks.example/services/T0/B0/s3cret", "alertes-7f3kq"
	ntfy := ChannelInput{ChannelFields: ChannelFields{Type: TypeNtfy, Enabled: true, Topic: topic}}
	out, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(addr, "", ""), ntfy}})
	if err != nil {
		t.Fatal(err)
	}
	check := func(out Settings) {
		t.Helper()
		w, n := out.Channels[0], out.Channels[1]
		if w.URL != "https://hooks.example/…" || !w.Masked || n.Topic != "ale…" || !n.Masked || n.URL != "https://ntfy.sh" {
			t.Fatalf("%+v", out.Channels)
		}
		if saved(t, s, 0).URL != addr || saved(t, s, 1).Topic != topic {
			t.Fatalf("saved %+v %+v", saved(t, s, 0), saved(t, s, 1))
		}
	}
	check(out)
	back := func(out Settings) (in Input) {
		for _, c := range out.Channels {
			in.Channels = append(in.Channels, ChannelInput{ChannelFields: c.ChannelFields})
		}
		return in
	}
	in := back(out)
	in.Channels[0].Name = "Autre nom"
	if out, err = s.Save(ctx, in); err != nil {
		t.Fatal(err)
	}
	check(out)

	// The hidden topic does not follow to another server, and a masked value
	// of nothing saved is refused.
	in = back(out)
	in.Channels[1].URL = "https://ntfy.example"
	in.Channels = append(in.Channels, webhookInput("https://hooks.example/…", "", ""))
	_, err = s.Save(ctx, in)
	if v, _ := err.(ValidationError); v["channels.1.topic"] == "" || v["channels.2.url"] == "" || len(v) != 2 {
		t.Fatalf("got %v", err)
	}
	for raw, want := range map[string]string{"http://nas:8080": "http://nas:8080", "http://nas:8080/": "http://nas:8080/",
		"https://x.example/?token=a": "https://x.example/…"} {
		if got := maskURL(raw); got != want {
			t.Errorf("%s: %s", raw, got)
		}
	}
	old := map[string]any{"after": map[string]any{"channels": []any{map[string]any{"type": "webhook", "url": addr}, map[string]any{"type": "ntfy", "topic": topic}}}}
	MaskJSON(old)
	MaskJSON(old)
	if got := fmt.Sprint(old); strings.Contains(got, "s3cret") || strings.Contains(got, "7f3k") || !strings.Contains(got, "ale…") {
		t.Fatal(got)
	}
}

func TestChatText(t *testing.T) {
	got := chatText("Erreur : <!channel> <https://evil.example|ici> @here & Paramètres > HTTPS, a@example.org")
	if strings.Contains(got, "<") || strings.Contains(got, "@here") || !strings.Contains(got, "&amp; Paramètres > HTTPS, a@example.org") {
		t.Fatal(got)
	}
	s, h, _, _ := monitored(t)
	s.Notify(context.Background(), Event{Type: EvRole, Key: "role", Title: "x", Text: "@everyone"})
	s.Wait()
	if b := h.got(); len(b) != 1 || b[0].AllowedMentions.Parse == nil || len(b[0].AllowedMentions.Parse) != 0 || b[0].Text != "@everyone" {
		t.Fatalf("%+v", b)
	}
}

// An SMTP server that never ends its greeting is cut off.
func TestSMTPAnswerBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sent := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "220 ")
		n, _ := io.Copy(c, io.LimitReader(zeros{}, 200<<20))
		sent <- n
	}()
	s := newService(t)
	start := time.Now()
	err = s.sendEmail(context.Background(), ChannelFields{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Security: "none",
		From: "a@example.org", To: []string{"b@example.org"}}, "", Message{Title: "x"})
	if err == nil || !strings.Contains(err.Error(), "trop longue") || time.Since(start) > 10*time.Second {
		t.Fatalf("got %v after %s", err, time.Since(start))
	}
	if n := <-sent; n >= 200<<20 {
		t.Fatalf("%d bytes accepted", n)
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 'a'
	}
	return len(b), nil
}
