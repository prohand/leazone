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

func TestWebhookURLMasked(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	const addr = "https://hooks.example/services/T0/B0/s3cret"
	out, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(addr, "", "")}})
	if err != nil {
		t.Fatal(err)
	}
	id := out.Channels[0].ID
	masked := out.Masked()
	if masked.Channels[0].URL != "https://hooks.example/…" || out.Channels[0].URL != addr {
		t.Fatalf("masked %q, view %q", masked.Channels[0].URL, out.Channels[0].URL)
	}
	// Sent back as read: the saved address stays.
	in := webhookInput(masked.Channels[0].URL, "", "")
	in.ID = id
	if out, err = s.Save(ctx, Input{Channels: []ChannelInput{in}}); err != nil || out.Channels[0].URL != addr {
		t.Fatalf("%v %+v", err, out)
	}
	for raw, want := range map[string]string{"http://nas:8080": "http://nas:8080", "http://nas:8080/": "http://nas:8080/",
		"https://x.example/?token=a": "https://x.example/…"} {
		if got := maskURL(raw); got != want {
			t.Errorf("%s: %s", raw, got)
		}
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
