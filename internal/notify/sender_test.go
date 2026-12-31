package notify

import (
	"context"
	"errors"
	"net/mail"
	"testing"
)

// The sender is shown again as it was typed, accents included.
func TestAccentedSenderKept(t *testing.T) {
	s := newService(t)
	const from = `Réseau <leazone@example.org>`
	if _, err := s.Save(context.Background(), Input{Channels: []ChannelInput{{ChannelFields: ChannelFields{Type: TypeEmail, Host: "smtp.example.org",
		Security: "starttls", From: from, To: []string{"b@example.org"}}}}}); err != nil {
		t.Fatal(err)
	}
	v, err := s.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Channels[0].From; got != from && got != `"Réseau" <leazone@example.org>` {
		t.Errorf("sender shown as %q, want %q", got, from)
	}
}

func TestReadableAddress(t *testing.T) {
	for _, name := range []string{"Réseau", `a "b" \\ c`, "Leazone", "a\nb"} {
		a := &mail.Address{Name: name, Address: "leazone@example.org"}
		b, err := mail.ParseAddress(readableAddress(a))
		if err != nil || *b != *a {
			t.Errorf("%q is read back as %+v, %v", name, b, err)
		}
	}
}

// Automatic backups turned off after a failure: the alert does not stay open,
// and says nothing false ("written again").
func TestBackupOffClosesAlert(t *testing.T) {
	s, h, _, _ := monitored(t)
	ctx := context.Background()
	s.BackupResult(ctx, errors.New("disque plein"))
	s.BackupOff()
	s.Wait()
	if got := events(h); !same(got, []string{"backup.failed:auto"}) {
		t.Fatalf("events: %v", got)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.states[stateKey(EvBackup, "auto")]; ok {
		t.Fatalf("alert still open: %+v", st)
	}
}
