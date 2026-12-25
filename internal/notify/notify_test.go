package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

func newService(t *testing.T) *Service {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), dir, log); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	return New(db, box, "dns1", log)
}

// hook collects the webhook calls.
type hook struct {
	mu      sync.Mutex
	srv     *httptest.Server
	bodies  []webhookBody
	headers []http.Header
	status  int
}

func newHook(t *testing.T) *hook {
	h := &hook{status: 200}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b webhookBody
		_ = json.NewDecoder(r.Body).Decode(&b)
		h.mu.Lock()
		h.bodies = append(h.bodies, b)
		h.headers = append(h.headers, r.Header.Clone())
		st := h.status
		h.mu.Unlock()
		w.WriteHeader(st)
		_, _ = io.WriteString(w, "nope")
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hook) got() []webhookBody {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]webhookBody(nil), h.bodies...)
}

func webhookInput(url, header, secret string) ChannelInput {
	return ChannelInput{ChannelFields: ChannelFields{Type: TypeWebhook, Name: "Chat", Enabled: true, URL: url, Header: header},
		Secret: secret}
}

func TestSaveKeepsSecretsSealed(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	set, err := s.Settings(ctx)
	if err != nil || len(set.Channels) != 0 || set.CooldownMinutes != DefaultCooldown || !set.Events[EvScope] {
		t.Fatalf("defaults: %+v %v", set, err)
	}
	in := Input{Channels: []ChannelInput{
		webhookInput("https://hooks.example.org/x", "X-Secret", "s3cr3t-webhook"),
		{ChannelFields: ChannelFields{Type: TypeEmail, Enabled: true, Host: "smtp.example.org", Username: "bot",
			From: "Leazone <leazone@example.org>", To: []string{"admin@example.org", " "}}, Secret: "mot-de-passe"},
		{ChannelFields: ChannelFields{Type: TypeNtfy, Enabled: true, Topic: "leazone-alerts"}},
		{ChannelFields: ChannelFields{Type: TypeSyslog, Host: "10.0.0.5"}, Secret: "ignored"},
	}, Events: map[string]bool{EvScope: false}}
	set, err = s.Save(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Channels) != 4 || set.Events[EvScope] || !set.Events[EvFailover] {
		t.Fatalf("saved: %+v", set)
	}
	email, ntfy, sys := set.Channels[1], set.Channels[2], set.Channels[3]
	if !set.Channels[0].SecretSet || !email.SecretSet || ntfy.SecretSet || sys.SecretSet {
		t.Fatalf("secretSet: %+v", set.Channels)
	}
	if email.Port != 587 || email.Security != "starttls" || len(email.To) != 1 || email.Name != "E-mail" {
		t.Fatalf("e-mail defaults: %+v", email)
	}
	if ntfy.URL != "https://ntfy.sh" || sys.Port != 514 || sys.Protocol != "udp" {
		t.Fatalf("defaults: %+v %+v", ntfy, sys)
	}
	// Nothing secret in the view nor in clear in the database.
	raw, _ := json.Marshal(set)
	var stored string
	_ = s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingsKey).Scan(&stored)
	for _, secret := range []string{"s3cr3t-webhook", "mot-de-passe"} {
		if strings.Contains(string(raw), secret) || strings.Contains(stored, secret) {
			t.Fatalf("secret %q in clear", secret)
		}
	}

	// An empty secret keeps the saved one (same id); clearSecret removes it.
	again := Input{Channels: []ChannelInput{{ChannelFields: set.Channels[0].ChannelFields},
		{ChannelFields: email.ChannelFields}}}
	set2, err := s.Save(ctx, again)
	if err != nil || !set2.Channels[0].SecretSet || !set2.Channels[1].SecretSet || set2.Channels[0].ID != set.Channels[0].ID {
		t.Fatalf("keep: %+v %v", set2, err)
	}
	c, _ := s.load(ctx)
	if pw, err := s.Box.Open(c.Channels[1].SecretEnc, aad(c.Channels[1].ID)); err != nil || string(pw) != "mot-de-passe" {
		t.Fatalf("kept password: %q %v", pw, err)
	}
	// A new server or a weaker transport does not inherit the password:
	// it is asked again.
	moved := email.ChannelFields
	moved.Host = "smtp.attacker.example"
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{{ChannelFields: moved}}}); err == nil {
		t.Fatal("saved password sent to a new SMTP server")
	}
	plain := email.ChannelFields
	plain.Security = "none"
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{{ChannelFields: plain}}}); err == nil {
		t.Fatal("saved password kept for a plain-text connection")
	}
	clear := webhookInput("https://hooks.example.org/x", "", "")
	clear.ID, clear.ClearSecret = set.Channels[0].ID, true
	if set3, err := s.Save(ctx, Input{Channels: []ChannelInput{clear}}); err != nil || set3.Channels[0].SecretSet {
		t.Fatalf("clear: %+v %v", set3, err)
	}
	// Another type under the same id does not inherit the secret.
	other := ChannelInput{ChannelFields: ChannelFields{ID: set.Channels[1].ID, Type: TypeNtfy, Topic: "t"}}
	if set4, err := s.Save(ctx, Input{Channels: []ChannelInput{other}}); err != nil || set4.Channels[0].SecretSet {
		t.Fatalf("type change: %+v %v", set4, err)
	}
}

func TestSaveValidation(t *testing.T) {
	s := newService(t)
	cases := []struct {
		in    ChannelInput
		field string
	}{
		{webhookInput("ftp://x.org/", "", ""), "url"},
		{webhookInput("https://user:pw@x.org/", "", ""), "url"},
		{webhookInput("https://x.org/", "Host", "v"), "header"},
		{webhookInput("https://x.org/", "X-Secret", ""), "secret"},
		{webhookInput("https://x.org/", "", "v"), "header"},
		{webhookInput("https://x.org/", "X-Secret", "a\r\nInjected: 1"), "secret"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeNtfy, Topic: "a b"}}, "topic"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeNtfy, URL: "https://ntfy.sh/topic", Topic: "a"}}, "url"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeEmail, Host: "smtp.x.org", From: "a@x.org"}}, "to"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeEmail, Host: "smtp.x.org", From: "a@x.org\r\nBcc: b@y.org", To: []string{"b@x.org"}}}, "from"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeEmail, Host: "smtp.x.org", From: "a@x.org", To: []string{"b@x.org"},
			Security: "none", Username: "u"}, Secret: "p"}, "security"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeEmail, Host: "smtp.x.org", From: "a@x.org", To: []string{"b@x.org"},
			Username: "u"}}, "secret"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeSyslog, Host: "bad host"}}, "host"},
		{ChannelInput{ChannelFields: ChannelFields{Type: TypeSyslog, Host: "h", Protocol: "tls"}}, "protocol"},
		{ChannelInput{ChannelFields: ChannelFields{Type: "sms"}}, "type"},
	}
	for _, c := range cases {
		_, err := s.Save(context.Background(), Input{Channels: []ChannelInput{c.in}})
		var verr ValidationError
		if !errors.As(err, &verr) || verr["channels.0."+c.field] == "" {
			t.Errorf("%+v: want error on %s, got %v", c.in, c.field, err)
		}
	}
	_, err := s.Save(context.Background(), Input{Events: map[string]bool{"nope": true}, CooldownMinutes: 5000})
	var verr ValidationError
	if !errors.As(err, &verr) || verr["events"] == "" || verr["cooldownMinutes"] == "" {
		t.Fatalf("events/cooldown: %v", err)
	}
}

func TestWebhookAndCooldown(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	h := newHook(t)
	now := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(h.srv.URL+"/hook", "X-Webhook-Secret", "tok")},
		CooldownMinutes: 30}); err != nil {
		t.Fatal(err)
	}
	ev := Event{Type: EvScope, Key: "sc1", Scope: ScopeCluster, Title: "Étendue pleine", Text: "90 %"}
	s.Raise(ctx, ev)
	s.Raise(ctx, ev) // still there: no second message
	s.Wait()
	got := h.got()
	if len(got) != 1 {
		t.Fatalf("%d messages", len(got))
	}
	b := got[0]
	if b.Source != "leazone" || b.Event != EvScope || b.Key != "sc1" || b.Node != "dns1" || b.Resolved ||
		b.Severity != SevWarning || !strings.Contains(b.Summary, "Étendue pleine") || b.Content != b.Summary {
		t.Fatalf("body: %+v", b)
	}
	if h.headers[0].Get("X-Webhook-Secret") != "tok" || h.headers[0].Get("Content-Type") != "application/json" {
		t.Fatalf("headers: %v", h.headers[0])
	}
	s.Resolve(ctx, ev)
	s.Resolve(ctx, ev) // once
	s.Wait()
	if got = h.got(); len(got) != 2 || !got[1].Resolved || got[1].Severity != SevResolved {
		t.Fatalf("resolved: %+v", got)
	}
	// Back within the cooldown: held, then sent once the cooldown is over
	// if it is still there.
	s.Wait()
	now = now.Add(10 * time.Minute)
	s.Raise(ctx, ev)
	s.Resolve(ctx, ev) // not sent: its problem was not
	s.Raise(ctx, ev)
	s.Wait()
	if len(h.got()) != 2 {
		t.Fatalf("within the cooldown: %d", len(h.got()))
	}
	s.Wait()
	now = now.Add(21 * time.Minute)
	s.Raise(ctx, ev)
	s.Wait()
	if len(h.got()) != 3 {
		t.Fatalf("after the cooldown: %d", len(h.got()))
	}

	// One-off events: once per cooldown.
	role := Event{Type: EvRole, Key: "role", Title: "rôle"}
	s.Notify(ctx, role)
	s.Notify(ctx, role)
	s.Wait()
	if len(h.got()) != 4 {
		t.Fatalf("one-off: %d", len(h.got()))
	}

	// Disabled event type, then a secondary node for a cluster-wide event.
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(h.srv.URL+"/hook", "", "")},
		Events: map[string]bool{EvTLS: false}}); err != nil {
		t.Fatal(err)
	}
	s.Raise(ctx, Event{Type: EvTLS, Key: "https", Scope: ScopeCluster})
	s.Primary = func() bool { return false }
	s.Raise(ctx, Event{Type: EvForwarder, Key: "f1", Scope: ScopeCluster})
	s.Raise(ctx, Event{Type: EvPeer, Key: "p1", Scope: ScopeLocal})
	s.Wait()
	got = h.got()
	if len(got) != 5 || got[4].Event != EvPeer || got[4].Severity != SevWarning {
		t.Fatalf("filters: %+v", got)
	}
	// Once primary, a cluster-wide problem still there is sent.
	s.Primary = func() bool { return true }
	s.Raise(ctx, Event{Type: EvForwarder, Key: "f1", Scope: ScopeCluster})
	s.Wait()
	if len(h.got()) != 6 {
		t.Fatalf("after promotion: %d", len(h.got()))
	}
}

func TestWebhookErrorsAndRedirects(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	h := newHook(t)
	h.status = 500
	other := newHook(t)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/elsewhere" {
			w.WriteHeader(204)
			return
		}
		http.Redirect(w, r, other.srv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	set, err := s.Save(ctx, Input{Channels: []ChannelInput{
		webhookInput(h.srv.URL, "", ""),
		webhookInput(redirect.URL+"/away", "X-Secret", "tok"),
		webhookInput(redirect.URL+"/same", "X-Secret", "tok"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Test(ctx, set.Channels[0].ID); err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("500: %v", err)
	}
	if _, err := s.Test(ctx, set.Channels[1].ID); err == nil || !strings.Contains(err.Error(), "redirection") {
		t.Fatalf("redirect to another server: %v", err)
	}
	if len(other.got()) != 0 {
		t.Fatal("secret sent to another server")
	}
	if name, err := s.Test(ctx, set.Channels[2].ID); err != nil || name != "Chat" {
		t.Fatalf("redirect on the same server: %q %v", name, err)
	}
	if _, err := s.Test(ctx, "unknown"); !errors.Is(err, ErrUnknownChannel) {
		t.Fatalf("unknown channel: %v", err)
	}
}

func TestNtfy(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	var body map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Method != http.MethodPost {
			w.WriteHeader(404)
			return
		}
		auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&body)
	}))
	defer srv.Close()
	set, err := s.Save(ctx, Input{Channels: []ChannelInput{{ChannelFields: ChannelFields{Type: TypeNtfy, Enabled: true,
		URL: srv.URL + "/", Topic: "alertes"}, Secret: "tk_abc"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Test(ctx, set.Channels[0].ID); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tk_abc" || body["topic"] != "alertes" || body["title"] != "Test de notification Leazone" || body["priority"] != 3.0 {
		t.Fatalf("ntfy: %q %+v", auth, body)
	}
	s.Raise(ctx, Event{Type: EvWitness, Key: "w", Severity: SevCritical, Title: "Témoin", Text: "injoignable"})
	s.Wait()
	if body["priority"] != 5.0 || !strings.Contains(body["message"].(string), "injoignable") {
		t.Fatalf("critical: %+v", body)
	}
}

// A long message is cut to what the receiver accepts, at a whole character,
// and still names the node; the full text stays in the other fields.
func TestLongMessageCut(t *testing.T) {
	s := newService(t)
	h := newHook(t)
	text := strings.Repeat("é😀", 1500)
	m := Message{Title: "Titre", Text: text, Node: "dns1"}
	if err := s.sendWebhook(t.Context(), ChannelFields{URL: h.srv.URL}, "", m); err != nil {
		t.Fatal(err)
	}
	b := h.got()[0]
	if n := len(utf16.Encode([]rune(b.Content))); n > 2000 || n < 1990 || !utf8.ValidString(b.Content) ||
		!strings.HasPrefix(b.Content, "Titre\né😀") || !strings.HasSuffix(b.Content, "…\n(dns1)") || strings.Contains(b.Content, "\ufffd") {
		t.Fatalf("content of %d characters: %q", n, b.Content)
	}
	if b.Text != text || !strings.Contains(b.Summary, text) {
		t.Fatal("other fields cut")
	}
	if got := fit("", text, "\n(dns1)", maxNtfy, byteLen); len(got) > maxNtfy || len(got) < maxNtfy-10 || !utf8.ValidString(got) {
		t.Fatalf("ntfy: %d bytes", len(got))
	}
	if got := fit("a", "b", "c", 3, byteLen); got != "abc" {
		t.Fatalf("short text: %q", got)
	}
}
