package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is a minimal SMTP server: optional STARTTLS and AUTH PLAIN.
type fakeSMTP struct {
	ln       net.Listener
	tls      *tls.Config // nil: no STARTTLS
	implicit bool        // TLS from the first byte (port 465)
	mu       sync.Mutex
	auth     string // decoded AUTH PLAIN
	from     string
	rcpt     []string
	data     string
	tlsUsed  bool
}

func newFakeSMTP(t *testing.T, cfg *tls.Config, implicit bool) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, tls: cfg, implicit: implicit}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

// snap returns what the server received.
func (f *fakeSMTP) snap() (tlsUsed bool, data string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tlsUsed, f.data
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve(c net.Conn) {
	defer func() { c.Close() }()
	secure := false
	if f.implicit {
		tc := tls.Server(c, f.tls)
		if tc.Handshake() != nil {
			return
		}
		c, secure = tc, true
	}
	r := bufio.NewReader(c)
	say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch cmd {
		case "EHLO", "HELO":
			ext := []string{"250-fake"}
			if f.tls != nil && !secure {
				ext = append(ext, "250-STARTTLS")
			}
			ext = append(ext, "250 AUTH PLAIN")
			say(strings.Join(ext, "\r\n"))
		case "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, f.tls)
			if tc.Handshake() != nil {
				return
			}
			c, r, secure = tc, bufio.NewReader(tc), true
		case "AUTH":
			parts := strings.Fields(line)
			raw, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
			f.mu.Lock()
			f.auth = string(raw)
			f.mu.Unlock()
			say("235 ok")
		case "MAIL":
			f.mu.Lock()
			f.from, f.tlsUsed = line, secure
			f.mu.Unlock()
			say("250 ok")
		case "RCPT":
			f.mu.Lock()
			f.rcpt = append(f.rcpt, line)
			f.mu.Unlock()
			say("250 ok")
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// testTLS returns a server configuration (certificate valid for
// 127.0.0.1) and a client configuration trusting it.
func testTLS(t *testing.T) (server, client *tls.Config) {
	ts := httptest.NewTLSServer(nil)
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	return &tls.Config{Certificates: ts.TLS.Certificates}, &tls.Config{RootCAs: pool}
}

func TestEmailSTARTTLS(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	srvTLS, cliTLS := testTLS(t)
	s.TLS = cliTLS
	f := newFakeSMTP(t, srvTLS, false)
	_, err := s.Save(ctx, Input{Channels: []ChannelInput{{ChannelFields: ChannelFields{Type: TypeEmail, Enabled: true,
		Host: "127.0.0.1", Port: f.port(), Security: "starttls", Username: "bot", From: "Leazone <leazone@example.org>",
		To: []string{"a@example.org", "b@example.org"}}, Secret: "pa55"}}})
	if err != nil {
		t.Fatal(err)
	}
	s.Raise(ctx, Event{Type: EvBackup, Key: "auto", Title: "Sauvegarde automatique en échec", Text: "disque plein"})
	s.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.tlsUsed || f.auth != "\x00bot\x00pa55" || f.from != "MAIL FROM:<leazone@example.org>" || len(f.rcpt) != 2 {
		t.Fatalf("session: tls=%v auth=%q from=%q rcpt=%v", f.tlsUsed, f.auth, f.from, f.rcpt)
	}
	head, body, _ := strings.Cut(f.data, "\r\n\r\n")
	dec, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if !strings.Contains(head, "Subject: =?utf-8?q?") || !strings.Contains(head, "To: a@example.org, b@example.org") ||
		!strings.Contains(string(dec), "disque plein") || !strings.Contains(string(dec), "Nœud : dns1") {
		t.Fatalf("message:\n%s\n%s", head, dec)
	}
}

func TestEmailImplicitTLSAndPlain(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	srvTLS, cliTLS := testTLS(t)
	s.TLS = cliTLS
	tlsSrv := newFakeSMTP(t, srvTLS, true)
	plain := newFakeSMTP(t, nil, false)
	set, err := s.Save(ctx, Input{Channels: []ChannelInput{
		{ChannelFields: ChannelFields{Type: TypeEmail, Host: "127.0.0.1", Port: tlsSrv.port(), Security: "tls",
			From: "leazone@example.org", To: []string{"a@example.org"}}},
		{ChannelFields: ChannelFields{Type: TypeEmail, Host: "127.0.0.1", Port: plain.port(), Security: "none",
			From: "leazone@example.org", To: []string{"a@example.org"}}},
		// STARTTLS required but not offered: refused, nothing sent in clear.
		{ChannelFields: ChannelFields{Type: TypeEmail, Host: "127.0.0.1", Port: plain.port(), Security: "starttls",
			From: "leazone@example.org", To: []string{"a@example.org"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for i, wantErr := range []bool{false, false, true} {
		_, err := s.Test(ctx, set.Channels[i].ID)
		if (err != nil) != wantErr {
			t.Fatalf("channel %d: %v", i, err)
		}
	}
	used, data := tlsSrv.snap()
	_, plainData := plain.snap()
	if !used || !strings.Contains(data, "Test de notification") || plainData == "" {
		t.Fatalf("tls=%v data=%q plain=%q", used, data, plainData)
	}
}

func TestSyslogUDPAndTCP(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tcpGot := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		n, _ := r.ReadString(' ')
		size, _ := strconv.Atoi(strings.TrimSpace(n))
		buf := make([]byte, size)
		_, _ = io.ReadFull(r, buf)
		tcpGot <- string(buf)
	}()
	set, err := s.Save(ctx, Input{Channels: []ChannelInput{
		{ChannelFields: ChannelFields{Type: TypeSyslog, Enabled: true, Host: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port}},
		{ChannelFields: ChannelFields{Type: TypeSyslog, Enabled: true, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
			Protocol: "tcp"}},
	}})
	if err != nil || set.Channels[0].Protocol != "udp" {
		t.Fatalf("%+v %v", set, err)
	}
	s.Now = func() time.Time { return time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC) }
	s.Raise(ctx, Event{Type: EvForwarder, Key: "f", Title: "Redirecteur en panne", Text: "9.9.9.9\nne répond plus"})
	s.Wait()
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	want := "<28>1 2026-03-04T05:06:07.000000Z dns1 leazone - dns.forwarder - \ufeffRedirecteur en panne : 9.9.9.9 ne répond plus"
	if got := string(buf[:n]); got != want {
		t.Fatalf("udp:\n got %q\nwant %q", got, want)
	}
	select {
	case got := <-tcpGot:
		if got != want {
			t.Fatalf("tcp: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no TCP message")
	}
	// A resolved problem is a notice.
	s.Resolve(ctx, Event{Type: EvForwarder, Key: "f", Title: "Redirecteur rétabli", Text: "ok"})
	s.Wait()
	n, _, _ = pc.ReadFrom(buf)
	if !strings.HasPrefix(string(buf[:n]), "<29>1 ") || !strings.Contains(string(buf[:n]), "Résolu : Redirecteur rétabli") {
		t.Fatalf("resolved: %q", buf[:n])
	}
}
