package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// sendTimeout bounds one delivery (connection, TLS, answer).
	sendTimeout = 20 * time.Second
	// maxAnswer is how much of an HTTP answer is read (then dropped).
	maxAnswer = 64 << 10
	// maxRedirects: a webhook may move (same server only, see checkRedirect).
	maxRedirects = 3
)

// newHTTPClient returns the client of webhooks and ntfy: timeouts, a
// bounded answer, the proxy of the environment (outbound Internet access
// often goes through one), redirects kept on the same scheme and server.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: sendTimeout,
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  15 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
			IdleConnTimeout:        30 * time.Second,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: checkRedirect,
	}
}

// checkRedirect follows a redirect only to the same scheme and server: the
// secret header (custom, so kept by Go on any redirect) must not reach
// another server, nor travel in clear after an https address.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("trop de redirections")
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
		return fmt.Errorf("redirection vers %s://%s refusée (même serveur seulement)", req.URL.Scheme, req.URL.Host)
	}
	return nil
}

func (s *Service) client() *http.Client {
	s.httpOnce.Do(func() {
		if s.HTTP == nil {
			s.HTTP = newHTTPClient()
		}
	})
	return s.HTTP
}

// post sends a JSON body and checks for a 2xx answer.
func (s *Service) post(ctx context.Context, addr string, body any, headers map[string]string, basic []string) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return errors.New("adresse http:// ou https:// attendue")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Leazone")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if basic != nil {
		req.SetBasicAuth(basic[0], basic[1])
	}
	resp, err := s.client().Do(req)
	if err != nil {
		var uerr interface{ Unwrap() error }
		if errors.As(err, &uerr) && uerr.Unwrap() != nil {
			err = uerr.Unwrap() // without the method and address (may carry a token)
		}
		return fmt.Errorf("envoi impossible : %w", err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode/100 != 2 {
		if repeats(string(answer), req, body, basic) {
			answer = nil
		}
		return fmt.Errorf("le serveur a répondu %s%s", resp.Status, excerpt(answer))
	}
	return nil
}

// repeats tells whether an answer holds a part of what is hidden in the
// settings (address, topic, header): the error is shown and logged.
func repeats(answer string, req *http.Request, body any, basic []string) bool {
	hidden := strings.FieldsFunc(req.URL.EscapedPath()+"/"+req.URL.Path+"/"+req.URL.RawQuery, func(r rune) bool { return strings.ContainsRune("/?&=;", r) })
	for _, vs := range req.URL.Query() {
		hidden = append(hidden, vs...)
	}
	for _, vs := range req.Header {
		for _, v := range vs {
			hidden = append(hidden, strings.Fields(v)...)
		}
	}
	if m, ok := body.(map[string]any); ok {
		topic, _ := m["topic"].(string)
		hidden = append(hidden, topic)
	}
	return slices.ContainsFunc(append(hidden, basic...), func(v string) bool {
		return len(v) >= 6 && v != "Leazone" && v != "application/json" && strings.Contains(answer, v)
	})
}

// excerpt returns the start of an error answer, on one line.
func excerpt(b []byte) string {
	t := strings.Join(strings.Fields(strings.ToValidUTF8(string(b), "")), " ")
	if t == "" {
		return ""
	}
	if len(t) > 200 {
		t = t[:200]
		for !utf8.ValidString(t) {
			t = t[:len(t)-1]
		}
		t += "…"
	}
	return " (" + t + ")"
}

// ---- webhook ----

// webhookBody is the JSON posted. "text" (Slack, Mattermost, Rocket.Chat)
// and "content" (Discord) let chat tools show the message as it is.
type webhookBody struct {
	Source string `json:"source"`
	Message
	Summary string `json:"text"`
	Content string `json:"content"`
	// Discord: the message mentions nobody, whatever it holds.
	AllowedMentions struct {
		Parse []string `json:"parse"`
	} `json:"allowed_mentions"`
}

var massMention = regexp.MustCompile(`(?i)@(channel|all|here|everyone)\b`)

// chatText keeps the text of a message from being read as markup by a chat
// tool: no link under another name nor mention of a whole channel. An error
// may repeat what another server sent.
func chatText(t string) string {
	t = strings.NewReplacer("&", "&amp;", "<", "&lt;").Replace(t)
	return massMention.ReplaceAllString(t, "@\u200b$1")
}

func summary(m Message) string {
	return m.Title + "\n" + m.Text + "\n(" + m.Node + ")"
}

// Longest texts accepted: a longer one is refused by Discord, and made a file
// by ntfy, when its server takes files. Discord counts characters; UTF-16
// units are never fewer.
const (
	maxDiscord = 2000
	maxNtfy    = 4096 // bytes
)

func utf16Len(t string) int {
	n := 0
	for _, r := range t {
		n += utf16.RuneLen(r)
	}
	return n
}

func byteLen(t string) int { return len(t) }

// fit cuts text, at a whole character, so that head + text + tail counts at
// most limit (as size counts).
func fit(head, text, tail string, limit int, size func(string) int) string {
	text = strings.ToValidUTF8(text, "\ufffd")
	if size(head+text+tail) <= limit {
		return head + text + tail
	}
	left := limit - size(head) - size(tail) - size("…")
	end := 0
	for i, r := range text {
		if left -= size(string(r)); left < 0 {
			break
		}
		end = i + utf8.RuneLen(r)
	}
	return head + text[:end] + "…" + tail
}

func (s *Service) sendWebhook(ctx context.Context, f ChannelFields, secret string, m Message) error {
	var h map[string]string
	if f.Header != "" && secret != "" {
		h = map[string]string{f.Header: secret}
	}
	body := webhookBody{Source: "leazone", Message: m, Summary: chatText(summary(m)),
		Content: fit(m.Title+"\n", m.Text, "\n("+m.Node+")", maxDiscord, utf16Len)}
	body.AllowedMentions.Parse = []string{}
	return s.post(ctx, f.URL, body, h, nil)
}

// ---- ntfy ----

// sendNtfy publishes as JSON to the root of the server (UTF-8 title
// without header encoding). A token "user:password" is sent as basic auth.
func (s *Service) sendNtfy(ctx context.Context, f ChannelFields, secret string, m Message) error {
	body := map[string]any{"topic": f.Topic, "title": m.Title, "message": fit("", m.Text, "\n("+m.Node+")", maxNtfy, byteLen)}
	switch {
	case m.Resolved:
		body["priority"], body["tags"] = 3, []string{"white_check_mark"}
	case m.Severity == SevInfo:
		body["priority"], body["tags"] = 3, []string{"bell"}
	case m.Severity == SevCritical:
		body["priority"], body["tags"] = 5, []string{"rotating_light"}
	default:
		body["priority"], body["tags"] = 4, []string{"warning"}
	}
	var h map[string]string
	var basic []string
	if user, pass, ok := strings.Cut(secret, ":"); ok {
		basic = []string{user, pass}
	} else if secret != "" {
		h = map[string]string{"Authorization": "Bearer " + secret}
	}
	return s.post(ctx, f.URL+"/", body, h, basic)
}

// ---- e-mail ----

func (s *Service) tlsConfig(host string) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.TLS != nil {
		c = s.TLS.Clone()
	}
	c.ServerName = host
	return c
}

// maxSMTPAnswers is all an SMTP server may send during a delivery (TLS
// certificates included): net/smtp reads its answers whole, however long.
const maxSMTPAnswers = 256 << 10

// limitedConn is a connection that reads at most left bytes.
type limitedConn struct {
	net.Conn
	left int
}

func (c *limitedConn) Read(b []byte) (int, error) {
	if c.left <= 0 {
		return 0, errors.New("réponse du serveur trop longue")
	}
	n, err := c.Conn.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

// sendEmail sends a plain text message through an SMTP server: implicit
// TLS (465), STARTTLS required (587), or no encryption (25, without
// account). net/smtp refuses to send a password over a clear connection.
func (s *Service) sendEmail(ctx context.Context, f ChannelFields, password string, m Message) error {
	addr := net.JoinHostPort(f.Host, strconv.Itoa(f.Port))
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("connexion au serveur SMTP impossible : %w", err)
	}
	// Under the TLS layer, so that it holds after STARTTLS too.
	conn = &limitedConn{Conn: conn, left: maxSMTPAnswers}
	if f.Security == "tls" {
		tc := tls.Client(conn, s.tlsConfig(f.Host))
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			conn.Close()
			return fmt.Errorf("connexion au serveur SMTP impossible : %w", err)
		}
		conn = tc
	}
	deadline, _ := ctx.Deadline()
	if deadline.IsZero() {
		deadline = time.Now().Add(sendTimeout)
	}
	_ = conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, f.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("SMTP : %w", err)
	}
	defer c.Close()
	if err := c.Hello(heloName(s.Node)); err != nil {
		return fmt.Errorf("SMTP EHLO : %w", err)
	}
	if f.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("le serveur SMTP ne propose pas STARTTLS")
		}
		if err := c.StartTLS(s.tlsConfig(f.Host)); err != nil {
			return fmt.Errorf("SMTP STARTTLS : %w", err)
		}
	}
	if f.Username != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("le serveur SMTP ne propose pas d'authentification")
		}
		if err := c.Auth(smtp.PlainAuth("", f.Username, password, f.Host)); err != nil {
			return fmt.Errorf("SMTP authentification refusée : %w", err)
		}
	}
	from, err := mail.ParseAddress(f.From)
	if err != nil {
		return fmt.Errorf("expéditeur invalide : %w", err)
	}
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("SMTP expéditeur refusé : %w", err)
	}
	for _, to := range f.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("SMTP destinataire %s refusé : %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA : %w", err)
	}
	if _, err := w.Write(buildMail(f, from, m)); err != nil {
		return fmt.Errorf("SMTP : %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("SMTP message refusé : %w", err)
	}
	_ = c.Quit() // accepted already: not to send again
	return nil
}

// heloName is the name given in EHLO: the node name when it is a valid
// host name.
func heloName(node string) string {
	if hostRe.MatchString(node) {
		return node
	}
	return "leazone"
}

// buildMail formats the message (UTF-8, quoted-printable body). Every
// value comes from validated settings or from Leazone: no header injection.
func buildMail(f ChannelFields, from *mail.Address, m Message) []byte {
	var b bytes.Buffer
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := "leazone"
	if _, d, ok := strings.Cut(from.Address, "@"); ok {
		domain = d
	}
	subject := "[Leazone] " + m.Title
	if m.Resolved {
		subject = "[Leazone] Résolu : " + m.Title
	}
	fmt.Fprintf(&b, "From: %s\r\n", from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(f.To, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", m.Time.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id), domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	body := m.Text + "\n\nNœud : " + m.Node + "\nDate : " + m.Time.Format("2006-01-02 15:04:05 MST") + "\nÉvénement : " + m.Event + "\n"
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	return b.Bytes()
}

// ---- syslog ----

// Syslog severities (RFC 5424) and facility (daemon).
const (
	sysWarning  = 4
	sysNotice   = 5
	sysInfo     = 6
	sysCritical = 2
	sysDaemon   = 3
	// maxDatagram: what every receiver accepts in UDP (RFC 5426 says 2048 should be).
	maxDatagram = 2048
)

// syslogLine formats an RFC 5424 message.
func syslogLine(m Message) string {
	sev := sysWarning
	switch {
	case m.Resolved:
		sev = sysNotice
	case m.Severity == SevInfo:
		sev = sysInfo
	case m.Severity == SevCritical:
		sev = sysCritical
	}
	host := printable(m.Node, 255)
	msgid := printable(m.Event, 32)
	text := m.Title + " : " + m.Text
	if m.Resolved {
		text = "Résolu : " + text
	}
	text = strings.Join(strings.Fields(text), " ")
	// PRI VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG (BOM: UTF-8)
	return fmt.Sprintf("<%d>1 %s %s leazone - %s - \ufeff%s", sysDaemon*8+sev,
		m.Time.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), host, msgid, text)
}

// printable keeps the visible ASCII characters (RFC 5424 header fields).
func printable(v string, max int) string {
	var b strings.Builder
	for _, r := range v {
		if r > 32 && r < 127 && b.Len() < max {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// sendSyslog sends one message: a datagram in UDP, octet counting framing
// (RFC 6587) in TCP.
func (s *Service) sendSyslog(ctx context.Context, f ChannelFields, m Message) error {
	addr := net.JoinHostPort(f.Host, strconv.Itoa(f.Port))
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, f.Protocol, addr)
	if err != nil {
		return fmt.Errorf("syslog : connexion impossible : %w", err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if deadline.IsZero() {
		deadline = time.Now().Add(sendTimeout)
	}
	_ = conn.SetDeadline(deadline)
	line := syslogLine(m)
	if f.Protocol == "udp" {
		if len(line) > maxDatagram {
			line = line[:maxDatagram]
			for !utf8.ValidString(line) {
				line = line[:len(line)-1]
			}
		}
		_, err = io.WriteString(conn, line)
	} else {
		_, err = fmt.Fprintf(conn, "%d %s", len(line), line)
	}
	if err != nil {
		return fmt.Errorf("syslog : %w", err)
	}
	return nil
}
