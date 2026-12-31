// Package notify tells the administrators when something goes wrong
// (failover, full DHCP scope, forwarder down, certificate about to
// expire...) through webhooks, ntfy, e-mail or syslog.
//
// The settings live in the replicated settings table (key "notify"), so
// they reach the other node and the backups without a table of their own.
// Secrets (webhook header value, ntfy token, SMTP password) are sealed with
// the data key, shared by the nodes, and never returned by the API. The
// address of a webhook and an ntfy topic, often all it takes to post, are only
// returned masked.
package notify

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

// SettingsKey is the key of the settings (replicated settings table).
const SettingsKey = "notify"

// Channel types.
const (
	TypeWebhook = "webhook"
	TypeNtfy    = "ntfy"
	TypeEmail   = "email"
	TypeSyslog  = "syslog"
)

// Event types.
const (
	EvFailover  = "cluster.failover"
	EvRole      = "cluster.role"
	EvPeer      = "cluster.peer"
	EvWitness   = "cluster.witness"
	EvScope     = "dhcp.scope"
	EvForwarder = "dns.forwarder"
	EvTLS       = "tls.expiry"
	EvBlocklist = "blocking.update"
	EvBackup    = "backup.failed"
	EvUpdate    = "system.update"
	EvDevice    = "dhcp.device"
	EvDisk      = "system.disk"
	EvLocked    = "security.locked"
	EvAdmin     = "security.admin"
	EvToken     = "security.token"
	EvAudit     = "system.audit"
	EvOtherDHCP = "dhcp.other"
)

// EventType describes an event offered in the UI.
type EventType struct {
	Type  string `json:"type"`
	Title string `json:"title"`
	Help  string `json:"help"`
	// Resolves: a second message tells when the problem is over.
	Resolves bool `json:"resolves"`
}

// EventTypes lists the events (display order).
var EventTypes = []EventType{
	{EvFailover, "Bascule haute disponibilité", "Ce nœud devient primaire parce que l'autre ne répond plus.", false},
	{EvRole, "Changement de rôle", "Un nœud devient primaire ou ne l'est plus (rebascule, promotion manuelle…).", false},
	{EvPeer, "Autre nœud injoignable", "Ce nœud ne reçoit plus de nouvelles de l'autre nœud du cluster.", true},
	{EvWitness, "Témoin injoignable", "Le primaire n'arrive plus à joindre le témoin.", true},
	{EvScope, "Étendue DHCP presque pleine", "Le remplissage d'une étendue dépasse son seuil d'alerte.", true},
	{EvOtherDHCP, "Autre serveur DHCP sur le réseau", "Un appareil a choisi un serveur DHCP qui n'est pas Leazone : box, routeur ou machine mal réglée.", true},
	{EvForwarder, "Redirecteur DNS en panne", "Un redirecteur ne répond plus depuis 2 minutes.", true},
	{EvTLS, "Certificat HTTPS bientôt expiré", "Le certificat expire dans moins de 14 jours.", true},
	{EvBlocklist, "Liste de blocage pas à jour", "Le téléchargement d'une liste de blocage a échoué.", true},
	{EvBackup, "Sauvegarde automatique en échec", "La sauvegarde quotidienne n'a pas pu être écrite ou envoyée, ou une copie relue ne peut pas être restaurée.", true},
	{EvDisk, "Disque presque plein", "Il reste trop peu de place sur le disque des données : les journaux DNS et DHCP sont suspendus.", true},
	{EvLocked, "Connexion bloquée", "Trop de mots de passe ou de codes faux pour un compte ou depuis une adresse. Un message par heure au plus.", false},
	{EvAdmin, "Nouvel administrateur", "Un compte vient de recevoir le rôle administrateur.", false},
	{EvToken, "Jeton d'API bientôt expiré", "Un jeton d'API expire dans moins de 7 jours.", false},
	{EvAudit, "Journal d'audit presque plein", "Le journal d'audit approche de sa taille maximale : les lignes les plus anciennes seront effacées.", true},
	{EvDevice, "Nouvel appareil sur le réseau", "Un appareil jamais vu prend une adresse DHCP (pas ceux qui ont une réservation). Désactivé au départ : bavard sur un réseau invités.", false},
	{EvUpdate, "Nouvelle version disponible", "Une nouvelle version de Leazone est publiée (vérification quotidienne).", false},
}

func knownEvent(t string) bool {
	for _, e := range EventTypes {
		if e.Type == t {
			return true
		}
	}
	return false
}

// Limits.
const (
	MaxChannels     = 10
	MaxRecipients   = 10
	DefaultCooldown = 30 // minutes
	maxSecret       = 500
	maxURL          = 500
)

// ChannelFields are the settings of a channel (no secret). Only the fields
// of its type are used.
type ChannelFields struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Webhook: address and the header carrying the secret (optional).
	// ntfy: server address (https://ntfy.sh by default).
	URL    string `json:"url,omitempty"`
	Header string `json:"header,omitempty"`
	// ntfy
	Topic string `json:"topic,omitempty"`
	// E-mail (SMTP server) and syslog (host:port).
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Security string   `json:"security,omitempty"` // e-mail: starttls | tls | none
	Username string   `json:"username,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	Protocol string   `json:"protocol,omitempty"` // syslog: udp | tcp
}

// sameDestination reports whether a and b send to the same server, account
// and header, with the same transport security.
func sameDestination(a, b ChannelFields) bool {
	return a.Type == b.Type && a.URL == b.URL && a.Header == b.Header && a.Host == b.Host && a.Port == b.Port &&
		a.Security == b.Security && a.Username == b.Username
}

// storedChannel is a channel as saved, its secret sealed.
type storedChannel struct {
	ChannelFields
	SecretEnc string `json:"secretEnc,omitempty"`
}

// maskURL hides what may be a secret in the address of a webhook: for most chat
// tools, the address is all it takes to post.
func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "…"
	}
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" && strings.Trim(u.Path, "/") == "" {
		return raw
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// maskTopic hides most of an ntfy topic: it stands for a password on a public
// server.
func maskTopic(t string) string {
	if len(t) > 6 {
		return t[:3] + "…"
	}
	return "…"
}

// masked hides what may be a secret in the settings of a channel, and tells
// whether something is hidden. Save takes such a value as the one it hides.
func (f ChannelFields) masked() (ChannelFields, bool) {
	raw := f
	switch f.Type {
	case TypeWebhook:
		f.URL = maskURL(f.URL)
	case TypeNtfy:
		f.Topic = maskTopic(f.Topic)
	}
	return f, f.URL != raw.URL || f.Topic != raw.Topic
}

// unmask puts back the values of the saved channel o that in sends as they
// were shown.
func unmask(in ChannelFields, o ChannelFields) ChannelFields {
	if in.Type != o.Type {
		return in
	}
	m, _ := o.masked()
	switch in.Type {
	case TypeWebhook:
		if strings.TrimSpace(in.URL) == m.URL {
			in.URL = o.URL
		}
	case TypeNtfy:
		// Not for another server: it would learn the topic.
		if strings.TrimSpace(in.Topic) == m.Topic && strings.TrimSuffix(strings.TrimSpace(in.URL), "/") == o.URL {
			in.Topic = o.Topic
		}
	}
	return in
}

// MaskJSON masks the channels found in decoded JSON (changes of the settings
// kept elsewhere: audit log of the earlier versions, cluster conflicts).
func MaskJSON(v any) {
	switch x := v.(type) {
	case map[string]any:
		typ, _ := x["type"].(string)
		if u, ok := x["url"].(string); ok && typ == TypeWebhook {
			x["url"] = maskURL(u)
		}
		if t, ok := x["topic"].(string); ok && typ == TypeNtfy && !strings.Contains(t, "…") {
			x["topic"] = maskTopic(t)
		}
		for _, in := range x {
			MaskJSON(in)
		}
	case []any:
		for _, in := range x {
			MaskJSON(in)
		}
	}
}

// ChannelView is a channel as returned by the API: never the secret.
type ChannelView struct {
	ChannelFields
	SecretSet bool `json:"secretSet"`
	// Masked: the address (webhook) or the topic (ntfy) is shown in part.
	Masked bool `json:"masked"`
}

// ChannelInput is a channel sent by the UI. An empty secret keeps the
// saved one (same id and type); ClearSecret removes it.
type ChannelInput struct {
	ChannelFields
	Secret      string `json:"secret,omitempty"`
	ClearSecret bool   `json:"clearSecret,omitempty"`
}

// config is stored as JSON under SettingsKey.
type config struct {
	Channels []storedChannel `json:"channels"`
	// Events: a type missing from the map is on (new types are on by
	// default), except those of offByDefault.
	Events          map[string]bool `json:"events,omitempty"`
	CooldownMinutes int             `json:"cooldownMinutes,omitempty"`
}

// offByDefault are the events off until the admin turns them on (noisy).
var offByDefault = map[string]bool{EvDevice: true}

func (c config) enabled(event string) bool {
	on, ok := c.Events[event]
	if !ok {
		return !offByDefault[event]
	}
	return on
}

func (c config) cooldown() time.Duration {
	if c.CooldownMinutes <= 0 {
		return DefaultCooldown * time.Minute
	}
	return time.Duration(c.CooldownMinutes) * time.Minute
}

// Settings is the view of the settings (no secret).
type Settings struct {
	Channels        []ChannelView   `json:"channels"`
	Events          map[string]bool `json:"events"`
	CooldownMinutes int             `json:"cooldownMinutes"`
	// SecretChanged is set by Save: something that the view hides is new (a
	// secret, the end of an address).
	SecretChanged bool `json:"-"`
}

// Input is what the UI sends: the whole list of channels.
type Input struct {
	Channels        []ChannelInput  `json:"channels"`
	Events          map[string]bool `json:"events"`
	CooldownMinutes int             `json:"cooldownMinutes"`
}

// ValidationError lists invalid fields ("channels.0.url": message).
type ValidationError map[string]string

func (e ValidationError) Error() string { return "réglages des notifications invalides" }

// Service stores the settings and sends the notifications.
type Service struct {
	DB  *store.DB
	Box *secrets.Box
	Log *slog.Logger
	// Node is the name of this node, shown in the messages.
	Node string
	// Primary tells whether this node sends the events that concern the
	// whole cluster (see Scope). nil: single node, always.
	Primary func() bool
	// HTTP sends webhooks and ntfy messages (newHTTPClient by default).
	HTTP *http.Client
	// TLS, when set, is the base TLS configuration of the SMTP connections
	// (tests: a private root).
	TLS *tls.Config
	Now func() time.Time

	httpOnce sync.Once
	mu       sync.Mutex
	states   map[string]*state
	heldRole *roleEvent // last change of role, not told yet (role)
	toldRole *bool      // role given by the last message, nil = none
	// Deliveries (queue.go).
	queue    []*delivery               // oldest first
	channels map[string]*ChannelStatus // by channel ID
	timer    *time.Timer
	wg       sync.WaitGroup
}

// New returns a service.
func New(db *store.DB, box *secrets.Box, node string, log *slog.Logger) *Service {
	return &Service{DB: db, Box: box, Node: node, Log: log}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) load(ctx context.Context) (config, error) {
	var c config
	_, err := s.DB.GetSetting(ctx, SettingsKey, &c)
	return c, err
}

func aad(id string) string { return "notify:" + id }

func view(c config) Settings {
	out := Settings{Channels: []ChannelView{}, Events: map[string]bool{}, CooldownMinutes: int(c.cooldown() / time.Minute)}
	for _, ch := range c.Channels {
		f, masked := ch.ChannelFields.masked()
		if f.To == nil && f.Type == TypeEmail {
			f.To = []string{}
		}
		out.Channels = append(out.Channels, ChannelView{ChannelFields: f, SecretSet: ch.SecretEnc != "", Masked: masked})
	}
	for _, e := range EventTypes {
		out.Events[e.Type] = c.enabled(e.Type)
	}
	return out
}

// Settings returns the saved settings (defaults when none).
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	c, err := s.load(ctx)
	if err != nil {
		return Settings{}, err
	}
	return view(c), nil
}

// Save checks and stores the settings.
func (s *Service) Save(ctx context.Context, in Input) (Settings, error) {
	cur, err := s.load(ctx)
	if err != nil {
		return Settings{}, err
	}
	old := map[string]storedChannel{}
	for _, ch := range cur.Channels {
		old[ch.ID] = ch
	}
	errs := ValidationError{}
	if len(in.Channels) > MaxChannels {
		errs["channels"] = fmt.Sprintf("%d canaux au maximum", MaxChannels)
	}
	c := config{Channels: []storedChannel{}, Events: map[string]bool{}, CooldownMinutes: in.CooldownMinutes}
	if c.CooldownMinutes == 0 {
		c.CooldownMinutes = DefaultCooldown
	}
	if c.CooldownMinutes < 1 || c.CooldownMinutes > 1440 {
		errs["cooldownMinutes"] = "entre 1 et 1440 minutes"
	}
	for t, on := range in.Events {
		if !knownEvent(t) {
			errs["events"] = fmt.Sprintf("événement inconnu : %q", t)
			continue
		}
		c.Events[t] = on
	}
	seen := map[string]bool{}
	for i, chIn := range in.Channels {
		p := fmt.Sprintf("channels.%d.", i)
		if o, ok := old[strings.TrimSpace(chIn.ID)]; ok {
			chIn.ChannelFields = unmask(chIn.ChannelFields, o.ChannelFields)
		}
		f, ferrs := validateChannel(chIn.ChannelFields)
		for k, v := range ferrs {
			errs[p+k] = v
		}
		prev, known := old[f.ID]
		if f.ID == "" || !known || seen[f.ID] {
			f.ID = ids.New()
			known = false
		}
		seen[f.ID] = true
		secret := strings.TrimSpace(chIn.Secret)
		st := storedChannel{ChannelFields: f}
		switch {
		case len(secret) > maxSecret || strings.ContainsAny(secret, "\r\n\x00"):
			errs[p+"secret"] = "valeur secrète invalide"
		case secret != "" && known && s.sameSecret(prev, secret):
			st.SecretEnc = prev.SecretEnc
		case secret != "":
			st.SecretEnc = s.Box.Seal([]byte(secret), aad(f.ID))
		case !chIn.ClearSecret && known && sameDestination(prev.ChannelFields, f):
			// Kept only for the same destination: a saved password or
			// token (never shown) must not follow a new address, or a
			// downgrade to plain text, to a server of someone else.
			st.SecretEnc = prev.SecretEnc
		}
		// What needs the secret.
		switch {
		case f.Type == TypeWebhook && f.Header != "" && st.SecretEnc == "":
			errs[p+"secret"] = "indiquez la valeur de l'en-tête"
		case f.Type == TypeWebhook && f.Header == "" && st.SecretEnc != "":
			errs[p+"header"] = "indiquez le nom de l'en-tête qui porte le secret"
		case f.Type == TypeEmail && f.Username != "" && st.SecretEnc == "":
			errs[p+"secret"] = "indiquez le mot de passe"
		case f.Type == TypeEmail && f.Username == "":
			st.SecretEnc = "" // no account, no password
		case f.Type == TypeSyslog:
			st.SecretEnc = ""
		}
		c.Channels = append(c.Channels, st)
	}
	if len(errs) > 0 {
		return Settings{}, errs
	}
	if err := s.DB.PutSetting(ctx, SettingsKey, c); err != nil {
		return Settings{}, err
	}
	out := view(c)
	for _, ch := range c.Channels {
		prev, ok := old[ch.ID]
		out.SecretChanged = out.SecretChanged || ok && (ch.SecretEnc != prev.SecretEnc || ch.URL != prev.URL || ch.Topic != prev.Topic)
	}
	return out, nil
}

// sameSecret tells whether secret is the one ch has already.
func (s *Service) sameSecret(ch storedChannel, secret string) bool {
	if ch.SecretEnc == "" {
		return false
	}
	cur, err := s.Box.Open(ch.SecretEnc, aad(ch.ID))
	return err == nil && string(cur) == secret
}

var (
	topicRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	headerRe = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}$`)
	hostRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// Headers a webhook secret must not replace.
var reservedHeaders = map[string]bool{"host": true, "content-type": true, "content-length": true, "transfer-encoding": true,
	"connection": true, "user-agent": true, "te": true, "trailer": true, "upgrade": true, "proxy-authorization": true,
	"cookie": true, "expect": true, "keep-alive": true}

var channelTitles = map[string]string{TypeWebhook: "Webhook", TypeNtfy: "ntfy", TypeEmail: "E-mail", TypeSyslog: "Syslog"}

// validateChannel normalizes the fields of a channel (keys of the errors
// relative to the channel).
func validateChannel(in ChannelFields) (ChannelFields, map[string]string) {
	errs := map[string]string{}
	f := ChannelFields{ID: strings.TrimSpace(in.ID), Type: in.Type, Name: strings.TrimSpace(in.Name), Enabled: in.Enabled}
	title, ok := channelTitles[f.Type]
	if !ok {
		errs["type"] = "type de canal inconnu"
		return f, errs
	}
	if f.Name == "" {
		f.Name = title
	}
	if len([]rune(f.Name)) > 60 || strings.ContainsAny(f.Name, "\r\n") {
		errs["name"] = "60 caractères au maximum, sur une ligne"
	}
	switch f.Type {
	case TypeWebhook:
		f.URL = strings.TrimSpace(in.URL)
		if msg := checkURL(f.URL); msg != "" {
			errs["url"] = msg
		}
		f.Header = strings.TrimSpace(in.Header)
		if f.Header != "" && (!headerRe.MatchString(f.Header) || reservedHeaders[strings.ToLower(f.Header)]) {
			errs["header"] = "nom d'en-tête invalide (ex. Authorization, X-Webhook-Secret)"
		}
	case TypeNtfy:
		f.URL = strings.TrimSuffix(strings.TrimSpace(in.URL), "/")
		if f.URL == "" {
			f.URL = "https://ntfy.sh"
		}
		if msg := checkURL(f.URL); msg != "" {
			errs["url"] = msg
		} else if u, _ := url.Parse(f.URL); u.Path != "" || u.RawQuery != "" {
			errs["url"] = "adresse du serveur seule, sans chemin (ex. https://ntfy.sh)"
		}
		f.Topic = strings.TrimSpace(in.Topic)
		if strings.Contains(f.Topic, "…") {
			errs["topic"] = "sujet masqué : saisissez-le en entier"
		} else if !topicRe.MatchString(f.Topic) {
			errs["topic"] = "sujet invalide : lettres, chiffres, - et _ (64 au maximum)"
		}
	case TypeEmail:
		f.Host = strings.ToLower(strings.TrimSpace(in.Host))
		if !validHost(f.Host) {
			errs["host"] = "serveur SMTP invalide (nom ou adresse IP)"
		}
		f.Security = in.Security
		if f.Security == "" {
			f.Security = "starttls"
		}
		f.Port = in.Port
		if f.Port == 0 {
			f.Port = map[string]int{"starttls": 587, "tls": 465, "none": 25}[f.Security]
		}
		switch f.Security {
		case "starttls", "tls", "none":
		default:
			errs["security"] = "chiffrement inconnu"
		}
		if f.Port < 1 || f.Port > 65535 {
			errs["port"] = "port entre 1 et 65535"
		}
		f.Username = strings.TrimSpace(in.Username)
		if len(f.Username) > 200 || strings.ContainsAny(f.Username, "\r\n") {
			errs["username"] = "identifiant invalide"
		} else if f.Username != "" && f.Security == "none" {
			errs["security"] = "un compte demande une connexion chiffrée (STARTTLS ou TLS)"
		}
		if a, err := parseAddress(in.From); err != nil {
			errs["from"] = "adresse d'expéditeur invalide (ex. leazone@exemple.fr)"
		} else {
			f.From = a.Address
			if a.Name != "" {
				f.From = readableAddress(a)
			}
		}
		f.To = []string{}
		for _, raw := range in.To {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			a, err := parseAddress(raw)
			if err != nil {
				errs["to"] = fmt.Sprintf("adresse invalide : %q", raw)
				continue
			}
			f.To = append(f.To, a.Address)
		}
		switch {
		case len(f.To) == 0 && errs["to"] == "":
			errs["to"] = "indiquez au moins un destinataire"
		case len(f.To) > MaxRecipients:
			errs["to"] = fmt.Sprintf("%d destinataires au maximum", MaxRecipients)
		}
	case TypeSyslog:
		f.Host = strings.ToLower(strings.TrimSpace(in.Host))
		if !validHost(f.Host) {
			errs["host"] = "serveur syslog invalide (nom ou adresse IP)"
		}
		f.Port = in.Port
		if f.Port == 0 {
			f.Port = 514
		}
		if f.Port < 1 || f.Port > 65535 {
			errs["port"] = "port entre 1 et 65535"
		}
		f.Protocol = in.Protocol
		if f.Protocol == "" {
			f.Protocol = "udp"
		}
		if f.Protocol != "udp" && f.Protocol != "tcp" {
			errs["protocol"] = "UDP ou TCP"
		}
	}
	return f, errs
}

// checkURL accepts an absolute http(s) address without credentials.
func checkURL(raw string) string {
	if raw == "" {
		return "adresse obligatoire"
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || len(raw) > maxURL || strings.ContainsAny(raw, " \r\n"):
		return "adresse invalide"
	case strings.Contains(raw, "…"):
		return "adresse masquée : saisissez-la en entier"
	case u.Scheme != "http" && u.Scheme != "https":
		return "adresse http:// ou https:// attendue"
	case u.Host == "" || u.Hostname() == "":
		return "adresse invalide : serveur manquant"
	case u.User != nil:
		return "pas d'identifiant dans l'adresse : utilisez le secret"
	case u.Fragment != "":
		return "adresse invalide"
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "port invalide"
		}
	}
	return ""
}

func validHost(h string) bool {
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return true
	}
	return hostRe.MatchString(h) && !strings.Contains(h, "..")
}

// readableAddress writes a named address as it is typed, accents included: it
// is shown again in the settings, and only encoded when a message is sent.
func readableAddress(a *mail.Address) string {
	s := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(a.Name) + `" <` + a.Address + ">"
	if b, err := mail.ParseAddress(s); err != nil || *b != *a {
		return a.String() // a name that only the encoded form can hold
	}
	return s
}

// parseAddress reads "a@b.fr" or "Name <a@b.fr>" (one line, one address).
func parseAddress(raw string) (*mail.Address, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 254 || strings.ContainsAny(raw, "\r\n") {
		return nil, fmt.Errorf("invalid address")
	}
	return mail.ParseAddress(raw)
}
