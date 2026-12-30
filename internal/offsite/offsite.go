// Package offsite copies the daily encrypted backup outside the server: to
// an S3-compatible storage, an SFTP server or a mounted folder.
//
// The destinations are kept in the replicated settings table, like the
// notifications: both nodes know them, backups carry them, and an older node
// ignores them. Only the primary (or a single node) sends. What was sent is
// kept in the meta table: it belongs to this node.
package offsite

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

// SettingsKey is the key of the destinations in the settings table.
const SettingsKey = "backup_destinations"

// Types of destination.
const (
	TypeS3     = "s3"
	TypeSFTP   = "sftp"
	TypeFolder = "folder"
)

// Limits.
const (
	MaxDestinations = 5
	MaxKeep         = 365
	// MaxFile is the largest backup read back for a restore.
	MaxFile   = 32 << 20
	maxSecret = 16 << 10 // a private key fits
	maxCA     = 64 << 10
)

// Fields is a destination without its secret.
type Fields struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Keep    int    `json:"keep"` // copies kept there

	// S3. An empty endpoint is Amazon S3 in Region.
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"`
	AccessKey string `json:"accessKey"`
	PathStyle bool   `json:"pathStyle"`
	CA        string `json:"ca"` // PEM, "" = the usual authorities

	// SFTP.
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Auth    string `json:"auth"`    // password or key
	HostKey string `json:"hostKey"` // "ssh-ed25519 AAAA...", confirmed by the administrator

	// SFTP and folder.
	Path string `json:"path"`
}

// samePlace reports whether b sends to the same server and account as a: a
// saved secret (never shown) must not follow a new address to a server of
// someone else.
func samePlace(a, b Fields) bool {
	return a.Type == b.Type && a.Endpoint == b.Endpoint && a.Region == b.Region && a.Bucket == b.Bucket && a.AccessKey == b.AccessKey &&
		a.Host == b.Host && a.Port == b.Port && a.User == b.User && a.Auth == b.Auth && a.HostKey == b.HostKey
}

// place identifies where the files go: the state of another place says
// nothing about this one.
func (f Fields) place() string {
	return strings.Join([]string{f.Type, f.Endpoint, f.Region, f.Bucket, f.Prefix, f.Host, strconv.Itoa(f.Port), f.User, f.Path}, "|")
}

type stored struct {
	Fields
	SecretEnc string `json:"secretEnc,omitempty"` // S3 secret key, password or private key
}

// Input is a destination sent by the interface; an empty secret keeps the
// saved one (same place only).
type Input struct {
	Fields
	Secret string `json:"secret"`
}

// View is a destination as shown: no secret.
type View struct {
	Fields
	SecretSet   bool   `json:"secretSet"`
	Fingerprint string `json:"fingerprint"` // of HostKey
	State       State  `json:"state"`
	Sending     bool   `json:"sending"`
}

// State is the last result of a destination, seen from this node.
type State struct {
	Place   string    `json:"place,omitempty"`
	TriedAt time.Time `json:"triedAt,omitzero"`
	SentAt  time.Time `json:"sentAt,omitzero"` // last success
	Name    string    `json:"name,omitempty"`  // file of the last success
	Size    int       `json:"size,omitempty"`
	Error   string    `json:"error,omitempty"`   // of the last try
	Warning string    `json:"warning,omitempty"` // sent, but old copies not deleted
	Fails   int       `json:"fails,omitempty"`   // in a row
	// The copy Name read again and restored for a try.
	CheckedAt  time.Time `json:"checkedAt,omitzero"`   // last answer
	CheckError string    `json:"checkError,omitempty"` // why it could not be restored
	CheckTried time.Time `json:"checkTried,omitzero"`  // last try, without answer included
	SHA256     string    `json:"sha256,omitempty"`     // of the file sent
}

// ValidationError maps a field to its problem.
type ValidationError map[string]string

func (e ValidationError) Error() string { return "destination de sauvegarde invalide" }

// Errors shown to the user.
var (
	ErrNotFound   = errors.New("destination introuvable")
	ErrBusy       = errors.New("un envoi ou un test est déjà en cours pour cette destination")
	ErrNoPassword = errors.New("activez d'abord les sauvegardes automatiques : leur mot de passe chiffre aussi les copies")
	ErrMissing    = errors.New("fichier introuvable sur cette destination")
)

// Alerts is the part of the notifications used here.
type Alerts interface {
	BackupSent(ctx context.Context, id, name string, err error)
	BackupChecked(ctx context.Context, id, name string, err error)
	BackupSendStopped(id string)
}

// Service manages the destinations and sends the backups.
type Service struct {
	DB      *store.DB
	Box     *secrets.Box
	Log     *slog.Logger
	Node    string // node name, part of the file names
	NodeID  string
	DataDir string
	// Primary reports whether this node sends (nil = single node).
	Primary func() bool
	// Password of the automatic backups ("" = off).
	Password func(context.Context) string
	// Create makes an encrypted backup.
	Create func(ctx context.Context, password string) ([]byte, error)
	// Check tells whether a backup could be restored; it writes nothing (nil:
	// the copies are only compared with what was sent).
	Check  func(ctx context.Context, data []byte, password string) error
	Alerts Alerts
	Now    func() time.Time

	cfgMu  sync.Mutex // read, change and write of the destinations
	mu     sync.Mutex // state in meta, busy
	busy   map[string]bool
	kick   chan struct{}
	kickMu sync.Once
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Sends reports whether this node is the one that sends.
func (s *Service) Sends() bool { return s.Primary == nil || s.Primary() }

func aad(id string) string { return "backup-destination:" + id }

func (s *Service) load(ctx context.Context) ([]stored, error) {
	var c struct {
		Items []stored `json:"items"`
	}
	_, err := s.DB.GetSetting(ctx, SettingsKey, &c)
	return c.Items, err
}

func (s *Service) save(ctx context.Context, items []stored) error {
	return s.DB.PutSetting(ctx, SettingsKey, map[string]any{"items": items})
}

func (s *Service) find(ctx context.Context, id string) (stored, error) {
	items, err := s.load(ctx)
	for _, d := range items {
		if d.ID == id {
			return d, nil
		}
	}
	if err == nil {
		err = ErrNotFound
	}
	return stored{}, err
}

func (s *Service) secret(d stored) (string, error) {
	if d.SecretEnc == "" {
		return "", nil
	}
	b, err := s.Box.Open(d.SecretEnc, aad(d.ID))
	if err != nil {
		return "", errors.New("secret illisible : saisissez-le à nouveau")
	}
	return string(b), nil
}

// List returns the destinations with their last result.
func (s *Service) List(ctx context.Context) ([]View, error) {
	items, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	out := []View{}
	for _, d := range items {
		out = append(out, s.view(ctx, d))
	}
	return out, nil
}

func (s *Service) view(ctx context.Context, d stored) View {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.states(ctx)[d.ID]
	if st.Place != d.place() {
		st = State{}
	}
	st.Place = ""
	return View{Fields: d.Fields, SecretSet: d.SecretEnc != "", Fingerprint: fingerprint(d.HostKey), State: st, Sending: s.busy[d.ID]}
}

// Save creates (id == "") or updates a destination.
func (s *Service) Save(ctx context.Context, id string, in Input) (View, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	items, err := s.load(ctx)
	if err != nil {
		return View{}, err
	}
	at := len(items)
	var prev *stored
	for i := range items {
		if items[i].ID == id {
			at, prev = i, &items[i]
		}
	}
	if id != "" && prev == nil {
		return View{}, ErrNotFound
	}
	if id == "" && len(items) >= MaxDestinations {
		return View{}, ValidationError{"type": fmt.Sprintf("%d destinations au maximum", MaxDestinations)}
	}
	f, errs := s.validate(in.Fields)
	if f.ID = id; id == "" {
		f.ID = ids.New()
	}
	d := stored{Fields: f}
	if err := s.setSecret(&d, prev, in.Secret, errs); err != nil {
		return View{}, err
	}
	if f.Type == TypeSFTP && f.HostKey == "" && errs["hostKey"] == "" {
		errs["hostKey"] = "testez la destination puis confirmez la clé du serveur"
	}
	if len(errs) > 0 {
		return View{}, errs
	}
	if at == len(items) {
		items = append(items, d)
	} else {
		items[at] = d
	}
	if err := s.save(ctx, items); err != nil {
		return View{}, err
	}
	if !d.Enabled && s.Alerts != nil {
		s.Alerts.BackupSendStopped(d.ID)
	}
	s.Kick()
	return s.view(ctx, d), nil
}

// setSecret seals the typed secret, or keeps the saved one for the same place.
func (s *Service) setSecret(d *stored, prev *stored, secret string, errs ValidationError) error {
	if d.Type == TypeFolder {
		return nil
	}
	secret = strings.TrimSpace(secret)
	switch {
	case secret == "" && prev != nil && samePlace(prev.Fields, d.Fields):
		d.SecretEnc = prev.SecretEnc
	case secret == "":
	case len(secret) > maxSecret || strings.ContainsRune(secret, 0):
		errs["secret"] = "valeur invalide"
		return nil
	case d.Type == TypeSFTP && d.Auth == "key":
		if _, err := parseKey(secret); err != nil {
			errs["secret"] = err.Error()
			return nil
		}
		d.SecretEnc = s.Box.Seal([]byte(secret+"\n"), aad(d.ID))
	case strings.ContainsAny(secret, "\r\n"):
		errs["secret"] = "une seule ligne attendue"
		return nil
	default:
		d.SecretEnc = s.Box.Seal([]byte(secret), aad(d.ID))
	}
	if d.SecretEnc == "" {
		switch {
		case prev != nil && prev.SecretEnc != "":
			errs["secret"] = "le serveur, le bucket ou le compte a changé : saisissez à nouveau le secret"
		case d.Type == TypeS3:
			errs["secret"] = "clé secrète obligatoire"
		case d.Auth == "key":
			errs["secret"] = "clé privée obligatoire"
		default:
			errs["secret"] = "mot de passe obligatoire"
		}
	}
	return nil
}

// Delete removes a destination; the files already sent stay there.
func (s *Service) Delete(ctx context.Context, id string) (string, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	items, err := s.load(ctx)
	if err != nil {
		return "", err
	}
	for i, d := range items {
		if d.ID != id {
			continue
		}
		if err := s.save(ctx, append(items[:i:i], items[i+1:]...)); err != nil {
			return "", err
		}
		if s.Alerts != nil {
			s.Alerts.BackupSendStopped(id)
		}
		return d.Name, nil
	}
	return "", ErrNotFound
}

var (
	regionRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,200}$`)
	accessRe = regexp.MustCompile(`^[\x21-\x2b\x2d\x2e\x30-\x3c\x3e-\x7e]{1,128}$`) // no "/", "," or "=": separators of the signature
	hostRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// validate cleans the fields of the type and drops those of the others.
func (s *Service) validate(in Fields) (Fields, ValidationError) {
	errs := ValidationError{}
	f := Fields{Type: in.Type, Name: strings.TrimSpace(in.Name), Enabled: in.Enabled, Keep: in.Keep}
	if f.Keep < 1 || f.Keep > MaxKeep {
		errs["keep"] = fmt.Sprintf("entre 1 et %d copies", MaxKeep)
	}
	if len([]rune(f.Name)) > 60 || strings.ContainsFunc(f.Name, func(r rune) bool { return r < 32 || r == 127 }) {
		errs["name"] = "60 caractères maximum"
	}
	switch in.Type {
	case TypeS3:
		f.Endpoint, f.Region = strings.TrimRight(strings.TrimSpace(in.Endpoint), "/"), strings.TrimSpace(in.Region)
		f.Bucket, f.AccessKey, f.PathStyle = strings.TrimSpace(in.Bucket), strings.TrimSpace(in.AccessKey), in.PathStyle
		f.Prefix, f.CA = strings.Trim(strings.TrimSpace(in.Prefix), "/"), strings.TrimSpace(in.CA)
		if f.Region == "" && f.Endpoint != "" {
			f.Region = "us-east-1" // what most other storages expect
		}
		if !regionRe.MatchString(f.Region) {
			errs["region"] = "région invalide (ex. : eu-west-3)"
		}
		if msg := checkEndpoint(f.Endpoint); msg != "" {
			errs["endpoint"] = msg
		}
		if !bucketRe.MatchString(f.Bucket) || strings.Contains(f.Bucket, "..") {
			errs["bucket"] = "nom de bucket invalide"
		} else if strings.Contains(f.Bucket, ".") && !f.PathStyle {
			errs["bucket"] = "un nom avec un point demande l'option « bucket dans le chemin » (certificat TLS)"
		}
		if !prefixRe.MatchString(f.Prefix) || (f.Prefix != "" && path.Clean(f.Prefix) != f.Prefix) || strings.HasPrefix(f.Prefix, ".") {
			errs["prefix"] = "lettres, chiffres, . _ - et / seulement"
		}
		if !accessRe.MatchString(f.AccessKey) {
			errs["accessKey"] = "clé d'accès invalide"
		}
		if f.CA != "" && (len(f.CA) > maxCA || !x509.NewCertPool().AppendCertsFromPEM([]byte(f.CA))) {
			errs["ca"] = "certificat PEM attendu (-----BEGIN CERTIFICATE-----)"
		}
	case TypeSFTP:
		f.Host, f.Port, f.User = strings.TrimSpace(in.Host), in.Port, strings.TrimSpace(in.User)
		f.Auth, f.HostKey, f.Path = in.Auth, strings.TrimSpace(in.HostKey), strings.TrimSpace(in.Path)
		if f.Port == 0 {
			f.Port = 22
		}
		if f.Port < 1 || f.Port > 65535 {
			errs["port"] = "port invalide"
		}
		if net.ParseIP(f.Host) == nil && (!hostRe.MatchString(f.Host) || strings.Contains(f.Host, "..")) {
			errs["host"] = "nom ou adresse IP du serveur"
		}
		if f.User == "" || len(f.User) > 128 || strings.ContainsFunc(f.User, func(r rune) bool { return r < 32 || r == 127 }) {
			errs["user"] = "utilisateur obligatoire"
		}
		if f.Auth != "password" && f.Auth != "key" {
			errs["auth"] = "password ou key"
		}
		if f.HostKey != "" {
			k, err := parseHostKey(f.HostKey)
			if err != nil {
				errs["hostKey"] = "clé du serveur invalide"
			} else {
				f.HostKey = marshalHostKey(k)
			}
		}
		if f.Path == "" {
			f.Path = "."
		}
		if len(f.Path) > 1000 || strings.ContainsFunc(f.Path, func(r rune) bool { return r < 32 || r == 127 }) {
			errs["path"] = "dossier invalide"
		} else {
			f.Path = path.Clean(f.Path)
		}
	case TypeFolder:
		f.Path = strings.TrimSpace(in.Path)
		if f.Path != "" {
			f.Path = filepath.Clean(f.Path)
		}
		// Only the text is checked here: the share may be down for a moment.
		if err := s.checkPath(f.Path); err != nil {
			errs["path"] = err.Error()
		}
	default:
		errs["type"] = "s3, sftp ou folder"
	}
	if f.Name == "" {
		f.Name = f.defaultName()
	}
	return f, errs
}

func (f Fields) defaultName() string {
	switch f.Type {
	case TypeS3:
		return "S3 " + f.Bucket
	case TypeSFTP:
		return "SFTP " + f.Host
	}
	return f.Path
}

// checkEndpoint accepts https://host[:port] only: the backup and the
// signatures never travel in clear.
func checkEndpoint(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || len(raw) > 300 || strings.ContainsAny(raw, " \r\n"):
		return "adresse invalide"
	case u.Scheme != "https":
		return "adresse https:// attendue"
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "":
		return "seulement https://serveur ou https://serveur:port"
	}
	if h := u.Hostname(); net.ParseIP(h) == nil && (!hostRe.MatchString(h) || strings.Contains(h, "..")) {
		return "adresse invalide"
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "port invalide"
		}
	}
	return ""
}

// ---- host key ----

func parseHostKey(line string) (ssh.PublicKey, error) {
	k, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("une seule clé attendue")
	}
	return k, nil
}

func marshalHostKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// fingerprint is "SHA256:..." as shown by ssh and ssh-keygen.
func fingerprint(line string) string {
	if line == "" {
		return ""
	}
	k, err := parseHostKey(line)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

// ---- state ----

const stateKey = "backup_destinations_state"

// states reads the last results (s.mu held).
func (s *Service) states(ctx context.Context) map[string]State {
	out := map[string]State{}
	if raw, err := s.DB.Meta(ctx, stateKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// setState stores the result of a destination and forgets the deleted ones.
func (s *Service) setState(ctx context.Context, id string, st State) {
	items, err := s.load(ctx)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, all := s.states(ctx), map[string]State{}
	for _, d := range items {
		if d.ID == id {
			all[id] = st
		} else if x, ok := old[d.ID]; ok {
			all[d.ID] = x
		}
	}
	raw, _ := json.Marshal(all)
	if err := s.DB.SetMeta(ctx, stateKey, string(raw)); err != nil {
		s.Log.Warn("backup destinations: cannot save the state", "err", err)
	}
}
