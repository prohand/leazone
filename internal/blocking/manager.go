package blocking

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/modules"
	"github.com/prohand/leazone/internal/store"
)

// MaxListSize is the largest list accepted (bytes).
const MaxListSize = 100 << 20

// maxTotal bounds the domains of all lists together: about 40 bytes each
// while the lists are loaded.
const maxTotal = 12_000_000

// Manager loads the configuration into the engine and downloads the lists.
// Each node downloads on its own (lists are not replicated, only their
// subscription is).
type Manager struct {
	Store  *Store
	Engine *Engine
	db     *store.DB
	dir    string
	log    *slog.Logger
	Client *http.Client
	// LocalZone tells whether a host name is in a domain of the network (a
	// zone of Leazone): such a list may be on an internal address. nil: no.
	LocalZone func(ctx context.Context, host string) bool

	mu     sync.Mutex // serializes reloads
	dlMu   sync.Mutex // serializes downloads
	cache  map[string]cachedList
	src    map[string]string // list id -> source (see source) at the last reload or download
	wakeup chan struct{}
}

type cachedList struct {
	mod    time.Time
	size   int64
	format string
	parsed *hashedList
}

// NewManager builds a manager storing downloads under dataDir/blocklists.
func NewManager(db *store.DB, engine *Engine, dataDir string, log *slog.Logger) *Manager {
	return &Manager{Store: NewStore(db), Engine: engine, db: db, dir: filepath.Join(dataDir, "blocklists"), log: log,
		Client: listClient(),
		cache:  map[string]cachedList{}, src: map[string]string{}, wakeup: make(chan struct{}, 1)}
}

func (m *Manager) file(id string) string { return filepath.Join(m.dir, id+".txt") }

// source identifies what a list is downloaded from: its address and format.
// Hashed: an address may hold a token.
func source(l *List) string {
	h := sha256.Sum256([]byte(l.Format + " " + l.URL))
	return hex.EncodeToString(h[:])
}

// srcFile keeps the source of the downloaded file: the address may change on
// the other node while this one is stopped.
func (m *Manager) srcFile(id string) string { return filepath.Join(m.dir, id+".src") }

// lastSource returns the source of the last download of a list, "" when it is
// not known (never downloaded, or by an older version).
func (m *Manager) lastSource(id string) string {
	if s := m.src[id]; s != "" {
		return s
	}
	b, _ := os.ReadFile(m.srcFile(id))
	return string(b)
}

// errLeftOut is shown on a list that does not fit in maxTotal.
const errLeftOut = "liste non appliquée : trop de domaines avec les autres listes (12 millions au total)"

// Reload pushes the configuration to the engine. Lists never downloaded on
// this node are fetched in the background.
func (m *Manager) Reload(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mods, err := modules.Get(ctx, m.db)
	if err != nil {
		return err
	}
	c := Config{Enabled: mods.Blocking}
	if c.Settings, err = m.Store.Settings(ctx); err != nil {
		return err
	}
	if c.Pause, err = m.Store.Pause(ctx); err != nil {
		return err
	}
	if c.Rules, err = m.Store.Rules(ctx, ""); err != nil {
		return err
	}
	if c.Policies, err = m.Store.Policies(ctx); err != nil {
		return err
	}
	if c.Services, err = m.Store.Services(ctx); err != nil {
		return err
	}
	lists, err := m.Store.Lists(ctx)
	if err != nil {
		return err
	}
	missing := false
	src := map[string]string{}
	for _, l := range lists {
		src[l.ID] = source(l)
		if old := m.lastSource(l.ID); old != "" && old != src[l.ID] {
			// Another address (changed here or on the other node, whose
			// download state is its own): download it now.
			failures.Delete(l.ID)
			if err := m.Store.forgetListState(ctx, l.ID); err != nil {
				return err
			}
			missing = true
		}
	}
	m.src = src
	keep := map[string]bool{}
	total := 0
	if c.Enabled {
		for _, l := range lists {
			if !l.Enabled {
				continue
			}
			keep[l.ID] = true
			p, ok := m.parsed(l)
			if !ok {
				missing = true
				continue
			}
			// The file is of another address, changed while the list was off.
			missing = missing || l.FetchedAt == nil
			if total += len(p.deny) + len(p.allow); total > maxTotal {
				total -= len(p.deny) + len(p.allow)
				m.log.Warn("block list left out: too many domains in all", "list", l.Name)
				_ = m.Store.SetListState(ctx, l.ID, nil, l.Entries, errLeftOut)
				continue
			}
			if l.Error == errLeftOut { // there is room for it again
				_ = m.Store.SetListState(ctx, l.ID, nil, l.Entries, "")
			}
			c.Lists = append(c.Lists, NamedList{Name: l.Name, hashed: p})
		}
	}
	for id := range m.cache {
		if !keep[id] {
			delete(m.cache, id) // free memory of removed/disabled lists
		}
	}
	m.Engine.Load(c)
	if missing {
		m.Wake()
	}
	return nil
}

// parsed returns the parsed content of a downloaded list (cached by file
// date, size and format).
func (m *Manager) parsed(l *List) (*hashedList, bool) {
	fi, err := os.Stat(m.file(l.ID))
	if err != nil {
		return nil, false
	}
	if c, ok := m.cache[l.ID]; ok && c.mod.Equal(fi.ModTime()) && c.size == fi.Size() && c.format == l.Format {
		return c.parsed, true
	}
	f, err := os.Open(m.file(l.ID))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	p, err := Parse(f, l.Format)
	if err != nil {
		m.log.Warn("block list unreadable", "list", l.Name, "err", err)
		if errors.Is(err, errTooLong) {
			_ = m.Store.SetListState(context.Background(), l.ID, nil, l.Entries, err.Error())
		}
		return nil, false
	}
	h := p.hashed()
	m.cache[l.ID] = cachedList{mod: fi.ModTime(), size: fi.Size(), format: l.Format, parsed: h}
	return h, true
}

// Wake asks the background loop to download what is due now.
func (m *Manager) Wake() {
	select {
	case m.wakeup <- struct{}{}:
	default:
	}
}

// Refresh downloads the enabled lists (all, or only those due) and reloads.
func (m *Manager) Refresh(ctx context.Context, all bool) ([]*List, error) {
	m.dlMu.Lock()
	defer m.dlMu.Unlock()
	mods, err := modules.Get(ctx, m.db)
	if err != nil || !mods.Blocking {
		return nil, err
	}
	st, err := m.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	lists, err := m.Store.Lists(ctx)
	if err != nil {
		return nil, err
	}
	changed := false
	for _, l := range lists {
		if !l.Enabled {
			continue
		}
		_, statErr := os.Stat(m.file(l.ID))
		due := all || statErr != nil || l.FetchedAt == nil ||
			time.Since(*l.FetchedAt) >= time.Duration(st.RefreshHours)*time.Hour
		if !due {
			continue
		}
		// A failed download is retried after 15 minutes, not in a loop.
		if !all && m.recentFailure(l.ID) {
			continue
		}
		tmp, n, err := m.download(ctx, l)
		if m.downloaded(ctx, l, tmp, n, err) {
			changed = true
		}
	}
	if changed {
		if err := m.Reload(ctx); err != nil {
			return nil, err
		}
	}
	return m.Store.Lists(ctx)
}

// downloaded records the result of a download (tmp: the file received) and
// reports whether the list has a new content.
func (m *Manager) downloaded(ctx context.Context, l *List, tmp string, n int, err error) bool {
	if tmp != "" {
		defer os.Remove(tmp)
	}
	// Not at the same time as a reload, which makes a list due again when its
	// address changed.
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, cerr := m.Store.List(ctx, l.ID)
	if cerr != nil {
		return false // deleted meanwhile, or stopping
	}
	if cur.URL != l.URL || cur.Format != l.Format {
		// Changed meanwhile: neither this content nor this failure is the one
		// of the new address, to download now.
		m.Wake()
		return false
	}
	// A list may be downloaded before any reload has seen it: without this, a
	// correction of its address would look like no change.
	m.src[l.ID] = source(l)
	if err == nil {
		_ = os.Remove(m.srcFile(l.ID)) // never the source of another content
		if err = os.Rename(tmp, m.file(l.ID)); err == nil {
			if werr := os.WriteFile(m.srcFile(l.ID), []byte(source(l)), 0o600); werr != nil {
				m.log.Warn("block list source not saved", "list", l.Name, "err", werr)
			}
		}
	}
	if err != nil {
		m.log.Warn("block list download failed", "list", l.Name, "url", PublicURL(l.URL), "err", err)
		m.noteFailure(l.ID)
		_ = m.Store.SetListState(ctx, l.ID, nil, l.Entries, err.Error())
		return false
	}
	now := time.Now()
	m.log.Info("block list downloaded", "list", l.Name, "entries", n)
	_ = m.Store.SetListState(ctx, l.ID, &now, n, "")
	return true
}

var failures sync.Map // list id -> time of the last failure

func (m *Manager) noteFailure(id string) { failures.Store(id, time.Now()) }

func (m *Manager) recentFailure(id string) bool {
	v, ok := failures.Load(id)
	return ok && time.Since(v.(time.Time)) < 15*time.Minute
}

// download fetches a list into a temporary file, for the caller to move or
// remove, and returns its name ("" on error) and its entry count.
func (m *Manager) download(ctx context.Context, l *List) (file string, entries int, err error) {
	h := &hops{}
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, hopsKey{}, h), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL, nil)
	if err != nil {
		return "", 0, err
	}
	h.local = localName(hostOf(req.URL), func(host string) bool { return m.LocalZone != nil && m.LocalZone(ctx, host) })
	if err := h.request(req, true, false); err != nil {
		return "", 0, fmt.Errorf("téléchargement impossible : %w", err)
	}
	req.Header.Set("User-Agent", "Leazone")
	resp, err := m.Client.Do(req)
	if err != nil {
		// Without the address nor the text of the server: this goes to the
		// alerts too.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", 0, fmt.Errorf("téléchargement impossible : %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("le serveur a répondu %s", strings.TrimSpace(fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))))
	}
	if err := os.MkdirAll(m.dir, 0o750); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(m.dir, l.ID+".*.tmp")
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, MaxListSize+1))
	if err == nil && n > MaxListSize {
		err = errors.New("liste trop grande (100 Mo maximum)")
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	f, err := os.Open(tmp.Name())
	if err != nil {
		return "", 0, err
	}
	p, err := Parse(f, l.Format)
	f.Close()
	if err != nil {
		return "", 0, err
	}
	if len(p.Deny)+len(p.Allow) == 0 {
		return "", 0, errors.New("aucun domaine reconnu : vérifiez l'adresse et le format")
	}
	return tmp.Name(), len(p.Deny) + len(p.Allow), nil
}

// Forget removes the downloaded file of a deleted list.
func (m *Manager) Forget(id string) {
	_ = os.Remove(m.file(id))
	_ = os.Remove(m.srcFile(id))
}

// Run refreshes lists when due and cleans files of deleted lists.
func (m *Manager) Run(ctx context.Context) {
	m.interrupted()
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if _, err := m.Refresh(ctx, false); err != nil && ctx.Err() == nil {
			m.log.Warn("block lists refresh", "err", err)
		}
		m.cleanFiles(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wakeup:
		}
	}
}

// interrupted removes the temporary files of downloads that the end of the
// program cut short. If it is the content of the list that ended it, the
// retry waits like after any failure, instead of a loop of restarts.
func (m *Manager) interrupted() {
	m.dlMu.Lock()
	defer m.dlMu.Unlock()
	files, _ := filepath.Glob(filepath.Join(m.dir, "*.tmp"))
	for _, f := range files {
		id, _, _ := strings.Cut(filepath.Base(f), ".")
		if fi, err := os.Stat(f); err == nil && fi.Size() > 0 && !fi.ModTime().After(time.Now()) {
			failures.Store(id, fi.ModTime())
		}
		_ = os.Remove(f)
	}
}

func (m *Manager) cleanFiles(ctx context.Context) {
	lists, err := m.Store.Lists(ctx)
	if err != nil {
		return
	}
	known := map[string]bool{}
	for _, l := range lists {
		known[l.ID+".txt"], known[l.ID+".src"] = true, true
	}
	entries, _ := os.ReadDir(m.dir)
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); !known[e.Name()] && (ext == ".txt" || ext == ".src") {
			_ = os.Remove(filepath.Join(m.dir, e.Name()))
		}
	}
}
