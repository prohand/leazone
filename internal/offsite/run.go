package offsite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/backup"
)

// entry is a file name of a destination, as its server gives it.
type entry struct {
	name string
	size int64
}

// target is an open destination.
type target interface {
	// put writes a file in one go: a reader never sees half of it.
	put(ctx context.Context, name string, data []byte) error
	// list returns the names that start with "leazone-".
	list(ctx context.Context) ([]entry, error)
	get(ctx context.Context, name string) ([]byte, error)
	del(ctx context.Context, name string) error
	close()
}

const (
	every       = 5 * time.Minute
	sendTimeout = 10 * time.Minute
	testTimeout = 45 * time.Second
	readTimeout = 2 * time.Minute
	firstRetry  = 15 * time.Minute
	lastRetry   = 2 * time.Hour
	// maxEntries: a destination is a folder of backups, not an archive.
	maxEntries = 20000
	// A copy is read again some time after it was sent, not at once: what
	// matters is what the destination kept.
	checkAfter = time.Hour
	checkEvery = 7 * 24 * time.Hour
	checkRetry = 6 * time.Hour // after a destination that did not answer
)

func (s *Service) open(ctx context.Context, f Fields, secret string) (target, error) {
	switch f.Type {
	case TypeS3:
		return newS3(f, secret)
	case TypeSFTP:
		return dialSFTP(ctx, f, secret)
	case TypeFolder:
		return s.openFolder(f)
	}
	return nil, errors.New("type de destination inconnu")
}

// use opens a destination, already locked, runs fn on it and unlocks it.
// A network share that hangs cannot be interrupted: use then returns at the
// timeout and the destination stays busy until the system gives up.
func (s *Service) use(ctx context.Context, f Fields, secret string, timeout time.Duration, fn func(context.Context, target) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	done := make(chan error, 1)
	go func() {
		t, err := s.open(ctx, f, secret)
		if err == nil {
			err = fn(ctx, t)
			t.close()
		}
		s.unlock(f.ID) // before the answer: the caller may start again at once
		done <- err
	}()
	select {
	case err := <-done:
		cancel()
		if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("pas de réponse à temps")
		}
		return err
	case <-ctx.Done():
		err := ctx.Err()
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("pas de réponse à temps")
		}
		return err
	}
}

// lock reserves a destination: one operation at a time ("" = not saved yet).
func (s *Service) lock(id string) bool {
	if id == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[id] {
		return false
	}
	if s.busy == nil {
		s.busy = map[string]bool{}
	}
	s.busy[id] = true
	return true
}

func (s *Service) unlock(id string) {
	s.mu.Lock()
	delete(s.busy, id)
	s.mu.Unlock()
}

func (s *Service) wake() chan struct{} {
	s.kickMu.Do(func() { s.kick = make(chan struct{}, 1) })
	return s.kick
}

// Kick makes Run look at the destinations now.
func (s *Service) Kick() {
	select {
	case s.wake() <- struct{}{}:
	default:
	}
}

// Run sends each new daily backup, and tries again later after a failure.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake():
		}
	}
}

// Tick sends the newest daily backup to the destinations that do not have
// it yet. One slow destination does not delay the others.
func (s *Service) Tick(ctx context.Context) {
	items, err := s.load(ctx)
	if err != nil {
		s.Log.Warn("backup destinations", "err", err)
		return
	}
	pw := s.Password(ctx) // read once: a new copy is never made without it
	if !s.Sends() || pw == "" {
		// The other node sends, or the daily backups are off.
		for _, d := range items {
			s.stopAlert(d.ID)
		}
		return
	}
	file, day := s.newest()
	if file == "" {
		return
	}
	name := s.copyName(day)
	done := make(chan struct{}, len(items))
	n := 0
	for _, d := range items {
		if !d.Enabled {
			continue
		}
		if !s.due(ctx, d, name) {
			if st, ok := s.checkDue(ctx, d); ok {
				n++
				go func() {
					defer func() { done <- struct{}{} }()
					s.check(ctx, d, st)
				}()
			}
			continue
		}
		n++
		go func() {
			defer func() { done <- struct{}{} }()
			name := name
			data, err := os.ReadFile(file)
			if s.covered(ctx, d, name) {
				// "Envoyer maintenant" failed after the copy of the day: the
				// daily file may be older than the copy already there.
				name = s.copyName(s.now().UTC().Format("20060102"))
				data, err = s.Create(ctx, pw)
			}
			if err != nil {
				s.Log.Warn("backup destinations", "err", err)
			} else if s.lock(d.ID) {
				_ = s.send(ctx, d, name, data)
			}
		}()
	}
	for range n {
		<-done
	}
}

func (s *Service) stopAlert(id string) {
	if s.Alerts != nil {
		s.Alerts.BackupSendStopped(id)
	}
}

// due reports whether d still misses the copy name and may be tried now.
func (s *Service) due(ctx context.Context, d stored, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.states(ctx)[d.ID]
	if s.busy[d.ID] {
		return false
	}
	if st.Place != d.place() {
		return true
	}
	if st.Fails == 0 {
		return !s.covers(st, name)
	}
	wait := lastRetry
	if st.Fails < 5 {
		wait = min(firstRetry<<(st.Fails-1), lastRetry)
	}
	since := s.now().Sub(st.TriedAt)
	return since >= wait || since < 0 // the clock went back
}

// covers reports whether the last copy sent is of the day of name, or later.
// One sent while the clock was in the future does not count: it would stop
// the next ones.
func (s *Service) covers(st State, name string) bool {
	m := copyRe.FindStringSubmatch(st.Name)
	return m != nil && m[3] >= name[len(name)-len("YYYYMMDD.yaml"):len(name)-len(".yaml")] &&
		!backup.Future("leazone-"+m[3]+".yaml", s.now())
}

func (s *Service) covered(ctx context.Context, d stored, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.states(ctx)[d.ID]
	return st.Place == d.place() && s.covers(st, name)
}

// newest returns the last daily backup of this node and its day. One of a
// day to come (clock wrong at the time) would hide all the real ones until
// then.
func (s *Service) newest() (file, day string) {
	files, err := backup.ListAuto(s.DataDir)
	if err != nil {
		return "", ""
	}
	for _, f := range files { // newest first
		if backup.Future(f.Name, s.now()) {
			continue
		}
		if m := localRe.FindStringSubmatch(f.Name); m != nil {
			return filepath.Join(backup.AutoDir(s.DataDir), f.Name), m[1]
		}
	}
	return "", ""
}

// send copies data to d (locked by the caller), deletes the old copies and
// stores the result.
func (s *Service) send(ctx context.Context, d stored, name string, data []byte) error {
	st := State{}
	s.mu.Lock()
	if old := s.states(ctx)[d.ID]; old.Place == d.place() {
		st = old
	}
	s.mu.Unlock()
	st.Place, st.TriedAt, st.Error, st.Warning = d.place(), s.now().UTC(), "", ""

	secret, err := s.secret(d)
	if err == nil && len(data) > MaxFile {
		err = errors.New("sauvegarde trop grosse (32 Mo au plus) : la copie ne pourrait pas être relue pour une restauration")
	}
	warning := ""
	if err == nil {
		err = s.use(ctx, d.Fields, secret, sendTimeout, func(ctx context.Context, t target) error {
			if err := t.put(ctx, name, data); err != nil {
				return err
			}
			// The copy is safe: a failed clean-up is only a warning.
			list, err := t.list(ctx)
			for _, old := range s.expired(list, d.Keep, name) {
				if err == nil {
					err = t.del(ctx, old)
				}
			}
			if err != nil {
				warning = "anciennes copies non supprimées : " + err.Error()
			}
			return nil
		})
	} else {
		s.unlock(d.ID)
	}
	if err != nil && ctx.Err() != nil {
		return err // shutdown
	}
	if err != nil {
		st.Error, st.Fails = err.Error(), st.Fails+1
		s.Log.Warn("backup not sent", "destination", d.Name, "err", err)
	} else {
		st.SentAt, st.Name, st.Size, st.Fails, st.Warning = s.now().UTC(), name, len(data), 0, warning
		sum := sha256.Sum256(data)
		st.SHA256 = hex.EncodeToString(sum[:])
		if st.CheckError != "" {
			st.CheckedAt, st.CheckTried = time.Time{}, time.Time{} // the bad copy is replaced: check this one soon
		}
		s.Log.Info("backup sent", "destination", d.Name, "file", name, "warning", warning)
	}
	s.setState(ctx, d.ID, st)
	if s.Alerts != nil {
		s.Alerts.BackupSent(ctx, d.ID, d.Name, err)
	}
	return err
}

// checkDue reports whether the last copy sent to d must be read again.
func (s *Service) checkDue(ctx context.Context, d stored) (State, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, now := s.states(ctx)[d.ID], s.now()
	ok := !s.busy[d.ID] && st.Place == d.place() && st.Name != "" && st.SHA256 != "" && now.Sub(st.SentAt) >= checkAfter &&
		now.Sub(st.CheckedAt) >= checkEvery && now.Sub(st.CheckTried) >= checkRetry
	return st, ok
}

// check reads the last copy of d again and tries to restore it.
func (s *Service) check(ctx context.Context, d stored, st State) {
	data, err := s.Read(ctx, d.ID, st.Name)
	if ctx.Err() != nil || errors.Is(err, ErrBusy) || errors.Is(err, ErrNotFound) {
		return
	}
	st.CheckTried = s.now().UTC()
	var remote RemoteError
	if errors.As(err, &remote) {
		// Not reached: a failed send tells it already.
		s.Log.Warn("backup copy not checked", "destination", d.Name, "err", err)
	} else {
		if sum := sha256.Sum256(data); err == nil && hex.EncodeToString(sum[:]) != st.SHA256 {
			err = errors.New("le fichier a changé depuis son envoi")
		}
		if err == nil && s.Check != nil {
			err = s.Check(ctx, data, s.Password(ctx))
			if errors.Is(err, backup.ErrPassword) {
				// The file is the one sent, so its password was changed since:
				// the next copy has the new one.
				err = nil
			}
		}
		if ctx.Err() != nil {
			return
		}
		st.CheckedAt, st.CheckError = st.CheckTried, ""
		if err != nil {
			st.CheckError = err.Error()
			s.Log.Error("backup copy unusable", "destination", d.Name, "file", st.Name, "err", err)
		} else {
			s.Log.Info("backup copy checked", "destination", d.Name, "file", st.Name)
		}
		if s.Alerts != nil {
			s.Alerts.BackupChecked(ctx, d.ID, d.Name, err)
		}
	}
	s.mu.Lock()
	now := s.states(ctx)[d.ID]
	s.mu.Unlock()
	if now.Name == st.Name && now.SentAt.Equal(st.SentAt) && now.Place == st.Place { // nothing sent meanwhile
		s.setState(ctx, d.ID, st)
	}
}

// SendNow makes a fresh backup and sends it in the background; it replaces
// the copy of the day.
func (s *Service) SendNow(ctx context.Context, id string) (string, error) {
	d, err := s.find(ctx, id)
	if err != nil {
		return "", err
	}
	pw := s.Password(ctx)
	if pw == "" {
		return "", ErrNoPassword
	}
	if !s.lock(id) {
		return "", ErrBusy
	}
	data, err := s.Create(ctx, pw)
	if err != nil {
		s.unlock(id)
		return "", err
	}
	name := s.copyName(s.now().UTC().Format("20060102"))
	go func() { _ = s.send(context.WithoutCancel(ctx), d, name, data) }()
	return d.Name, nil
}

// ---- test ----

// TestResult is the answer of a test.
type TestResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
	// HostKey: key shown by the SFTP server, when it is not the confirmed
	// one. Nothing else was sent to it.
	HostKey     string `json:"hostKey"`
	Fingerprint string `json:"fingerprint"`
	Changed     bool   `json:"changed"` // another key had been confirmed
}

// Test checks a destination of the form, saved or not: writes a small file,
// lists it, reads it and deletes it.
func (s *Service) Test(ctx context.Context, id string, in Input) (TestResult, string, error) {
	f, errs := s.validate(in.Fields)
	d := stored{Fields: f}
	var prev *stored
	if id != "" {
		p, err := s.find(ctx, id)
		if err != nil {
			return TestResult{}, "", err
		}
		prev, d.ID = &p, id
	}
	if f.Type == TypeSFTP && len(errs) == 0 {
		// The key first: no password is asked, nor sent, before it is confirmed.
		got, err := s.scanKey(ctx, f)
		if err != nil {
			return TestResult{Error: err.Error()}, f.Name, nil
		}
		if got != f.HostKey {
			return TestResult{HostKey: got, Fingerprint: fingerprint(got), Changed: f.HostKey != "",
				Error: "clé du serveur à confirmer"}, f.Name, nil
		}
	}
	if err := s.setSecret(&d, prev, in.Secret, errs); err != nil {
		return TestResult{}, "", err
	}
	if len(errs) > 0 {
		return TestResult{}, "", errs
	}
	secret, err := s.secret(d)
	if err == nil && !s.lock(d.ID) {
		err = ErrBusy
	}
	if err == nil {
		err = s.use(ctx, d.Fields, secret, testTimeout, tryOut)
	}
	if err != nil {
		if ctx.Err() != nil {
			return TestResult{}, "", ctx.Err()
		}
		return TestResult{Error: err.Error()}, f.Name, nil
	}
	return TestResult{OK: true}, f.Name, nil
}

func tryOut(ctx context.Context, t target) (err error) {
	raw := make([]byte, 6)
	_, _ = rand.Read(raw)
	name := "leazone-test-" + hex.EncodeToString(raw) + ".txt"
	body := []byte("Test de Leazone : ce fichier peut être supprimé.\n")
	if err := t.put(ctx, name, body); err != nil {
		return fmt.Errorf("écriture : %w", err)
	}
	defer func() {
		// Also after a timeout or a page closed in the middle.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if derr := t.del(ctx, name); derr != nil && err == nil {
			err = fmt.Errorf("suppression (nécessaire pour ne garder que les dernières copies) : %w", derr)
		}
	}()
	list, err := t.list(ctx)
	if err != nil {
		return fmt.Errorf("liste des fichiers : %w", err)
	}
	if !slices.ContainsFunc(list, func(e entry) bool { return e.name == name }) {
		return errors.New("le fichier de test n'apparaît pas dans la liste des fichiers")
	}
	got, err := t.get(ctx, name)
	if err != nil {
		return fmt.Errorf("lecture : %w", err)
	}
	if !bytes.Equal(got, body) {
		return errors.New("le fichier de test relu est différent")
	}
	return nil
}

// ---- restore ----

// maxListed is how many copies are offered for a restore.
const maxListed = 500

// Files lists the Leazone backups of a destination, newest first.
func (s *Service) Files(ctx context.Context, id string) ([]File, error) {
	out := []File{}
	err := s.read(ctx, id, testTimeout, func(ctx context.Context, t target) error {
		list, err := t.list(ctx)
		if err != nil {
			return err
		}
		out = s.copies(list)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out[:min(len(out), maxListed)], nil
}

// Read returns a backup of a destination.
func (s *Service) Read(ctx context.Context, id, name string) ([]byte, error) {
	if !copyRe.MatchString(name) {
		return nil, ErrMissing
	}
	var data []byte
	err := s.read(ctx, id, readTimeout, func(ctx context.Context, t target) error {
		b, err := t.get(ctx, name)
		data = b
		return err
	})
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (s *Service) read(ctx context.Context, id string, timeout time.Duration, fn func(context.Context, target) error) error {
	d, err := s.find(ctx, id)
	if err != nil {
		return err
	}
	secret, err := s.secret(d)
	if err != nil {
		return RemoteError{err}
	}
	if !s.lock(id) {
		return ErrBusy
	}
	if err := s.use(ctx, d.Fields, secret, timeout, fn); err != nil {
		if errors.Is(err, ErrMissing) {
			return err
		}
		return RemoteError{err}
	}
	return nil
}

// RemoteError is a failure of the destination, not of Leazone.
type RemoteError struct{ Err error }

func (e RemoteError) Error() string { return e.Err.Error() }
func (e RemoteError) Unwrap() error { return e.Err }

// clip keeps a text of a remote server short, on one line, printable.
func clip(v string) string {
	v = strings.Join(strings.Fields(strings.ToValidUTF8(v, "")), " ")
	v = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, v)
	if r := []rune(v); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return v
}
