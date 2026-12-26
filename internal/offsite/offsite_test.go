package offsite

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/backup"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

// alerts records the last result by destination.
type alerts struct {
	mu   sync.Mutex
	last map[string]error
}

func (a *alerts) BackupSent(_ context.Context, id, _ string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.last[id] = err
}

func (a *alerts) BackupChecked(_ context.Context, id, _ string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.last["check:"+id] = err
}

func (a *alerts) BackupSendStopped(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.last, id)
}

func (a *alerts) get(id string) (error, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	err, ok := a.last[id]
	return err, ok
}

func newTest(t *testing.T) (*Service, *alerts) {
	t.Helper()
	inMemory = func(string) bool { return false } // the temporary folder may be a tmpfs
	dir, log := t.TempDir(), slog.New(slog.DiscardHandler)
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	a := &alerts{last: map[string]error{}}
	return &Service{DB: db, Box: box, Log: log, Node: "DNS 1.maison", NodeID: "node1", DataDir: dir, Alerts: a,
		Password: func(context.Context) string { return "phrase de sauvegarde" },
		Create:   func(context.Context, string) ([]byte, error) { return []byte("fresh"), nil }}, a
}

func fieldOf(err error, field string) string {
	var v ValidationError
	errors.As(err, &v)
	return v[field]
}

// daily writes the local backup of a day.
func daily(t *testing.T, s *Service, day, body string) {
	t.Helper()
	dir := backup.AutoDir(s.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "leazone-"+day+".yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, f := range list {
		out = append(out, f.Name())
	}
	return out
}

func TestSecretKeptForSamePlaceOnly(t *testing.T) {
	s, _ := newTest(t)
	srv := newFakeS3(t)
	ctx := t.Context()
	v, err := s.Save(ctx, "", Input{Fields: srv.fields(), Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	raw := ""
	if err := s.DB.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingsKey).Scan(&raw); err != nil || strings.Contains(raw, testSecret) {
		t.Fatalf("secret in clear in the database: %v", err)
	}
	if out, _ := json.Marshal(v); strings.Contains(string(out), "ecretEnc") || !v.SecretSet {
		t.Errorf("view: %s", out)
	}

	same := srv.fields()
	same.Keep, same.Prefix = 5, "autre"
	if v, err = s.Save(ctx, v.ID, Input{Fields: same}); err != nil || !v.SecretSet {
		t.Fatalf("same place: %v", err)
	}
	for name, change := range map[string]func(*Fields){
		"endpoint": func(f *Fields) { f.Endpoint = "https://ailleurs.example" },
		"account":  func(f *Fields) { f.AccessKey = "autre" },
		"type": func(f *Fields) {
			*f = Fields{Type: TypeSFTP, Keep: 3, Host: "ailleurs.example", User: "x", Auth: "password"}
		},
	} {
		f := srv.fields()
		change(&f)
		if _, err := s.Save(ctx, v.ID, Input{Fields: f}); fieldOf(err, "secret") == "" {
			t.Errorf("%s: secret kept: %v", name, err)
		}
		if f.Type == TypeS3 {
			if _, _, err := s.Test(ctx, v.ID, Input{Fields: f}); fieldOf(err, "secret") == "" {
				t.Errorf("%s: secret used by a test: %v", name, err)
			}
		}
	}
	if r, _, err := s.Test(ctx, v.ID, Input{Fields: srv.fields()}); err != nil || !r.OK {
		t.Errorf("test with the saved secret: %+v %v", r, err)
	}
}

func TestValidation(t *testing.T) {
	s, _ := newTest(t)
	s3 := newFakeS3(t).fields()
	folder := Fields{Type: TypeFolder, Keep: 3, Path: "/backup"}
	for _, c := range []struct {
		field  string
		base   Fields
		change func(*Fields)
	}{
		{"endpoint", s3, func(f *Fields) { f.Endpoint = "http://minio:9000" }},
		{"endpoint", s3, func(f *Fields) { f.Endpoint = "https://a:b@minio" }},
		{"endpoint", s3, func(f *Fields) { f.Endpoint = "https://minio/path" }},
		{"bucket", s3, func(f *Fields) { f.Bucket = "a/b" }},
		{"bucket", s3, func(f *Fields) { f.Bucket, f.PathStyle = "a.b", false }},
		{"prefix", s3, func(f *Fields) { f.Prefix = "a/../b" }},
		{"region", s3, func(f *Fields) { f.Region = "eu.evil.example/" }},
		{"ca", s3, func(f *Fields) { f.CA = "nope" }},
		{"accessKey", s3, func(f *Fields) { f.AccessKey = "a\r\nX: b" }},
		{"keep", s3, func(f *Fields) { f.Keep = 0 }},
		{"path", folder, func(f *Fields) { f.Path = "backup" }},
		{"path", folder, func(f *Fields) { f.Path = "/" }},
		{"path", folder, func(f *Fields) { f.Path = s.DataDir }},
		{"path", folder, func(f *Fields) { f.Path = s.DataDir + "/x/../backups" }},
		{"type", folder, func(f *Fields) { f.Type = "ftp" }},
	} {
		f := c.base
		c.change(&f)
		if _, err := s.Save(t.Context(), "", Input{Fields: f, Secret: "x"}); fieldOf(err, c.field) == "" {
			t.Errorf("%s accepted: %+v (%v)", c.field, f, err)
		}
	}
}

func TestFolder(t *testing.T) {
	s, _ := newTest(t)
	ctx := t.Context()
	test := func(dir string) string {
		r, _, err := s.Test(ctx, "", Input{Fields: Fields{Type: TypeFolder, Keep: 3, Path: dir}})
		if err != nil {
			t.Fatal(err)
		}
		return r.Error
	}
	dir := t.TempDir()
	if msg := test(dir); msg != "" || len(files(t, dir)) != 0 {
		t.Errorf("good folder: %q %v", msg, files(t, dir))
	}
	if msg := test(filepath.Join(dir, "none")); !strings.Contains(msg, "n'existe pas") {
		t.Errorf("missing: %q", msg)
	}
	// A link into /data is seen through.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(s.DataDir, link); err != nil {
		t.Fatal(err)
	}
	if msg := test(link); !strings.Contains(msg, "données de Leazone") {
		t.Errorf("link to the data: %q", msg)
	}
	inMemory = func(string) bool { return true }
	if msg := test(dir); !strings.Contains(msg, "en mémoire") {
		t.Errorf("tmpfs: %q", msg)
	}
	inMemory = func(string) bool { return false }

	// A link left in the share under the name of a copy is not read.
	name := s.copyName("20260102")
	if err := os.Symlink("/etc/hostname", filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	if _, err := (folder{dir}).get(ctx, name); err == nil {
		t.Error("link followed")
	}
}

// A share holds the copies of this node, of the other node and of another
// installation, and files of the user: only the first are ever deleted.
func TestRetention(t *testing.T) {
	s, _ := newTest(t)
	other := &Service{Node: s.Node, NodeID: "node2"} // same name, other data
	dir := t.TempDir()
	keepAlive := []string{"photo.jpg", "leazone-20200101.yaml", "leazone-backup-20200101-1200.yaml", s.copyName("20200101") + ".bak",
		other.copyName("20200101"), other.copyName("20200102"), other.copyName("20200101") + partSuffix, "x" + s.copyName("20200101")}
	renamed := strings.Replace(s.copyName("20260101"), "dns-1-maison", "ancien-nom", 1)
	for _, n := range append(slices.Clone(keepAlive), renamed, s.copyName("20260102"), s.copyName("20260103"), s.copyName("20260101")+partSuffix) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v, err := s.Save(t.Context(), "", Input{Fields: Fields{Type: TypeFolder, Enabled: true, Keep: 2, Path: dir}})
	if err != nil {
		t.Fatal(err)
	}
	daily(t, s, "20260104", "today")
	s.Tick(t.Context())
	want := append(slices.Clone(keepAlive), s.copyName("20260103"), s.copyName("20260104"))
	slices.Sort(want)
	if got := files(t, dir); !slices.Equal(got, want) {
		t.Errorf("after a send:\n got %v\nwant %v", got, want)
	}
	list, err := s.Files(t.Context(), v.ID)
	if err != nil || len(list) != 4 || !list[0].Mine || list[0].Date != "2026-01-04" || list[0].Node != "dns-1-maison" || list[3].Mine {
		t.Errorf("files: %+v %v", list, err)
	}
	if b, err := s.Read(t.Context(), v.ID, s.copyName("20260104")); err != nil || string(b) != "today" {
		t.Errorf("read: %q %v", b, err)
	}
	for _, n := range []string{"photo.jpg", "../" + s.copyName("20260104"), "leazone-20200101.yaml"} {
		if _, err := s.Read(t.Context(), v.ID, n); err != ErrMissing {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestSendAndRetry(t *testing.T) {
	s, a := newTest(t)
	srv := newFakeS3(t)
	ctx := t.Context()
	now := time.Date(2026, 1, 4, 8, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	v, err := s.Save(ctx, "", Input{Fields: srv.fields(), Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	state := func() State {
		l, err := s.List(ctx)
		if err != nil || len(l) != 1 {
			t.Fatal(l, err)
		}
		return l[0].State
	}
	s.Tick(ctx) // no daily backup yet
	if st := state(); !st.TriedAt.IsZero() {
		t.Fatalf("sent nothing: %+v", st)
	}

	// Failure: alert, then a retry only after the delay.
	daily(t, s, "20260104", "one")
	srv.fail = 503
	s.Tick(ctx)
	if st := state(); st.Fails != 1 || st.Error == "" {
		t.Fatalf("failure: %+v", st)
	}
	if err, ok := a.get(v.ID); !ok || err == nil {
		t.Fatal("no alert")
	}
	srv.fail = 0
	now = now.Add(10 * time.Minute)
	s.Tick(ctx)
	if srv.puts != 0 {
		t.Fatal("retried too early")
	}
	now = now.Add(6 * time.Minute)
	s.Tick(ctx)
	if st := state(); st.Fails != 0 || st.Error != "" || st.Name != s.copyName("20260104") || st.SentAt != now {
		t.Fatalf("retry: %+v", st)
	}
	if err, ok := a.get(v.ID); !ok || err != nil {
		t.Fatal("alert not cleared")
	}
	s.Tick(ctx)
	if srv.puts != 1 {
		t.Fatalf("sent %d times the same day", srv.puts)
	}

	// Another place has nothing yet; the next day too.
	f := srv.fields()
	f.Prefix = "autre"
	if _, err := s.Save(ctx, v.ID, Input{Fields: f}); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Name != "" {
		t.Errorf("state of the previous place: %+v", st)
	}
	s.Tick(ctx)
	daily(t, s, "20260105", "two")
	s.Tick(ctx)
	want := []string{"autre/" + s.copyName("20260104"), "autre/" + s.copyName("20260105"), "maison/dns/" + s.copyName("20260104")}
	if got := srv.names(); !slices.Equal(got, want) {
		t.Errorf("objects %v, want %v", got, want)
	}

	// Disabled, secondary node, or no daily backup: nothing leaves.
	daily(t, s, "20260106", "three")
	puts := srv.puts
	s.Primary = func() bool { return false }
	s.Tick(ctx)
	if _, ok := a.get(v.ID); ok {
		t.Error("alert state kept on a secondary node")
	}
	s.Primary = nil
	s.Password = func(context.Context) string { return "" }
	s.Tick(ctx)
	if _, err := s.SendNow(ctx, v.ID); err != ErrNoPassword {
		t.Errorf("send without password: %v", err)
	}
	s.Password = func(context.Context) string { return "x" }
	f.Enabled = false
	if _, err := s.Save(ctx, v.ID, Input{Fields: f}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	if srv.puts != puts {
		t.Error("sent although off")
	}
}

// A backup made while the clock was years ahead does not stop the sends once
// it is right again.
func TestFutureBackupDoesNotStopSends(t *testing.T) {
	s, _ := newTest(t)
	srv := newFakeS3(t)
	ctx := t.Context()
	now := time.Date(2030, 1, 4, 8, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	if _, err := s.Save(ctx, "", Input{Fields: srv.fields(), Secret: testSecret}); err != nil {
		t.Fatal(err)
	}
	daily(t, s, "20300104", "wrong clock")
	s.Tick(ctx)
	now = time.Date(2026, 1, 4, 8, 0, 0, 0, time.UTC)
	daily(t, s, "20260104", "one")
	s.Tick(ctx)
	s.Tick(ctx)
	want := []string{"maison/dns/" + s.copyName("20260104"), "maison/dns/" + s.copyName("20300104")}
	if got := srv.names(); !slices.Equal(got, want) || srv.puts != 2 {
		t.Fatalf("objects %v after %d sends, want %v", got, srv.puts, want)
	}
}

func TestSendNow(t *testing.T) {
	s, _ := newTest(t)
	srv := newFakeS3(t)
	now := time.Date(2026, 1, 4, 8, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	v, err := s.Save(t.Context(), "", Input{Fields: srv.fields(), Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	daily(t, s, "20260104", "morning")
	s.Tick(t.Context())
	if _, err := s.SendNow(t.Context(), v.ID); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if l, _ := s.List(t.Context()); !l[0].Sending && srv.count() == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not sent")
		}
	}
	// The fresh copy replaced the one of the day.
	if b, err := s.Read(t.Context(), v.ID, s.copyName("20260104")); err != nil || string(b) != "fresh" {
		t.Errorf("copy: %q %v", b, err)
	}
	if name, err := s.Delete(t.Context(), v.ID); err != nil || name != "Minio" || len(srv.names()) != 1 {
		t.Errorf("delete: %q %v %v", name, err, srv.names())
	}
}

// A destination that hangs keeps its place but gives the hand back.
func TestHungDestination(t *testing.T) {
	s, _ := newTest(t)
	release := make(chan struct{})
	f := Fields{ID: "a", Type: TypeFolder, Path: t.TempDir()}
	if !s.lock("a") {
		t.Fatal("lock")
	}
	err := s.use(t.Context(), f, "", 20*time.Millisecond, func(context.Context, target) error { <-release; return nil })
	if err == nil || !strings.Contains(err.Error(), "à temps") {
		t.Fatalf("use: %v", err)
	}
	if s.lock("a") {
		t.Fatal("free while the first operation is stuck")
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); !s.lock("a"); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never freed")
		}
	}
}

func TestCopyName(t *testing.T) {
	for _, node := range []string{"", "leazone", "DNS 1.maison", "é---", strings.Repeat("a", 39) + "-b" + strings.Repeat("c", 80)} {
		s := &Service{Node: node, NodeID: "n"}
		n := s.copyName("20260104")
		if m := copyRe.FindStringSubmatch(n); m == nil || m[2] != s.tag() {
			t.Errorf("%q: %s", node, n)
		}
	}
	if s := (&Service{Node: "x"}); len(s.copies([]entry{{name: "leazone-x-20260104.yaml"}})) != 0 {
		t.Error("name without tag")
	}
}

// A backup too large to be read back for a restore is not sent: the failure
// is reported instead of a copy of no use.
func TestTooLargeNotSent(t *testing.T) {
	s, a := newTest(t)
	srv := newFakeS3(t)
	v, err := s.Save(t.Context(), "", Input{Fields: srv.fields(), Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.find(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	send := func(size int) error {
		if !s.lock(d.ID) {
			t.Fatal("destination still busy")
		}
		return s.send(t.Context(), d, s.copyName("20260101"), make([]byte, size))
	}
	if err := send(MaxFile + 1); err == nil || len(srv.names()) != 0 {
		t.Fatalf("sent: %v %v", err, srv.names())
	}
	if err, _ := a.get(v.ID); err == nil {
		t.Fatal("no alert")
	}
	if err := send(MaxFile); err != nil || len(srv.names()) != 1 {
		t.Fatalf("largest allowed: %v %v", err, srv.names())
	}
}
