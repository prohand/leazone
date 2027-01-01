package offsite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// sshServer is an SFTP server on a local port.
type sshServer struct {
	addr  *net.TCPAddr
	key   atomic.Pointer[ssh.Signer]
	more  atomic.Pointer[[]ssh.Signer] // other host keys
	user  ssh.PublicKey                // accepted besides the password
	tries atomic.Int32                 // authentications asked
	kex   atomic.Value                 // key exchange of the last connection
}

func newSigner(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(b))
}

func newSSHServer(t *testing.T) *sshServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &sshServer{addr: ln.Addr().(*net.TCPAddr)}
	k, _ := newSigner(t)
	s.key.Store(&k)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *sshServer) serve(c net.Conn) {
	defer c.Close()
	conf := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.tries.Add(1)
			if m.User() == "leazone" && string(pw) == "motdepasse" {
				return nil, nil
			}
			return nil, errors.New("no")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.tries.Add(1)
			if s.user != nil && bytes.Equal(k.Marshal(), s.user.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("no")
		},
	}
	conf.AddHostKey(*s.key.Load())
	if more := s.more.Load(); more != nil {
		for _, k := range *more {
			conf.AddHostKey(k)
		}
	}
	sc, chans, reqs, err := ssh.NewServerConn(c, conf)
	if err != nil {
		return
	}
	s.kex.Store(sc.Conn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange)
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, in, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range in {
				_ = r.Reply(r.Type == "subsystem", nil)
			}
		}()
		srv, _ := sftp.NewServer(ch)
		_ = srv.Serve()
		ch.Close()
	}
}

func (s *sshServer) fields(dir string) Fields {
	return Fields{Type: TypeSFTP, Enabled: true, Keep: 3, Host: "127.0.0.1", Port: s.addr.Port, User: "leazone", Auth: "password", Path: dir}
}

func TestSFTPHostKey(t *testing.T) {
	s, _ := newTest(t)
	srv := newSSHServer(t)
	dir := t.TempDir()
	in := Input{Fields: srv.fields(dir), Secret: "motdepasse"}

	// Never accepted silently: not saved without a confirmed key, and the
	// first test shows the key without sending the password.
	if _, err := s.Save(t.Context(), "", in); fieldOf(err, "hostKey") == "" {
		t.Fatalf("saved without host key: %v", err)
	}
	r, _, err := s.Test(t.Context(), "", in)
	if err != nil || r.OK || r.HostKey == "" || r.Changed || !strings.HasPrefix(r.Fingerprint, "SHA256:") {
		t.Fatalf("first test: %+v %v", r, err)
	}
	if n := srv.tries.Load(); n != 0 {
		t.Fatalf("%d authentications before the key was confirmed", n)
	}

	in.HostKey = r.HostKey
	if r, _, err = s.Test(t.Context(), "", in); err != nil || !r.OK {
		t.Fatalf("confirmed: %+v %v", r, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("test file left: %v", left)
	}
	v, err := s.Save(t.Context(), "", in)
	if err != nil || v.Fingerprint != r.Fingerprint && v.Fingerprint == "" {
		t.Fatalf("save: %+v %v", v, err)
	}

	// Another key on the same address: nothing is sent.
	other, _ := newSigner(t)
	srv.key.Store(&other)
	before := srv.tries.Load()
	if _, err := s.Files(t.Context(), v.ID); err == nil || !strings.Contains(err.Error(), "a changé") {
		t.Errorf("changed key: %v", err)
	}
	in.Secret = ""
	if r, _, err = s.Test(t.Context(), v.ID, in); err != nil || r.OK || !r.Changed || r.HostKey == in.HostKey {
		t.Errorf("test after a change: %+v %v", r, err)
	}
	if srv.tries.Load() != before {
		t.Error("password sent to a server with another key")
	}
	// The new key needs the password again.
	in.HostKey = r.HostKey
	if _, err := s.Save(t.Context(), v.ID, in); fieldOf(err, "secret") == "" {
		t.Errorf("saved password kept for another key: %v", err)
	}
}

// A server with several keys: a new one is not confirmed with P-256 when it has
// better, and a key already confirmed stays the one asked for.
func TestSFTPHostKeyChoice(t *testing.T) {
	signer := func(k crypto.Signer, err error) ssh.Signer {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromSigner(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	p256 := signer(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p384 := signer(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	rsa2048 := signer(rsa.GenerateKey(rand.Reader, 2048))
	rsa1024 := signer(rsa.GenerateKey(rand.Reader, 1024)) //nolint:gosec // the short key to avoid
	ed, _ := newSigner(t)

	s, _ := newTest(t)
	srv := newSSHServer(t)
	srv.key.Store(&ed)
	for _, c := range []struct {
		name      string
		more      []ssh.Signer
		confirmed ssh.Signer
		want      ssh.Signer
	}{
		{"P-384 first", []ssh.Signer{p256, rsa2048, p384}, nil, p384},
		{"then RSA", []ssh.Signer{p256, rsa2048}, nil, rsa2048},
		{"not a short RSA", []ssh.Signer{p256, rsa1024}, nil, p256},
		{"only Ed25519", nil, nil, ed},
		{"confirmed key kept", []ssh.Signer{p256, p384}, p256, p256},
		{"confirmed key gone", []ssh.Signer{p384}, p256, p384},
	} {
		srv.more.Store(&c.more)
		f := srv.fields(t.TempDir())
		if c.confirmed != nil {
			f.HostKey = marshalHostKey(c.confirmed.PublicKey())
		}
		if got, err := s.scanKey(t.Context(), f); err != nil || got != marshalHostKey(c.want.PublicKey()) {
			t.Errorf("%s: %q %v", c.name, got, err)
		}
	}
	// Alone, a short key is still shown: the administrator decides.
	srv.key.Store(&rsa1024)
	srv.more.Store(nil)
	if got, err := s.scanKey(t.Context(), srv.fields(t.TempDir())); err != nil || got != marshalHostKey(rsa1024.PublicKey()) {
		t.Errorf("only a short RSA: %q %v", got, err)
	}
}

func TestSFTPFiles(t *testing.T) {
	s, _ := newTest(t)
	srv := newSSHServer(t)
	user, private := newSigner(t)
	srv.user = user.PublicKey()
	dir := t.TempDir()
	f := srv.fields(dir)
	f.HostKey, f.Auth = marshalHostKey((*srv.key.Load()).PublicKey()), "key"
	open := func(f Fields, secret string) (target, error) { return s.open(t.Context(), f, secret) }

	c, err := open(f, private)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	for _, body := range []string{"one", "two"} { // the second replaces the first
		if err := c.put(t.Context(), "leazone-a.yaml", []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := c.get(t.Context(), "leazone-a.yaml"); err != nil || string(b) != "two" {
		t.Errorf("read: %q %v", b, err)
	}
	// Post-quantum with a server that knows it: a list in our configuration could drop it.
	if k := srv.kex.Load(); k != ssh.KeyExchangeMLKEM768X25519 {
		t.Errorf("key exchange: %v", k)
	}
	if fi, err := os.Stat(filepath.Join(dir, "leazone-a.yaml")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode: %v %v", fi, err)
	}
	if list, err := c.list(t.Context()); err != nil || len(list) != 1 {
		t.Errorf("list: %v %v", list, err)
	}
	if _, err := c.get(t.Context(), "leazone-b.yaml"); err != ErrMissing {
		t.Errorf("missing: %v", err)
	}

	f.Path = filepath.Join(dir, "none")
	c2, err := open(f, private)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.close()
	if err := c2.put(t.Context(), "leazone-a.yaml", nil); err == nil || !strings.Contains(err.Error(), "introuvable") {
		t.Errorf("missing folder: %v", err)
	}
	f.Auth = "password"
	if _, err := open(f, "wrong"); err == nil || !strings.Contains(err.Error(), "refusé") {
		t.Errorf("wrong password: %v", err)
	}
	// A key with a passphrase is refused with a clear text.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseKey(string(pem.EncodeToMemory(b))); err == nil || !strings.Contains(err.Error(), "phrase secrète") {
		t.Errorf("passphrase: %v", err)
	}
}

// plainServer is a server without the POSIX rename: a rename does not
// replace a file.
type plainServer struct {
	files map[string]string
	fail  string // source of the renames to refuse
}

func (p *plainServer) PosixRename(string, string) error { return errors.New("unsupported") }

func (p *plainServer) Rename(from, to string) error {
	_, taken := p.files[to]
	v, ok := p.files[from]
	if taken || !ok || from == p.fail {
		return errors.New("failure")
	}
	delete(p.files, from)
	p.files[to] = v
	return nil
}

func (p *plainServer) Remove(name string) error {
	if _, ok := p.files[name]; !ok {
		return os.ErrNotExist
	}
	delete(p.files, name)
	return nil
}

// Replacing a file on such a server never loses the old one before the new
// one is in place.
func TestReplaceWithoutPosixRename(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		fail  string
		want  map[string]string
	}{
		{"new", map[string]string{"a.part": "2"}, "", map[string]string{"a": "2"}},
		{"replaced", map[string]string{"a": "1", "a.part": "2"}, "", map[string]string{"a": "2"}},
		{"left by a cut", map[string]string{"a": "1", "a.old": "0", "a.part": "2"}, "", map[string]string{"a": "2"}},
		{"refused", map[string]string{"a": "1", "a.part": "2"}, "a.part", map[string]string{"a": "1", "a.part": "2"}},
	} {
		p := &plainServer{files: c.files, fail: c.fail}
		if err := replace(p, "a.part", "a"); (err != nil) != (c.fail != "") {
			t.Errorf("%s: %v", c.name, err)
		}
		if !maps.Equal(p.files, c.want) {
			t.Errorf("%s: %v", c.name, p.files)
		}
	}
}
