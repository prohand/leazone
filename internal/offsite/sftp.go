package offsite

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// maxRead bounds what a server can send during one session: the client
// library keeps a whole folder listing in memory.
const maxRead = MaxFile + 32<<20

// limitedConn stops a server that sends without end.
type limitedConn struct {
	net.Conn
	left int64
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errors.New("le serveur envoie trop de données")
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// parseKey reads a private key without passphrase.
func parseKey(pem string) (ssh.Signer, error) {
	k, err := ssh.ParsePrivateKey([]byte(strings.TrimSpace(pem) + "\n"))
	var locked *ssh.PassphraseMissingError
	if errors.As(err, &locked) {
		return nil, errors.New("clé protégée par une phrase secrète : créez une clé réservée à Leazone, sans phrase")
	}
	if err != nil {
		return nil, errors.New("clé privée illisible (format OpenSSH ou PEM attendu)")
	}
	return k, nil
}

// connect opens the SSH connection. check sees the key of the server before
// any authentication; refusing it ends the connection.
func connect(ctx context.Context, f Fields, auth []ssh.AuthMethod, algos []string, check func(ssh.PublicKey) error) (*ssh.Client, error) {
	addr := net.JoinHostPort(f.Host, strconv.Itoa(f.Port))
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connexion impossible : %w", err)
	}
	if d, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(d)
	}
	// The deadline does not cover a caller that gives up before it.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	conn, chans, reqs, err := ssh.NewClientConn(&limitedConn{Conn: raw, left: maxRead}, addr, &ssh.ClientConfig{
		User: f.User, Auth: auth, HostKeyAlgorithms: algos, ClientVersion: "SSH-2.0-Leazone", Timeout: 10 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { return check(k) },
	})
	if err != nil {
		stop()
		raw.Close()
		return nil, err
	}
	return ssh.NewClient(conn, chans, reqs), nil
}

var errScanned = errors.New("host key read")

// strongHostKeys are the kinds of key asked for first on a server never seen: a
// server often has several, and the library prefers P-256, which NIST
// deprecated with Ed25519 at the end of 2026. ML-DSA needs Go 1.27.
var strongHostKeys = []string{ssh.KeyAlgoMLDSA65, ssh.KeyAlgoMLDSA87, ssh.KeyAlgoMLDSA44, ssh.KeyAlgoMLDSA44Ed25519,
	ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}

// minRSA: a shorter RSA key is a worse choice than any other key.
const minRSA = 2048

// hostKeyAlgorithms lists what the library knows, the strong ones first. The
// others stay: a server may have nothing else.
func hostKeyAlgorithms() []string {
	known := ssh.SupportedAlgorithms().HostKeys
	var out []string
	for _, a := range strongHostKeys {
		if slices.Contains(known, a) {
			out = append(out, a)
		}
	}
	for _, a := range known {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func shortRSA(line string) bool {
	k, err := parseHostKey(line)
	if err != nil {
		return false
	}
	c, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	r, ok := c.CryptoPublicKey().(*rsa.PublicKey)
	return ok && r.N.BitLen() < minRSA
}

// scanKey returns the key of the server without authenticating. When a key
// is already confirmed, the same kind of key is asked for.
func (s *Service) scanKey(ctx context.Context, f Fields) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	try := func(algos []string) (got string, err error) {
		c, err := connect(ctx, f, nil, algos, func(k ssh.PublicKey) error {
			got = marshalHostKey(k)
			return errScanned
		})
		if err == nil {
			c.Close() // cannot happen: the key is always refused
		}
		if got != "" {
			return got, nil
		}
		return "", sshError(err)
	}
	if f.HostKey != "" {
		if k, err := parseHostKey(f.HostKey); err == nil {
			if got, err := try(algorithms(k)); err == nil {
				return got, nil
			}
		}
	}
	algos := hostKeyAlgorithms()
	got, err := try(algos)
	if err == nil && shortRSA(got) {
		rest := slices.DeleteFunc(algos, func(a string) bool { return a == ssh.KeyAlgoRSASHA512 || a == ssh.KeyAlgoRSASHA256 })
		if other, err := try(rest); err == nil {
			return other, nil
		}
	}
	return got, err
}

// algorithms lists the signatures of a kind of key.
func algorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{k.Type()}
}

func sshError(err error) error {
	if err == nil {
		return errors.New("le serveur n'a pas donné sa clé")
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return errors.New("utilisateur, mot de passe ou clé refusé par le serveur")
	}
	return errors.New(clip(err.Error()))
}

type sftpTarget struct {
	ssh *ssh.Client
	c   *sftp.Client
	dir string
}

func dialSFTP(ctx context.Context, f Fields, secret string) (target, error) {
	want, err := parseHostKey(f.HostKey)
	if err != nil {
		return nil, errors.New("clé du serveur non confirmée : testez la destination")
	}
	var auth []ssh.AuthMethod
	if f.Auth == "key" {
		k, err := parseKey(secret)
		if err != nil {
			return nil, err
		}
		auth = []ssh.AuthMethod{ssh.PublicKeys(k)}
	} else {
		// Some servers only offer the password as a question.
		auth = []ssh.AuthMethod{ssh.Password(secret), ssh.KeyboardInteractive(func(_, _ string, q []string, echo []bool) ([]string, error) {
			if len(q) == 0 {
				return nil, nil
			}
			if len(q) != 1 || echo[0] {
				return nil, errors.New("question inattendue du serveur")
			}
			return []string{secret}, nil
		})}
	}
	changed := false
	client, err := connect(ctx, f, auth, algorithms(want), func(k ssh.PublicKey) error {
		if marshalHostKey(k) != marshalHostKey(want) {
			changed = true
			return errors.New("host key changed")
		}
		return nil
	})
	if changed || (err != nil && strings.Contains(err.Error(), "no common algorithm for host key")) {
		return nil, errors.New("la clé du serveur a changé : rien n'a été envoyé. Vérifiez le serveur, puis testez la destination pour confirmer sa nouvelle clé")
	}
	if err != nil {
		return nil, sshError(err)
	}
	c, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return nil, errors.New("le serveur ne propose pas SFTP : " + clip(err.Error()))
	}
	return &sftpTarget{ssh: client, c: c, dir: f.Path}, nil
}

func (t *sftpTarget) close() {
	t.c.Close()
	t.ssh.Close()
}

func (t *sftpTarget) put(ctx context.Context, name string, data []byte) error {
	if fi, err := t.c.Stat(t.dir); err != nil {
		return t.err(err, "dossier introuvable sur le serveur : "+t.dir)
	} else if !fi.IsDir() {
		return errors.New("ce n'est pas un dossier : " + t.dir)
	}
	final := path.Join(t.dir, name)
	tmp := final + partSuffix
	f, err := t.c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return t.err(err, "")
	}
	_ = f.Chmod(0o600) // best effort: the content is encrypted anyway
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		var fi os.FileInfo
		if fi, err = t.c.Stat(tmp); err == nil && fi.Size() != int64(len(data)) {
			err = errors.New("fichier incomplet sur le serveur")
		}
	}
	if err == nil {
		err = replace(t.c, tmp, final)
	}
	if err != nil {
		_ = t.c.Remove(tmp)
		return t.err(err, "")
	}
	return nil
}

// replace renames tmp to final, which may exist. Without the POSIX extension
// a rename does not replace a file: the old one is set aside, and put back
// when the new one cannot take its place.
func replace(c interface {
	PosixRename(from, to string) error
	Rename(from, to string) error
	Remove(name string) error
}, tmp, final string) error {
	if c.PosixRename(tmp, final) == nil {
		return nil
	}
	if c.Rename(tmp, final) == nil {
		return nil
	}
	old := final + oldSuffix
	_ = c.Remove(old)
	aside := c.Rename(final, old) == nil
	err := c.Rename(tmp, final)
	if aside {
		if err == nil {
			_ = c.Remove(old)
		} else {
			_ = c.Rename(old, final)
		}
	}
	return err
}

func (t *sftpTarget) list(ctx context.Context) ([]entry, error) {
	files, err := t.c.ReadDirContext(ctx, t.dir)
	if err != nil {
		return nil, t.err(err, "dossier introuvable sur le serveur : "+t.dir)
	}
	out := []entry{}
	for _, f := range files {
		if strings.HasPrefix(f.Name(), "leazone-") && f.Mode().IsRegular() && len(out) < maxEntries {
			out = append(out, entry{f.Name(), f.Size()})
		}
	}
	return out, nil
}

func (t *sftpTarget) get(_ context.Context, name string) ([]byte, error) {
	f, err := t.c.Open(path.Join(t.dir, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrMissing
		}
		return nil, t.err(err, "")
	}
	defer f.Close()
	return readAll(f)
}

func (t *sftpTarget) del(_ context.Context, name string) error {
	return t.err(t.c.Remove(path.Join(t.dir, name)), "")
}

func (t *sftpTarget) err(err error, missing string) error {
	switch {
	case err == nil:
		return nil
	case missing != "" && errors.Is(err, os.ErrNotExist):
		return errors.New(missing)
	case errors.Is(err, os.ErrPermission):
		return errors.New("le serveur refuse l'accès à ce dossier")
	}
	return errors.New(clip(err.Error()))
}

// readAll reads a backup, within the limit.
func readAll(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFile {
		return nil, errors.New("fichier trop gros (32 Mo au plus)")
	}
	return b, nil
}
