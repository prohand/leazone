// Package pki derives the cluster keys from the shared cluster key and issues
// certificates kept in memory only. There is no enrollment step: knowing the cluster
// key is what makes a cluster node.
//
// Key schedule (protocol 2):
//
//	root        = Argon2id(cluster key, fixed domain salt)      slow, once per process
//	node CA     = P-384(HKDF(root, "node-ca-p384"))           nodes only (port 7443)
//	key ID      = HKDF(root, "key-id")                        names the key
//	KEK         = HKDF(root, "dek-wrap")                      wraps the data key in snapshots
//	witness key = HKDF(root, "witness")                       given to the witness
//	witness CA  = P-384(HKDF(witness key, "witness-ca-p384"))
//
// The cluster key itself says which authorities it makes: P-384 for one that
// starts with clusterKeyPrefix, Ed25519 ("node-ca-ed25519") for any other, made
// up to 1.13.1 or chosen by hand. NIST deprecated the curves under 384 bits at
// the end of 2026. So a cluster moves to P-384 by changing its key, with
// everything that makes that change safe while it runs (cluster/keys.go), and
// no member ever accepts both for the same key: whoever could forge an Ed25519
// certificate gains nothing once the key was changed.
//
// The witness only holds the witness key: it can derive the witness CA but
// nothing on the node side (one-way derivation). It proves its identity with
// a certificate of the witness CA. The key given to it also carries the public
// key of the node CA (WitnessInstallKey): it then serves only certificates of
// the node CA, which its own key cannot make. A witness installed with the key
// alone (1.8.0 and before) serves certificates of the witness CA: nodes have
// both and present the one it asks for. Certificates carry the identity in their
// common name: "node:<id>" for a node, "witness" for the witness, and every
// TLS configuration checks it.
package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

// MinKeyLength is the minimum length of the cluster key.
const MinKeyLength = 16

// Argon2id parameters of the root key. 64 MiB and 3 passes take well under
// a second on a small host (Raspberry Pi) and are computed once per process.
const (
	argonTime    = 3
	argonMemKiB  = 64 * 1024
	argonThreads = 4
	argonSalt    = "leazone-cluster-key/v2"
)

// Validity of every certificate. It does not depend on the clock: a node or a
// witness that starts before its clock is set (no battery, NTP not reached yet)
// would keep a certificate that the others refuse, long after the clock is
// right. A certificate only lives as long as its process, and what it proves is
// the cluster key.
var (
	validFrom  = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	validUntil = time.Date(2124, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Names used in certificates.
const (
	// NodePrefix starts the common name of a node certificate ("node:<id>").
	NodePrefix = "node:"
	// WitnessName is the common name of the witness certificate.
	WitnessName = "witness"
	// clusterKeyPrefix marks a cluster key whose authorities are P-384. An
	// older version would derive Ed25519 ones from it: it must not get it.
	clusterKeyPrefix = "lzk2-"
	// witnessKeyPrefix marks a witness key, so it is not confused with a
	// cluster key; the second one is for the P-384 authorities, and refused by
	// a witness that does not know them.
	witnessKeyPrefix  = "lzw1-"
	witnessKeyPrefix2 = "lzw2-"
	// nodeCAName is the common name of the node CA.
	nodeCAName = "Leazone cluster CA"
)

// Keys are the secrets derived from the cluster key.
type Keys struct {
	root []byte
	p384 bool
}

// IsP384 reports whether the authorities of a cluster key are P-384.
func IsP384(clusterKey string) bool { return strings.HasPrefix(clusterKey, clusterKeyPrefix) }

var (
	rootMu    sync.Mutex
	rootCache = map[string][]byte{}
)

// DeriveKeys runs the slow derivation of the cluster key (memoized: the
// same key is stretched once per process).
func DeriveKeys(clusterKey string) (*Keys, error) {
	if len(clusterKey) < MinKeyLength {
		return nil, fmt.Errorf("la clé de cluster doit faire au moins %d caractères (générez-la avec : leazone cluster gen-key)", MinKeyLength)
	}
	if IsP384(clusterKey) {
		// Always generated: a character lost in a copy is told at once, instead
		// of members that refuse each other.
		if b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(clusterKey, clusterKeyPrefix)); err != nil || len(b) != 32 {
			return nil, errors.New("clé de cluster incomplète ou modifiée : copiez-la en entier")
		}
	}
	rootMu.Lock()
	defer rootMu.Unlock()
	root, ok := rootCache[clusterKey]
	if !ok {
		root = argon2.IDKey([]byte(clusterKey), []byte(argonSalt), argonTime, argonMemKiB, argonThreads, 32)
		rootCache[clusterKey] = root
	}
	return &Keys{root: root, p384: IsP384(clusterKey)}, nil
}

// WeakKey reports whether a cluster key looks too weak to resist an offline
// guessing attack: neither 32 random bytes in base64 nor 32 characters long.
func WeakKey(clusterKey string) bool {
	if len(clusterKey) >= 32 {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(clusterKey); err == nil && len(b) >= 32 {
			return false
		}
	}
	return true
}

// GenerateClusterKey returns a new random cluster key (32 bytes), whose
// authorities are P-384.
func GenerateClusterKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return clusterKeyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func (k *Keys) sub(info string, n int) []byte {
	b, err := hkdf.Key(sha256.New, k.root, []byte("leazone-cluster"), info, n)
	if err != nil {
		panic(err) // only fails for n too large
	}
	return b
}

// NodeCA is the authority of the nodes (port 7443 between nodes).
func (k *Keys) NodeCA() (*CA, error) {
	if k.p384 {
		return newCA384(k.sub("node-ca-p384", p384Size), nodeCAName)
	}
	return newCA(k.sub("node-ca-ed25519", ed25519.SeedSize), nodeCAName)
}

// ID tells two cluster keys apart without revealing them.
func (k *Keys) ID() string { return hex.EncodeToString(k.sub("key-id", 8)) }

// KEK derives the key that wraps the data encryption key in snapshots.
func (k *Keys) KEK() []byte { return k.sub("dek-wrap", 32) }

// WitnessKey is the secret of the witness, printable. Up to 1.8.0, a witness
// was installed with only this: it cannot tell a node from someone else who has
// it (see WitnessInstallKey). With the P-384 authorities, it is the same as
// WitnessInstallKey: no witness that knows them needs less.
func (k *Keys) WitnessKey() string {
	if k.p384 {
		key, err := k.WitnessInstallKey()
		if err != nil {
			panic(err) // the derivation of a P-384 key failed: see newCA384
		}
		return key
	}
	return witnessKeyPrefix + base64.RawURLEncoding.EncodeToString(k.sub("witness", 32))
}

// WitnessInstallKey is what the witness is installed with: its key and the
// public key of the node CA.
func (k *Keys) WitnessInstallKey() (string, error) {
	ca, err := k.NodeCA()
	if err != nil {
		return "", err
	}
	prefix, pub := witnessKeyPrefix, []byte(nil)
	switch p := ca.cert.PublicKey.(type) {
	case ed25519.PublicKey:
		pub = p
	case *ecdsa.PublicKey:
		prefix, pub = witnessKeyPrefix2, elliptic.MarshalCompressed(p.Curve, p.X, p.Y)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(k.sub("witness", 32)) + "." + base64.RawURLEncoding.EncodeToString(pub), nil
}

// WitnessCA is the witness authority (also derived by the nodes).
func (k *Keys) WitnessCA() (*CA, error) { return WitnessCA(k.WitnessKey()) }

// WitnessCA derives the witness authority from a witness key.
func WitnessCA(witnessKey string) (*CA, error) {
	w, err := parseWitnessKey(witnessKey)
	if err != nil {
		return nil, err
	}
	const name = "Leazone witness CA"
	if w.p384 {
		scalar, err := hkdf.Key(sha256.New, w.secret, []byte("leazone-witness"), "witness-ca-p384", p384Size)
		if err != nil {
			return nil, err
		}
		return newCA384(scalar, name)
	}
	seed, err := hkdf.Key(sha256.New, w.secret, []byte("leazone-witness"), "witness-ca-ed25519", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return newCA(seed, name)
}

// WitnessCluster identifies the cluster of a witness key without revealing it.
// It is the same for every form of the key of one cluster (WitnessKey,
// WitnessInstallKey).
func WitnessCluster(witnessKey string) (string, error) {
	w, err := parseWitnessKey(witnessKey)
	if err != nil {
		return "", err
	}
	id, err := hkdf.Key(sha256.New, w.secret, []byte("leazone-witness"), "cluster-id", 8)
	return hex.EncodeToString(id), err
}

// WitnessServer is the TLS configuration of the witness. protected: its key
// carries the public key of the node CA, and only nodes are served.
func WitnessServer(witnessKey string) (cfg *tls.Config, protected bool, err error) {
	clients, protected, err := WitnessClients(witnessKey)
	if err != nil {
		return nil, false, err
	}
	cfg, err = WitnessServerFor(witnessKey, clients)
	return cfg, protected, err
}

// WitnessClients is the authority of the clients that a witness with this key
// serves (see WitnessServer).
func WitnessClients(witnessKey string) (clients *CA, protected bool, err error) {
	w, err := parseWitnessKey(witnessKey)
	if err != nil {
		return nil, false, err
	}
	if w.nodePub == nil {
		clients, err = WitnessCA(witnessKey)
		return clients, false, err
	}
	// The certificate of the node CA as the nodes build it, but its
	// signature: a trusted root is known by its name and key only.
	signer, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	clients, err = newRoot(w.nodePub, signer, nodeCAName)
	return clients, true, err
}

// WitnessServerFor is the TLS configuration of a witness that proves itself
// with witnessKey and serves the nodes of clients.
func WitnessServerFor(witnessKey string, clients *CA) (*tls.Config, error) {
	ca, err := WitnessCA(witnessKey)
	if err != nil {
		return nil, err
	}
	cert, err := ca.Issue(WitnessName)
	if err != nil {
		return nil, err
	}
	return clients.ServerConfig(cert, AnyNode), nil
}

// IsWitnessKey reports whether s has the format of a witness key.
func IsWitnessKey(s string) bool {
	_, err := parseWitnessKey(s)
	return err == nil
}

// witnessKey is a witness key, read.
type witnessKey struct {
	secret  []byte
	nodePub crypto.PublicKey // of the node CA; nil: WitnessKey alone (1.8.0 and before)
	p384    bool
}

func parseWitnessKey(s string) (w witnessKey, err error) {
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, witnessKeyPrefix)
	if !ok {
		if rest, w.p384 = strings.CutPrefix(s, witnessKeyPrefix2); !w.p384 {
			return w, errors.New("ce n'est pas une clé témoin (obtenez-la sur un nœud avec : leazone cluster witness-key)")
		}
	}
	invalid := errors.New("clé témoin invalide (obtenez-la sur un nœud avec : leazone cluster witness-key)")
	key, pub, install := strings.Cut(rest, ".")
	if w.secret, err = base64.RawURLEncoding.DecodeString(key); err != nil || len(w.secret) != 32 {
		return w, invalid
	}
	if !install {
		if w.p384 {
			return w, invalid // cut: it was never given without the public key
		}
		return w, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil {
		return w, invalid
	}
	if !w.p384 {
		if len(b) != ed25519.PublicKeySize {
			return w, invalid
		}
		w.nodePub = ed25519.PublicKey(b)
		return w, nil
	}
	x, y := elliptic.UnmarshalCompressed(elliptic.P384(), b) // also checks that it is on the curve
	if x == nil {
		return w, invalid
	}
	w.nodePub = &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}
	return w, nil
}

// CA is a certificate authority derived from a secret.
type CA struct {
	key  crypto.Signer // nil: only verifies
	cert *x509.Certificate
	pool *x509.CertPool
}

// newCA builds the Ed25519 CA of a seed. The same seed always gives the same CA
// key pair.
func newCA(seed []byte, name string) (*CA, error) { return caOf(ed25519.NewKeyFromSeed(seed), name) }

// p384Size is the length of a P-384 private key.
const p384Size = 48

// newCA384 builds the P-384 CA whose private key is scalar, random bytes. They
// are out of range (and refused) with a probability of 2^-190, too low for a
// second try.
func newCA384(scalar []byte, name string) (*CA, error) {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), scalar)
	if err != nil {
		return nil, err
	}
	return caOf(key, name)
}

func caOf(key crypto.Signer, name string) (*CA, error) {
	ca, err := newRoot(key.Public(), key, name)
	if err != nil {
		return nil, err
	}
	ca.key = key
	return ca, nil
}

// newRoot builds a CA that only verifies, of public key pub; signer signs its
// certificate.
func newRoot(pub crypto.PublicKey, signer crypto.Signer, name string) (*CA, error) {
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             validFrom,
		NotAfter:              validUntil,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{cert: cert, pool: pool}, nil
}

// Trust is an authority that only verifies: it accepts the certificates of
// each of cas. While the cluster key changes, both keys are valid.
func Trust(cas ...*CA) *CA {
	t := &CA{cert: cas[0].cert, pool: x509.NewCertPool()}
	for _, ca := range cas {
		t.pool.AddCert(ca.cert)
	}
	return t
}

// Accepts reports whether the client certificate of r is still accepted. The
// handshake checked it, but a connection stays open after the key it was made
// with is no longer valid.
func (ca *CA) Accepts(r *http.Request, allow Allow) bool {
	return r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && ca.check(r.TLS.PeerCertificates[0], allow) == nil
}

// Switching is the TLS configuration of a server whose keys can change while it
// runs: current gives the one of each new connection.
func Switching(current func() *tls.Config) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return current(), nil }}
}

// Issue returns a fresh certificate (common name: the identity), valid for
// both server and client authentication. It lives in memory only. Its key is
// P-384 under every CA: all the versions accept it.
func (ca *CA) Issue(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    validFrom,
		NotAfter:     validUntil,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// Allow decides whether a certificate common name is accepted.
type Allow func(cn string) bool

// AnyNode accepts a node certificate ("node:<id>").
func AnyNode(cn string) bool { return strings.HasPrefix(cn, NodePrefix) && len(cn) > len(NodePrefix) }

// OnlyWitness accepts the witness certificate.
func OnlyWitness(cn string) bool { return cn == WitnessName }

// MismatchError is returned when the peer's certificate is not one of ours
// (another cluster key, another protocol version, or not the expected role).
type MismatchError struct{ Err error }

func (e *MismatchError) Error() string {
	return "certificat de cluster refusé (clé de cluster ou version de protocole différente ?) : " + e.Err.Error()
}

func (e *MismatchError) Unwrap() error { return e.Err }

// verify checks that the peer certificate is signed by this CA and carries
// an accepted identity. Peers are addressed by IP, so the identity is the
// CA signature and the common name, not a host name.
func (ca *CA) verify(rawCerts [][]byte, allow Allow) error {
	if len(rawCerts) == 0 {
		return &MismatchError{errors.New("pas de certificat")}
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return &MismatchError{err}
	}
	return ca.check(cert, allow)
}

func (ca *CA) check(cert *x509.Certificate, allow Allow) error {
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return &MismatchError{err}
	}
	if allow != nil && !allow(cert.Subject.CommonName) {
		return &MismatchError{fmt.Errorf("identité %q non autorisée ici", cert.Subject.CommonName)}
	}
	return nil
}

// keyExchanges are the ones used between members: only with ML-KEM, so that a
// copy of the traffic, which carries secrets, stays unreadable if elliptic
// curves break. Every version offers this one; without this list, a member
// without it would be served with a classic exchange, and nobody would know.
var keyExchanges = []tls.CurveID{tls.X25519MLKEM768}

// ServerConfig requires a client certificate from this CA whose common
// name passes allow.
func (ca *CA) ServerConfig(cert tls.Certificate, allow Allow) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: keyExchanges,
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        ca.pool,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return ca.verify(raw, allow)
		},
	}
}

// ClientConfig presents our certificate and verifies the server against the
// CA and allow (host name checks are replaced by these, see verify).
func (ca *CA) ClientConfig(cert tls.Certificate, allow Allow) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: keyExchanges,
		Certificates:     []tls.Certificate{cert},
		// The standard verification needs a host name; we verify the chain
		// ourselves in VerifyPeerCertificate instead (CA pinning).
		InsecureSkipVerify: true, //nolint:gosec // replaced by VerifyPeerCertificate below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return ca.verify(raw, allow)
		},
	}
}

// Dialer returns the TLS dial function of a client (ClientConfig).
//
// An error of the handshake other than a MismatchError is never a mismatch
// (IsMismatch): until its end the server has not proved that it holds a
// certificate of the CA, and anyone at its address can send an alert. A server
// that refuses our certificate says so after the handshake (TLS 1.3).
func (ca *CA) Dialer(cert tls.Certificate, allow Allow) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: ca.ClientConfig(cert, allow)}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		var me *MismatchError
		if err != nil && !errors.As(err, &me) {
			var op *net.OpError
			if errors.As(err, &op) && op.Op == "remote error" {
				return nil, fmt.Errorf("connexion TLS refusée avant l'authentification : %v", op.Err)
			}
		}
		return c, err
	}
}

// PeerNodeID returns the node ID of the client certificate of r ("node:<id>").
func PeerNodeID(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	cn := r.TLS.PeerCertificates[0].Subject.CommonName
	if !AnyNode(cn) {
		return "", false
	}
	return strings.TrimPrefix(cn, NodePrefix), true
}

// IsMismatch reports whether err shows that the other side speaks TLS but
// with certificates of another cluster key or protocol version: either we
// refused its certificate, or it refused ours. Such a peer is running, even
// though nothing can be exchanged with it.
func IsMismatch(err error) bool {
	if err == nil {
		return false
	}
	var me *MismatchError
	if errors.As(err, &me) {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		// A TLS alert from the server (e.g. "bad certificate", "unknown
		// certificate authority") after it checked our certificate (an
		// earlier one is not reported as such: see Dialer).
		return strings.Contains(op.Err.Error(), "certificate")
	}
	return false
}
