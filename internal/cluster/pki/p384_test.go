package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testKey384 = clusterKeyPrefix + "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

func curveOf(pub any) string {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return p.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "?"
}

// Every new key makes P-384 authorities and certificates only. A key made
// before keeps its Ed25519 authorities: the members of a running cluster must
// go on recognizing each other.
func TestAuthoritiesOfAKey(t *testing.T) {
	for key, want := range map[string]string{GenerateClusterKey(): "P-384", testKey384: "P-384", testKey: "Ed25519"} {
		k := mustKeys(t, key)
		for name, ca := range map[string]*CA{"nodes": mustCA(t)(k.NodeCA()), "witness": mustCA(t)(k.WitnessCA())} {
			if got := curveOf(ca.cert.PublicKey); got != want || IsP384(key) != (want == "P-384") {
				t.Errorf("%s, %s: %s", key, name, got)
			}
			c, err := ca.Issue("node:a")
			if err != nil {
				t.Fatal(err)
			}
			if got := curveOf(c.Leaf.PublicKey); got != "P-384" {
				t.Errorf("%s, %s: certificate %s", key, name, got)
			}
			if a := c.Leaf.SignatureAlgorithm; want == "P-384" && a != x509.ECDSAWithSHA384 {
				t.Errorf("%s, %s: signed with %s", key, name, a)
			}
		}
	}
}

// The derivation is written in every node and witness: another result would cut
// them off from each other after an update.
func TestP384Derivation(t *testing.T) {
	k := mustKeys(t, testKey384)
	if got, want := k.WitnessKey(), goldenWitness384; got != want {
		t.Errorf("witness key %q", got)
	}
	wca := mustCA(t)(k.WitnessCA())
	p := wca.cert.PublicKey.(*ecdsa.PublicKey)
	if got := elliptic.MarshalCompressed(p.Curve, p.X, p.Y); hexOf(got) != goldenWitnessCA384 {
		t.Errorf("witness CA %s", hexOf(got))
	}
	if k.ID() != goldenID384 {
		t.Errorf("ID %s", k.ID())
	}
}

func TestP384MutualTLS(t *testing.T) {
	k := mustKeys(t, testKey384)
	ca := mustCA(t)(k.NodeCA())
	ts := serve(t, ca, "node:a", AnyNode)
	if body, err := get(ts.URL, mustCA(t)(mustKeys(t, testKey384).NodeCA()), "node:b", AnyNode); err != nil || body != "ok node:b" {
		t.Fatalf("member: %q %v", body, err)
	}
	if _, err := get(ts.URL, mustCA(t)(mustKeys(t, testKey).NodeCA()), "node:b", AnyNode); !IsMismatch(err) {
		t.Fatalf("Ed25519 certificate: %v", err)
	}

	// The witness only has the public key of the node CA.
	cfg, protected, err := WitnessServer(k.WitnessKey())
	if err != nil || !protected {
		t.Fatalf("%v %v", protected, err)
	}
	clients, _, err := WitnessClients(k.WitnessKey())
	if err != nil {
		t.Fatal(err)
	}
	if clients.key != nil {
		t.Fatal("the witness can sign for the nodes")
	}
	if cn := cfg.Certificates[0].Leaf.Subject.CommonName; cn != WitnessName {
		t.Fatal(cn)
	}
	node, _ := ca.Issue("node:a")
	if err := clients.check(node.Leaf, AnyNode); err != nil {
		t.Errorf("node refused by the witness: %v", err)
	}
	forged, _ := mustCA(t)(k.WitnessCA()).Issue("node:a")
	if err := clients.check(forged.Leaf, AnyNode); err == nil {
		t.Error("certificate made with the witness key accepted as a node")
	}
}

// A key that lost a character is told so, in every form.
func TestDamagedP384Key(t *testing.T) {
	for _, key := range []string{testKey384[:len(testKey384)-1], testKey384 + "A", clusterKeyPrefix + "0123456789abcdef", strings.Replace(testKey384, "A", "=", 1)} {
		if _, err := DeriveKeys(key); err == nil {
			t.Errorf("%q accepted", key)
		}
	}
	wk := mustKeys(t, testKey384).WitnessKey()
	alone, pub, _ := strings.Cut(wk, ".")
	old := mustKeys(t, testKey).WitnessKey()
	for _, key := range []string{alone, alone + ".", wk[:len(wk)-1], wk + "A", alone + "." + pub[:43], // cut
		alone + "." + strings.Repeat("A", len(pub)), // not on the curve
		old + "." + pub, strings.Replace(wk, witnessKeyPrefix2, witnessKeyPrefix, 1)} { // of the other kind
		if IsWitnessKey(key) {
			t.Errorf("%q accepted", key)
		}
	}
}

// A member that has no post-quantum exchange is refused, instead of served with
// a classic one that nobody would notice.
func TestClassicKeyExchangeRefused(t *testing.T) {
	ca := mustCA(t)(mustKeys(t, testKey384).NodeCA())
	c, _ := ca.Issue("node:a")
	classic := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	try := func(server, client []tls.CurveID) error {
		ts := httptest.NewUnstartedServer(http.NotFoundHandler())
		ts.TLS, ts.Config.ErrorLog = ca.ServerConfig(c, AnyNode), log.New(io.Discard, "", 0)
		cfg := ca.ClientConfig(c, AnyNode)
		if server != nil {
			ts.TLS.CurvePreferences = server
		}
		if client != nil {
			cfg.CurvePreferences = client
		}
		ts.StartTLS()
		defer ts.Close()
		resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}).Get(ts.URL)
		if err == nil {
			resp.Body.Close()
			if resp.TLS.CurveID != tls.X25519MLKEM768 {
				t.Errorf("%v", resp.TLS.CurveID)
			}
		}
		return err
	}
	if err := try(nil, nil); err != nil {
		t.Fatal(err)
	}
	if try(nil, classic) == nil {
		t.Error("server: classic exchange accepted")
	}
	if try(classic, nil) == nil {
		t.Error("client: classic exchange accepted")
	}
	// The versions up to 1.13.1 offer both.
	both := append([]tls.CurveID{tls.X25519MLKEM768}, classic...)
	if err := errors.Join(try(both, nil), try(nil, both)); err != nil {
		t.Errorf("older member: %v", err)
	}
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

const (
	goldenWitness384   = "lzw2-YPk15pbZ9xud7yah5C7ImqlVCCRrJhRiwhN81ANbshU.Am6HHG23LrXYYe15l_iwBX6As29sVuyUq9XufD5JOf11GakTO8I06nBH6RNYh5CSOA"
	goldenWitnessCA384 = "02180554bac100c709cf1098f26a96ee317ccc995ba4219bab64508fa8b88f6a2d32d887dda57a7c527b891eb8db0d660f"
	goldenID384        = "ab4f39f868698e2a"
)
