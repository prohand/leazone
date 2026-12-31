package tlsmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"testing"
	"time"
)

// A Let's Encrypt account made by an older version gets a P-384 key at the next
// request, which goes on with the old one if that is refused.
func TestOldACMEAccountGetsANewKey(t *testing.T) {
	ctx := context.Background()
	for _, refused := range []bool{false, true} {
		m := newTestManager(t)
		api := &fakeDeSEC{records: map[string][]string{}}
		apiSrv := httptest.NewServer(api.handler(t))
		defer apiSrv.Close()
		ca := newFakeACME(t, api.has)
		ca.noChange = refused
		m.acmeHTTP = ca.srv.Client()
		m.acmeBases = map[string]string{"desec": apiSrv.URL}
		m.acmeFixedWait = time.Millisecond
		if _, err := m.SaveACME(ctx, ACMEInput{Provider: "desec", Zone: "example.org", Directory: ca.url("/dir"),
			Names: []string{"dhcp.example.org"}, Credentials: map[string]string{"token": "secret-token"}}); err != nil {
			t.Fatal(err)
		}
		old, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalECPrivateKey(old)
		c, _ := m.loadACME(ctx)
		c.AccountEnc = m.box.Seal(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), aadACMEAccount)
		if err := m.db.PutSetting(ctx, acmeConfigKey, c); err != nil {
			t.Fatal(err)
		}
		want, changes := elliptic.P384(), 1
		if refused {
			want, changes = elliptic.P256(), 0
		}
		for range 2 { // the second time, the new key is used
			if err := m.StartACME(ctx); err != nil {
				t.Fatal(err)
			}
			m.WaitACME()
			if st := m.ACMEStatus(ctx); st.LastError != "" || m.Info().Key != "ECDSA P-384" {
				t.Fatalf("refused %v: %+v, %+v", refused, st, m.Info())
			}
			c, _ = m.loadACME(ctx)
			if k, _, err := m.account(c); err != nil || k.Curve != want || ca.rollovers != changes {
				t.Fatalf("refused %v: %v, %d changes", refused, err, ca.rollovers)
			}
		}
	}
}

func TestSelfSignedIsP384(t *testing.T) {
	m := newTestManager(t)
	if m.Info().Key != "ECDSA P-384" {
		t.Fatalf("%+v", m.Info())
	}
}
