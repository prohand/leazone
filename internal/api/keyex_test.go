package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/keyex"
)

type tlsView struct {
	Subject    string `json:"subject"`
	Connection struct {
		ViaProxy    bool        `json:"viaProxy"`
		KeyExchange *keyex.Info `json:"keyExchange"`
	} `json:"connection"`
}

// The HTTPS page tells how the connection of the browser agreed on its keys.
func TestConnectionKeyExchange(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h)
	get := func() (v tlsView) {
		if st := c.do("GET", "/api/v1/settings/tls", nil, &v); st != 200 || v.Subject == "" || v.Connection.ViaProxy {
			t.Fatalf("status %d, %+v", st, v)
		}
		return v
	}
	if k := get().Connection.KeyExchange; k == nil || !k.PostQuantum {
		t.Fatalf("current client: %+v", k)
	}
	tr := c.hc.Transport.(*http.Transport)
	tr.CloseIdleConnections()
	tr.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
	if k := get().Connection.KeyExchange; k == nil || k.PostQuantum || k.Name != "X25519" {
		t.Fatalf("old client: %+v", k)
	}
	// Behind a proxy, the one of the browser is not known: not the one of the proxy.
	w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{HandshakeComplete: true, CurveID: tls.X25519MLKEM768}
	h.srv.getTLS(w, r.WithContext(context.WithValue(r.Context(), keyClient, clientInfo{ViaProxy: true})))
	var v tlsView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || !v.Connection.ViaProxy || v.Connection.KeyExchange != nil {
		t.Fatalf("proxy: %v %s", err, w.Body)
	}
}

// The real server of the interface (also used for DNS over TLS), not the one of
// the tests: a list of curves in its configuration could drop the hybrid one.
func TestServerOffersPostQuantum(t *testing.T) {
	h := newHarness(t, nil)
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	ts.TLS = h.srv.tls.TLSConfig()
	ts.StartTLS()
	defer ts.Close()
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // self-signed, only the handshake is tested
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cs := c.(*tls.Conn).ConnectionState()
	if k := keyex.Of(&cs); k == nil || !k.PostQuantum {
		t.Fatalf("key exchange: %+v", k)
	}
}
