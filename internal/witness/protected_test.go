package witness

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
)

// The key a witness is installed with lets it tell the nodes from someone who
// has that key; a witness that keeps the key of 1.8.0 serves the same clients
// as before, and says that it is not protected.
func TestOnlyNodesAreServed(t *testing.T) {
	keys, err := pki.DeriveKeys(nodesKey)
	if err != nil {
		t.Fatal(err)
	}
	install, err := keys.WitnessInstallKey()
	if err != nil {
		t.Fatal(err)
	}
	if k, legacy, err := ResolveKey(install, ""); err != nil || legacy || k != install {
		t.Fatalf("%q %v %v", k, legacy, err)
	}
	for _, bad := range []string{install + "A", install[:len(install)-4], keys.WitnessKey() + ".", strings.Replace(install, ".", "", 1)} {
		if _, _, err := ResolveKey(bad, ""); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
	nodeCA, _ := keys.NodeCA()
	// The authority that whoever has the installed key can build.
	witnessCA, err := pki.WitnessCA(install)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(ca *pki.CA) tls.Certificate {
		c, err := ca.Issue("node:a")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, c := range []struct {
		name      string
		key       string
		certs     []tls.Certificate
		served    bool
		protected bool
	}{
		{"new key, node", install, []tls.Certificate{cert(nodeCA), cert(witnessCA)}, true, true},
		{"new key, holder of the witness key", install, []tls.Certificate{cert(witnessCA)}, false, true},
		{"new key, no certificate", install, nil, false, true},
		{"key of 1.8.0, node", keys.WitnessKey(), []tls.Certificate{cert(nodeCA), cert(witnessCA)}, true, false},
		{"key of 1.8.0, node of 1.8.0", keys.WitnessKey(), []tls.Certificate{cert(witnessCA)}, true, false},
	} {
		var logs bytes.Buffer
		w, err := New(t.TempDir(), slog.New(slog.NewTextHandler(&logs, nil)))
		if err != nil {
			t.Fatal(err)
		}
		w.expires = time.Now()
		srv, err := w.Server(c.key)
		if err != nil {
			t.Fatal(err)
		}
		ts := &httptest.Server{Listener: httptest.NewUnstartedServer(nil).Listener, Config: srv, TLS: srv.TLSConfig}
		ts.StartTLS()
		cfg := witnessCA.ClientConfig(tls.Certificate{}, pki.OnlyWitness)
		cfg.Certificates = c.certs
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		b, _ := json.Marshal(proto.LeaseRequest{NodeID: "a", Name: "node1", LeaseMs: 6000})
		var out proto.LeaseResponse
		resp, err := hc.Post(ts.URL+"/witness/v1/acquire", "application/json", bytes.NewReader(b))
		if err == nil {
			err = json.NewDecoder(resp.Body).Decode(&out)
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		hc.CloseIdleConnections()
		ts.Close()
		if served := err == nil && out.Granted; served != c.served || served && (out.Protected != c.protected || out.Version == "") {
			t.Errorf("%s: %+v %v", c.name, out, err)
		}
		if got := w.State().PrimaryID; (got == "a") != c.served {
			t.Errorf("%s: primary %q", c.name, got)
		}
		if refused := strings.Contains(logs.String(), "client refusé"); refused == c.served {
			t.Errorf("%s: log %q", c.name, logs.String())
		}
	}
}
