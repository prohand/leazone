package cluster

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/witness"
)

// kept opens n connections that send nothing, and tells how many the server
// keeps.
func kept(t *testing.T, addr string, n int) int {
	t.Helper()
	var conns []net.Conn
	for range n {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	open := 0
	time.Sleep(300 * time.Millisecond) // the refused ones are closed at once
	for _, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			open++
		}
	}
	return open
}

// The port of a node and the one of the witness bound the connections of
// machines that are not nodes.
func TestClusterPortLimited(t *testing.T) {
	const n, most = 100, 40
	h := newHarness(t)
	n1 := h.add("node1", "primary")
	h.start(n1, "primary")
	if got := kept(t, n1.addr, n); got == 0 || got > most {
		t.Errorf("node: %d connections kept", got)
	}
	keys, err := pki.DeriveKeys(testKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, done := freeAddr(t), make(chan error, 1)
	go func() { done <- witness.Run(ctx, addr, filepath.Join(t.TempDir(), "w"), keys.WitnessKey(), quiet) }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := kept(t, addr, n); got == 0 || got > most {
		t.Errorf("witness: %d connections kept", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// A node follows no redirection: what it sends is for its peer.
func TestNoRedirect(t *testing.T) {
	followed := false
	to := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer to.Close()
	from := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, to.URL, http.StatusTemporaryRedirect)
	}))
	defer from.Close()
	n := idleNode(t, nil)
	n.client.Transport, n.wclient.Transport = http.DefaultTransport, http.DefaultTransport
	ctx, in := context.Background(), map[string]string{"a": "b"}
	if err := n.post(ctx, from.URL, in, nil); err == nil {
		t.Error("peer: no error")
	}
	if _, err := n.doLong(ctx, http.MethodPost, from.URL, in, nil); err == nil {
		t.Error("snapshot: no error")
	}
	if _, err := n.doWith(ctx, n.wclient, maxWitness, http.MethodPost, from.URL, in, nil); err == nil {
		t.Error("witness: no error")
	}
	if followed {
		t.Error("redirection followed")
	}
}
