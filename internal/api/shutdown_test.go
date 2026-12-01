package api

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// ListenAndServe returns only once the requests in progress are done (grace
// period of Shutdown), not as soon as the stop begins.
func TestListenAndServeWaitsForShutdown(t *testing.T) {
	h := newHarness(t, nil)
	started := make(chan struct{})
	var finished atomic.Bool
	h.srv.mux.HandleFunc("/zz-slow", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(700 * time.Millisecond)
		w.Write([]byte("ok"))
		finished.Store(true)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.srv.ListenAndServe(ctx, ln) }()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test
	reqDone := make(chan error, 1)
	go func() {
		resp, err := hc.Get("https://" + ln.Addr().String() + "/zz-slow")
		if err == nil {
			resp.Body.Close()
		}
		reqDone <- err
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if !finished.Load() {
			t.Fatalf("ListenAndServe returned (%v) before the request in progress ended", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return")
	}
	if err := <-reqDone; err != nil {
		t.Fatalf("request cut by the stop: %v", err)
	}
}
