package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dhcpsrv"
)

// served answers the requests of a node with the full exchange handlers of n.
func served(n *Node, onLeases func(size int)) rtFunc {
	mux := http.NewServeMux()
	mux.Handle("GET /cluster/v1/leases", answerFunc(n.hAllLeases))
	mux.Handle("GET /cluster/v1/leases6", answerFunc(n.hAllLeases6))
	mux.Handle("GET /cluster/v1/state", answerFunc(n.hFullState))
	return func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if strings.HasSuffix(r.URL.Path, "/leases") && onLeases != nil {
			onLeases(w.Body.Len())
		}
		return w.Result(), nil
	}
}

// All the leases of the peer come, in messages of a bounded size, however
// long what the clients sent is.
func TestLeasesExchangedByPages(t *testing.T) {
	from, to := idleNode(t, nil), idleNode(t, nil)
	addScope(t, from, "s")
	addScope(t, to, "s")
	var list []dhcpsrv.Lease
	for i := range 100 {
		l, _ := fromUpdate(proto.LeaseUpdate{ScopeID: "s", IP: fmt.Sprintf("10.0.0.%d", 100+i), MAC: fmt.Sprintf("aa:bb:cc:dd:ee:%02x", i),
			ClientID: strings.Repeat("ab", 50000), State: "bound", Starts: time.Now(), Ends: time.Now().Add(time.Hour), HLC: 5, Owner: "id-a"})
		list = append(list, l)
	}
	from.d.DHCP.ApplyRemote(context.Background(), list)
	pages, largest := 0, 0
	to.client.Transport = served(from, func(size int) { pages, largest = pages+1, max(largest, size) })
	if err := to.fullExchange(context.Background(), to.peers[testPeer]); err != nil {
		t.Fatal(err)
	}
	if got := len(to.d.DHCP.Leases()); got != len(list) || pages != 3 || largest > pageSize+1024 {
		t.Fatalf("%d leases in %d pages (%d bytes)", got, pages, largest)
	}
	// An older node asks without the parameter, and gets everything.
	out, code := from.hAllLeases(httptest.NewRequest(http.MethodGet, "/cluster/v1/leases", nil))
	if code != http.StatusOK || len(out.([]proto.LeaseUpdate)) != len(list) {
		t.Fatalf("answer to an older node: %d", code)
	}
	if _, code := from.hAllLeases(httptest.NewRequest(http.MethodGet, "/cluster/v1/leases?page=x", nil)); code != http.StatusBadRequest {
		t.Fatalf("made-up page: %d", code)
	}
}

// New DHCP addresses only wait for the leases of the peer, not for its audit
// log and history, whose size has no limit.
func TestDHCPDoesNotWaitForState(t *testing.T) {
	n := idleNode(t, nil)
	fail := true
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/state") && fail {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`[{"table":`)), Header: http.Header{}}, nil
		}
		return jsonResp([]int{}), nil
	})
	p := n.peers[testPeer]
	followerOf(n)
	n.mu.Lock()
	n.heardRound = true
	n.mu.Unlock()
	pulled := func() (needed, running bool) {
		n.mu.Lock()
		defer n.mu.Unlock()
		p.lastIn = time.Now()
		return p.needState, p.statePulling
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	if n.DHCPReady() {
		t.Fatal("ready before the exchange")
	}
	n.transitions(context.Background())
	wait("no new address although the leases are known", n.DHCPReady)
	wait("failed state exchange forgotten", func() bool { need, run := pulled(); return need && !run })
	n.mu.Lock()
	fail, p.stateAfter = false, time.Time{}
	n.mu.Unlock()
	n.transitions(context.Background())
	wait("state not received", func() bool { need, run := pulled(); return !need && !run })
}

// A backlog larger than what the peer reads at once goes in several
// shipments, one change per address; a part refused does not hold the rest.
func TestLeaseBacklogShippedInParts(t *testing.T) {
	n := idleNode(t, nil)
	addScope(t, n, "s")
	followerOf(n)
	var list []dhcpsrv.Lease
	for i := range 300 {
		l, _ := fromUpdate(proto.LeaseUpdate{ScopeID: "s", IP: fmt.Sprintf("10.0.0.%d", 100+i%100), MAC: "aa:bb:cc:dd:ee:ff",
			ClientID: strings.Repeat("ab", 50000), State: "bound", Starts: time.Now(), Ends: time.Now().Add(time.Hour), HLC: int64(i + 1), Owner: "id-b"})
		list = append(list, l)
	}
	got := map[string]int64{}
	calls, refuse := 0, 2
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(r.Body)
		if len(b) > pageSize+1024 {
			t.Errorf("shipment of %d bytes", len(b))
		}
		if calls == refuse {
			return &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
		}
		var ups []proto.LeaseUpdate
		if err := json.Unmarshal(b, &ups); err != nil {
			t.Error(err)
		}
		for _, u := range ups {
			got[u.IP] = u.HLC
		}
		return jsonResp(map[string]bool{"ok": true}), nil
	})
	n.d.DHCP.Requeue(list)
	if n.shipLeases(context.Background()) {
		t.Fatal("refused shipment reported as done")
	}
	if calls != 3 || len(got) == 0 || len(got) == 100 {
		t.Fatalf("%d shipments, %d addresses", calls, len(got))
	}
	followerOf(n) // still alive, however slow this machine is
	if !n.shipLeases(context.Background()) || calls != 4 || len(got) != 100 || got["10.0.0.100"] != 201 {
		t.Fatalf("%d shipments, %d addresses, %d", calls, len(got), got["10.0.0.100"])
	}
}

// An answer over the limit is an error that says so, and the witness, less
// trusted than a node, may only send a short one.
func TestWitnessAnswerBounded(t *testing.T) {
	n := idleNode(t, nil)
	answer := func(status int, body string) {
		n.wclient.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		})
	}
	long := strings.Repeat("a", 1<<20)
	req := proto.LeaseRequest{NodeID: "id-b", Epoch: 3}
	answer(http.StatusOK, `{"granted":true,"reason":"`+long+`"}`)
	if r, err := n.witnessCall(context.Background(), "renew", req); err == nil || r.Granted {
		t.Fatal("answer of 1 MiB accepted")
	}
	answer(http.StatusInternalServerError, long)
	if _, err := n.witnessCall(context.Background(), "renew", req); err == nil || len(err.Error()) > 1000 {
		t.Fatal("whole error kept")
	}
	answer(http.StatusOK, `{"granted":false,"reason":"`+long[:10000]+`"}`)
	if r, err := n.witnessCall(context.Background(), "renew", req); err != nil || len(r.Reason) > 1000 {
		t.Fatalf("reason of %d bytes, %v", len(r.Reason), err)
	}
	if tr := func() *http.Transport { m := idleNode(t, nil); return m.wclient.Transport.(*http.Transport) }(); !tr.DisableCompression {
		t.Fatal("compressed answers of the witness accepted")
	}
	// An epoch that no election can follow is not taken.
	answer(http.StatusOK, `{"granted":true,"epoch":9223372036854775807}`)
	if r, err := n.witnessCall(context.Background(), "acquire", req); err == nil || r.Granted {
		t.Fatal("made-up epoch accepted")
	}
	answer(http.StatusOK, `{"granted":true,"epoch":4}`)
	if r, err := n.witnessCall(context.Background(), "acquire", req); err != nil || !r.Granted {
		t.Fatalf("%+v %v", r, err)
	}
}

// An alert sent before the server proved who it is does not count as a
// running peer: anyone who took the address of a dead peer can send it.
func TestEarlyAlertIsNotALivingPeer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 4096))
			_, _ = c.Write([]byte{0x15, 3, 3, 0, 2, 2, 48}) // unknown certificate authority
			c.Close()
		}
	}()
	n := idleNode(t, nil)
	addr := "https://" + ln.Addr().String()
	n.peers = map[string]*peer{addr: {addr: addr}}
	n.heartbeats(context.Background())
	p := n.peers[addr]
	if p.alive(time.Minute) || p.mismatch {
		t.Fatalf("host without a certificate counted as a peer: %s", p.lastErr)
	}
	if p.lastErr == "" || pki.IsMismatch(fmt.Errorf("%s", p.lastErr)) {
		t.Fatalf("error %q", p.lastErr)
	}
}

// A failback does not wait for a write in progress longer than for the rest:
// the witness lease is not renewed meanwhile.
func TestFailbackWithSlowWrite(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	n.client.Transport = rtFunc(func(*http.Request) (*http.Response, error) { // it reaches the witness
		return jsonResp(proto.WitnessCheck{OK: true}), nil
	})
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	p := n.peers[testPeer]
	p.nodeID, p.lastIn, p.compat = "id-a", time.Now(), compatibility{ok: true, config: true}
	p.status = proto.NodeStatus{NodeID: "id-a", Name: "node2", Role: proto.RoleSecondary, Preferred: "primary"}
	n.mu.Unlock()
	done, err := n.BeginWrite()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := n.failback(ctx, 200*time.Millisecond); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	done()
	// Nor for a target that does not answer.
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	start = time.Now()
	if err := n.failback(ctx, 200*time.Millisecond); err == nil || time.Since(start) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	if done, err = n.BeginWrite(); err != nil || !n.IsPrimary() {
		t.Fatalf("not a primary as before: %v", err)
	}
	done()
}
