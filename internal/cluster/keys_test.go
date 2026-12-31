package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/witness"
)

// savedKeys is what a node keeps of its keys (sysconf in production).
type savedKeys struct {
	mu     sync.Mutex
	key    string
	change *config.KeyChange
	at     time.Time
}

func (s *savedKeys) save(_ context.Context, key string, c *config.KeyChange, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.key, s.change, s.at = key, c, at
	return nil
}

func (s *savedKeys) load(cfg *config.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg.ClusterKey, cfg.KeyChange, cfg.KeyChangedAt = s.key, s.change, s.at
}

// keyWitness is a real witness on addr ("": a free one), installed with the
// cluster key.
func keyWitness(t *testing.T, dir, addr, clusterKey string) (w *witness.Witness, at string, stop func()) {
	t.Helper()
	keys, err := pki.DeriveKeys(clusterKey)
	if err != nil {
		t.Fatal(err)
	}
	install, err := keys.WitnessInstallKey()
	if err != nil {
		t.Fatal(err)
	}
	if w, err = witness.New(dir, quiet); err != nil {
		t.Fatal(err)
	}
	srv, err := w.Server(install)
	if err != nil {
		t.Fatal(err)
	}
	if addr == "" {
		addr = freeAddr(t)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	stop = func() { srv.Close() }
	t.Cleanup(stop)
	return w, addr, stop
}

// keyLab is two nodes and a witness whose messages about the key are delivered
// one by one, without the loops of the nodes.
type keyLab struct {
	t       *testing.T
	w       *witness.Witness
	waddr   string
	dbs     map[string]*store.DB
	saved   map[string]*savedKeys
	nodes   map[string]*Node
	down    map[string]bool
	primary string
	epoch   uint64

	asked int // messages about the key so far
	// lose tells what to do with a message: "" delivers it, "request" loses
	// it, "answer" loses its answer.
	lose func(n int) string
}

var labAddr = map[string]string{"a": "https://192.0.2.1:7443", "b": "https://192.0.2.2:7443"}

func newKeyLab(t *testing.T) *keyLab {
	l := &keyLab{t: t, dbs: map[string]*store.DB{}, saved: map[string]*savedKeys{}, nodes: map[string]*Node{}, down: map[string]bool{},
		lose: func(int) string { return "" }}
	l.w, l.waddr, _ = keyWitness(t, t.TempDir(), "", testKey)
	for id := range labAddr {
		db, err := store.Open(filepath.Join(t.TempDir(), "n.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.Migrate(context.Background(), t.TempDir(), quiet); err != nil {
			t.Fatal(err)
		}
		l.dbs[id], l.saved[id] = db, &savedKeys{key: testKey}
		l.start(id)
	}
	r := l.w.Acquire(proto.LeaseRequest{NodeID: "a", Name: "a", LeaseMs: 60000})
	if !r.Granted {
		t.Fatalf("%+v", r)
	}
	l.primary, l.epoch = "a", r.Epoch
	l.beat()
	return l
}

func (l *keyLab) peerOf(id string) string { return map[string]string{"a": "b", "b": "a"}[id] }

// start starts a node, or restarts it with what it saved.
func (l *keyLab) start(id string) {
	l.t.Helper()
	rs, err := repl.Open(context.Background(), l.dbs[id])
	if err != nil {
		l.t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	cfg := &config.Config{NodeName: id, ClusterAddr: labAddr[id], Peers: []string{labAddr[l.peerOf(id)]}, Witness: "https://" + l.waddr}
	l.saved[id].load(cfg)
	n, err := New(Deps{Config: cfg, DB: l.dbs[id], Repl: rs, Box: box, NodeID: id, Log: quiet, SaveKeys: l.saved[id].save,
		ConfigApplied: func(context.Context) {}})
	if err != nil {
		l.t.Fatal(err)
	}
	real := n.wclient.Transport
	n.wclient.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/witness/v1/key" {
			return real.RoundTrip(r)
		}
		return l.deliver(func() (*http.Response, error) { return real.RoundTrip(r) })
	})
	n.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		return l.deliver(func() (*http.Response, error) { return l.toPeer(n, l.nodes[l.peerOf(id)], r) })
	})
	l.nodes[id], l.down[id] = n, false
}

var errLost = errors.New("lost (test)")

func (l *keyLab) deliver(send func() (*http.Response, error)) (*http.Response, error) {
	l.asked++
	what := l.lose(l.asked)
	if what == "request" {
		return nil, errLost
	}
	resp, err := send()
	l.together()
	if what == "answer" {
		return nil, errLost
	}
	return resp, err
}

// handshake is the one of from to to, both ways.
func handshake(from, to *Node) error {
	f, d := from.keys.Load(), to.keys.Load()
	if err := f.trust.Accepts(shown(d), pki.AnyNode); !err {
		return fmt.Errorf("%s refuses the certificate of %s", from.d.NodeID, to.d.NodeID)
	}
	if !d.trust.Accepts(shown(f), pki.AnyNode) {
		return fmt.Errorf("%s refuses the certificate of %s", to.d.NodeID, from.d.NodeID)
	}
	return nil
}

func shown(k *keyring) *http.Request {
	return &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{k.active.cert.Leaf}}}
}

func (l *keyLab) toPeer(from, to *Node, r *http.Request) (*http.Response, error) {
	if l.down[to.d.NodeID] {
		return nil, errors.New("down (test)")
	}
	if err := handshake(from, to); err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(r.Body)
	in := httptest.NewRequest(r.Method, r.URL.Path, bytes.NewReader(body))
	in.TLS = shown(from.keys.Load()).TLS
	rec := httptest.NewRecorder()
	to.currentKey(answerFunc(to.hKey)).ServeHTTP(rec, in)
	return rec.Result(), nil
}

// together checks that the members that run can all talk to each other.
func (l *keyLab) together() {
	l.t.Helper()
	if !l.down["a"] && !l.down["b"] {
		if err := handshake(l.nodes["a"], l.nodes["b"]); err != nil {
			l.t.Fatalf("after %d messages: %v", l.asked, err)
		}
	}
	for id, n := range l.nodes {
		if l.down[id] {
			continue
		}
		if c, _ := n.hWitness(httptest.NewRequest("GET", "/", nil)); !c.(proto.WitnessCheck).OK {
			l.t.Fatalf("after %d messages: %s and the witness: %+v", l.asked, id, c)
		}
	}
}

// beat is a round of heartbeats, and of the primary with the witness.
func (l *keyLab) beat() {
	l.t.Helper()
	for id, n := range l.nodes {
		n.settings.Store(&Settings{HeartbeatMs: 2000, FailCount: 10, LeaseMs: 60000, FailbackMode: "manual", DHCPMode: "active-passive"})
		o := l.nodes[l.peerOf(id)]
		st := o.selfStatus(context.Background())
		n.mu.Lock()
		n.role, n.epoch = proto.RoleSecondary, l.epoch
		if id == l.primary {
			n.role = proto.RolePrimary
		}
		p := n.peers[labAddr[l.peerOf(id)]]
		p.status, p.compat, p.lastOK = st, compatibility{ok: true, config: true}, time.Time{}
		if !l.down[l.peerOf(id)] {
			p.lastOK = time.Now()
		}
		n.mu.Unlock()
	}
	if !l.down[l.primary] {
		if _, err := l.nodes[l.primary].witnessCall(context.Background(), "renew", proto.LeaseRequest{NodeID: l.primary, Name: l.primary, Epoch: l.epoch, LeaseMs: 60000}); err != nil {
			l.t.Fatal(err)
		}
	}
}

func (l *keyLab) handOver(to string) {
	l.t.Helper()
	r := l.w.Transfer(proto.LeaseRequest{NodeID: l.primary, Name: l.primary, Epoch: l.epoch, LeaseMs: 60000, To: to, ToName: to})
	if !r.Granted {
		l.t.Fatalf("%+v", r)
	}
	l.primary, l.epoch = to, r.Epoch
}

// settled: everyone has one key, the same.
func (l *keyLab) settled() bool {
	a, b := l.nodes["a"].keys.Load(), l.nodes["b"].keys.Load()
	n := l.nodes[l.primary]
	n.mu.Lock()
	w := n.witness
	n.mu.Unlock()
	return a.change == nil && b.change == nil && a.active.id == b.active.id && w.nextKey == "" && w.key == a.active.witnessID
}

func (l *keyLab) run() {
	l.t.Helper()
	for range 8 {
		l.beat()
		if l.settled() {
			return
		}
		_ = l.nodes[l.primary].keyRound(context.Background())
	}
	l.beat()
	if !l.settled() {
		l.t.Fatalf("not over: a %+v, b %+v", l.nodes["a"].keyStatus(), l.nodes["b"].keyStatus())
	}
}

// Wherever the change stops, every member that runs still talks to the others,
// and it ends with one key for all: led by the same primary once it is back, or
// by the other node.
func TestKeyChangeInterrupted(t *testing.T) {
	old, _ := newSide("x", testKey)
	for _, lost := range []string{"request", "answer"} {
		for _, leader := range []string{"a", "b"} {
			t.Run(lost+" lost, "+leader+" leads", func(t *testing.T) {
				t.Parallel() // deriving the keys takes most of the time
				changed, kept := 0, 0
				for at := 1; ; at++ {
					l := newKeyLab(t)
					hit := false
					l.lose = func(n int) string {
						if n == at {
							hit = true
							return lost
						}
						return ""
					}
					if err := l.nodes["a"].ChangeKey(context.Background(), false, false); err != nil {
						t.Fatal(err)
					}
					_ = l.nodes["a"].keyRound(context.Background())
					if !hit {
						// prepare: node, witness; switch: node; commit: witness, node.
						if at != 6 {
							t.Fatalf("over after %d messages", at-1)
						}
						break
					}
					// The primary stops there.
					l.down["a"] = true
					if leader == "b" {
						l.handOver("b")
						l.beat()
						for range 2 {
							_ = l.nodes["b"].keyRound(context.Background()) // alone
						}
					}
					l.start("a")
					l.together()
					l.run()
					l.together()
					if l.nodes["a"].keys.Load().active.id == old.id {
						kept++
					} else {
						changed++
					}
				}
				t.Logf("%d changed, %d not", changed, kept)
				if leader == "a" && kept > 0 || changed == 0 {
					t.Errorf("%d changed, %d not", changed, kept)
				}
			})
		}
	}
}

// A cluster made with an older version moves to P-384 with the first change of
// its key, then the next changes go on as before.
func TestKeyChangeBringsP384(t *testing.T) {
	ctx := context.Background()
	l := newKeyLab(t)
	status := func(id string) KeyView {
		n := l.nodes[id]
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.keyView()
	}
	if status("a").P384 || status("b").P384 {
		t.Fatal("the key of the test is an old one")
	}
	seen := map[string]bool{}
	for i := range 2 {
		if err := l.nodes["a"].ChangeKey(ctx, false, false); err != nil {
			t.Fatal(err)
		}
		l.run()
		for id, n := range l.nodes {
			s := n.keys.Load().active
			for name, c := range map[string]tls.Certificate{"nodes": s.cert, "witness": s.wcert} {
				if a := c.Leaf.SignatureAlgorithm; a != x509.ECDSAWithSHA384 {
					t.Errorf("change %d, %s, %s: %s", i, id, name, a)
				}
			}
			if !status(id).P384 {
				t.Errorf("change %d: %s says it still has an old key", i, id)
			}
			// What the old authorities sign opens nothing.
			old, _ := newSide("a", testKey)
			if n.keys.Load().trust.Accepts(&http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{old.cert.Leaf}}}, pki.AnyNode) {
				t.Errorf("change %d: %s accepts a certificate of the old key", i, id)
			}
		}
		seen[l.nodes["a"].keys.Load().active.id] = true
		l.beat()
	}
	if len(seen) != 2 {
		t.Fatalf("%d keys", len(seen))
	}
}

// A member that does not know the P-384 authorities would be cut off by the new
// key: it is not given to it, whenever it is put back to its older version.
func TestKeyChangeWaitsForOlderMembers(t *testing.T) {
	ctx := context.Background()
	l := newKeyLab(t)
	a, b := l.nodes["a"], l.nodes["b"]
	older := func(node, wit bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.peers[labAddr["b"]].status.Key.P384 = !node
		a.witness.p384 = !wit
	}
	for _, x := range []struct {
		node, wit bool
		want      error
	}{{true, false, errPeerOld}, {false, true, errWitnessOld}} {
		l.beat()
		older(x.node, x.wit)
		if err := a.ChangeKey(ctx, false, false); err == nil || err.Error() != x.want.Error() {
			t.Errorf("%+v: %v", x, err)
		}
	}
	l.beat()
	if err := a.ChangeKey(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	older(true, false)
	if err := a.keyRound(ctx); !errors.Is(err, errPeerOld) {
		t.Errorf("put back to an older version during the change: %v", err)
	}
	if b.keys.Load().change != nil {
		t.Fatal("the older node got the key")
	}
	l.run()
}

func TestKeyChangeCancelled(t *testing.T) {
	ctx := context.Background()
	l := newKeyLab(t)
	a, b := l.nodes["a"], l.nodes["b"]
	if err := a.CancelKeyChange(ctx); !errors.Is(err, errKeyNoChange) {
		t.Fatal(err)
	}
	if err := b.ChangeKey(ctx, false, false); !errors.As(err, new(NotPrimaryError)) {
		t.Fatalf("on the secondary: %v", err)
	}
	l.lose = func(n int) string { return map[bool]string{true: "answer"}[n == 2] } // the witness has the new key
	if err := a.ChangeKey(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	if a.keyRound(ctx) == nil {
		t.Fatal("no error")
	}
	// The other node may have more recent news.
	l.down["b"] = true
	l.beat()
	if err := a.CancelKeyChange(ctx); err == nil {
		t.Fatal("cancelled without the other node")
	}
	l.down["b"] = false
	l.beat()
	if err := a.CancelKeyChange(ctx); err != nil {
		t.Fatal(err)
	}
	l.run()
	if a.keys.Load().active.key != testKey || b.keys.Load().active.key != testKey {
		t.Fatal("not the former key")
	}
	// In use on this node: too late.
	at := l.asked
	l.lose = func(n int) string { return map[bool]string{true: "request"}[n == at+3] }
	if err := a.ChangeKey(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	_ = a.keyRound(ctx)
	l.beat()
	if err := a.CancelKeyChange(ctx); err == nil || a.keys.Load().phase() != proto.KeySwitched {
		t.Fatalf("cancelled after the switch: %v", err)
	}
	l.run()
	if a.keys.Load().active.key == testKey {
		t.Fatal("not changed")
	}
}

// Only the primary asks, and only for the steps that follow.
func TestKeyStepsRefused(t *testing.T) {
	ctx := context.Background()
	l := newKeyLab(t)
	b := l.nodes["b"]
	ask := func(r proto.KeyRequest, as string) (string, int) {
		body, _ := json.Marshal(r)
		in := httptest.NewRequest("POST", "/cluster/v1/key", bytes.NewReader(body))
		in.TLS = shown(l.nodes[as].keys.Load()).TLS
		out, code := b.hKey(in)
		if a, ok := out.(proto.KeyAnswer); ok {
			return a.Error, code
		}
		return "", code
	}
	key := pki.GenerateClusterKey()
	if _, code := ask(proto.KeyRequest{NodeID: "a", Epoch: l.epoch, Op: proto.KeyOpPrepare, Key: key}, "b"); code != http.StatusForbidden {
		t.Fatalf("for another node: %d", code)
	}
	for name, r := range map[string]proto.KeyRequest{
		"former primary": {Epoch: l.epoch - 1, Op: proto.KeyOpPrepare, Key: key},
		"not prepared":   {Epoch: l.epoch, Op: proto.KeyOpSwitch, Key: key},
		"not shown":      {Epoch: l.epoch, Op: proto.KeyOpCommit, Key: key},
		"short key":      {Epoch: l.epoch, Op: proto.KeyOpPrepare, Key: "x"},
		"unknown step":   {Epoch: l.epoch, Op: "x", Key: key},
		"abort, unknown": {Epoch: l.epoch, Op: proto.KeyOpAbort, Keep: "x"},
	} {
		r.NodeID = "a"
		if msg, _ := ask(r, "a"); msg == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if b.keys.Load().active.key != testKey || b.keys.Load().change != nil {
		t.Fatal("changed")
	}
	// The key comes from the environment.
	b.d.SaveKeys = nil
	l.beat()
	if err := b.ChangeKey(ctx, false, false); !errors.Is(err, errKeyFixed) {
		t.Fatal(err)
	}
	if err := l.nodes["a"].ChangeKey(ctx, false, false); err == nil || !strings.Contains(err.Error(), "environnement") {
		t.Fatalf("fixed on the other node: %v", err)
	}
}

// keyCluster is a running cluster whose nodes keep their keys.
type keyCluster struct {
	*harness
	saved map[*testNode]*savedKeys
	addr  string // of the witness
}

func (c *keyCluster) startNode(tn *testNode, preferred string) {
	c.startWith(tn, preferred, func(cfg *config.Config, d *Deps) {
		cfg.Witness = "https://" + c.addr
		c.saved[tn].load(cfg)
		d.SaveKeys = c.saved[tn].save
	})
}

func (c *keyCluster) waitKey(old string, nodes ...*testNode) string {
	c.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		ids := map[string]bool{}
		for _, tn := range nodes {
			k := tn.node.keys.Load()
			if k.change == nil && k.active.id != old {
				ids[k.active.id] = true
			} else {
				ids[""] = true
			}
		}
		if len(ids) == 1 && !ids[""] {
			return nodes[0].node.keys.Load().active.key
		}
	}
	for _, tn := range nodes {
		c.t.Logf("%s: %+v, waiting %q", tn.name, tn.node.keyStatus(), tn.node.Status(context.Background()).Key.Waiting)
	}
	c.t.Fatal("the key did not change")
	return ""
}

func newKeyCluster(t *testing.T) (c *keyCluster, n1, n2 *testNode, wdir string, stopWitness func()) {
	c = &keyCluster{harness: &harness{t: t, nodes: map[string]*testNode{}}, saved: map[*testNode]*savedKeys{}}
	wdir = t.TempDir()
	_, c.addr, stopWitness = keyWitness(t, wdir, "", testKey)
	n1, n2 = c.add("node1", "primary"), c.add("node2", "secondary")
	for _, tn := range []*testNode{n1, n2} {
		c.saved[tn] = &savedKeys{key: testKey}
	}
	c.startNode(n1, "primary")
	c.startNode(n2, "secondary")
	c.waitRole(n1, proto.RolePrimary, 5*time.Second)
	c.waitRole(n2, proto.RoleSecondary, 5*time.Second)
	c.waitSame(n1, n2, 10*time.Second)
	return
}

func epochOf(tn *testNode) uint64 {
	tn.node.mu.Lock()
	defer tn.node.mu.Unlock()
	return tn.node.epoch
}

// The key changes while the cluster runs: no role change, the changes still
// reach the other node, and the former key opens nothing, not even through a
// connection opened before.
func TestKeyChangeRunning(t *testing.T) {
	c, n1, n2, wdir, stopWitness := newKeyCluster(t)
	ctx := context.Background()
	old, _ := newSide("id-node2", testKey)
	nodeURL, witnessURL := "https://"+n1.addr+"/cluster/v1/leases", "https://"+c.addr+"/witness/v1/state"
	former := mtlsClient(t, old.ca, "node:id-node2", pki.AnyNode)
	formerW := &http.Client{Timeout: 5 * time.Second, Transport: old.witnessTransport()}
	// Both leave their connection open.
	open := func(cl *http.Client, url string) (int, error) {
		resp, err := cl.Get(url)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, err
	}
	for _, x := range []struct {
		c   *http.Client
		url string
	}{{former, nodeURL}, {formerW, witnessURL}} {
		if code, err := open(x.c, x.url); err != nil || code != 200 {
			t.Fatalf("%s before: %d %v", x.url, code, err)
		}
	}
	epoch := epochOf(n1)
	if err := n1.node.ChangeKey(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	key := c.waitKey(old.id, n1, n2)
	for _, x := range []struct {
		c   *http.Client
		url string
	}{{former, nodeURL}, {formerW, witnessURL}} {
		if code, err := open(x.c, x.url); err == nil && code != http.StatusForbidden {
			t.Errorf("%s, connection already open: %d", x.url, code)
		}
		x.c.CloseIdleConnections()
		if code, err := open(x.c, x.url); err == nil {
			t.Errorf("%s, new connection: %d", x.url, code)
		}
	}
	write(t, n1, "10")
	c.waitSame(n1, n2, 5*time.Second)
	if primaries(n1, n2) != 1 || epochOf(n1) != epoch {
		t.Fatalf("the role moved: epoch %d, then %d", epoch, epochOf(n1))
	}
	// Known with the next answer of the witness.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		v := n1.node.Status(ctx).Key
		if v.ChangedAt != nil && v.Phase == "" && v.WitnessFileOld {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%+v", v)
		}
	}

	// The witness restarts with the file it was installed with, then a node
	// with what it saved.
	stopWitness()
	w, _, _ := keyWitness(t, wdir, c.addr, testKey)
	if st := w.State(); st.Epoch != epoch || st.PrimaryID != "id-node1" {
		t.Fatalf("the witness forgot the role: %+v", st)
	}
	c.stop(n1)
	c.waitRole(n2, proto.RolePrimary, 15*time.Second)
	c.startNode(n1, "primary")
	c.waitRole(n1, proto.RolePrimary, 20*time.Second) // automatic failback
	if n1.node.keys.Load().active.key != key {
		t.Fatal("the restarted node has another key")
	}
}

func (s *side) witnessTransport() http.RoundTripper {
	return &http.Transport{TLSClientConfig: s.wca.ClientConfig(s.cert, pki.OnlyWitness)}
}

// Only a node that no longer answers can be left out, and never with the
// witness. Without the loops of the nodes: on a busy machine, a node of a
// running cluster may seem lost for a moment, and is then rightly left out.
func TestKeyChangeWithoutPeerRefused(t *testing.T) {
	ctx := context.Background()
	l := newKeyLab(t)
	a := l.nodes["a"]
	if err := a.ChangeKey(ctx, true, false); err == nil {
		t.Error("a node that answers was left out")
	}
	l.down["b"] = true
	l.beat()
	if err := a.ChangeKey(ctx, true, true); err == nil {
		t.Error("alone, without the witness")
	}
	if a.keys.Load().change != nil {
		t.Fatal("a refused change started")
	}
	if err := a.ChangeKey(ctx, true, false); err != nil {
		t.Errorf("a node that is lost: %v", err)
	}
}

// A node that is lost is left out: it never gets the new key, and what it has
// opens nothing.
func TestKeyChangeWithoutPeer(t *testing.T) {
	c, n1, n2, _, _ := newKeyCluster(t)
	ctx := context.Background()
	c.stop(n2)
	for end := time.Now().Add(5 * time.Second); n1.node.ChangeKey(ctx, true, false) != nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("refused")
		}
	}
	c.waitKey(n2.node.keys.Load().active.id, n1)
	c.startNode(n2, "secondary")
	time.Sleep(3 * time.Second)
	c.waitRole(n1, proto.RolePrimary, time.Second)
	if n2.node.IsPrimary() || n2.node.livePrimary() != nil || c.saved[n2].key != testKey {
		t.Fatal("the node left out is still in the cluster")
	}
	if st := n1.node.Status(ctx); st.Writable != true || !st.Witness.Reachable {
		t.Fatalf("%+v", st)
	}
}

// The witness is lost: the nodes change the key, and a witness installed with
// the new one is used at once.
func TestKeyChangeWithoutWitness(t *testing.T) {
	c, n1, n2, _, stopWitness := newKeyCluster(t)
	ctx := context.Background()
	old := n1.node.keys.Load().active.id
	// Without the witness, a primary that no longer hears the other node gives
	// up its role and nobody takes it: a loaded machine must not look like that.
	for _, tn := range []*testNode{n1, n2} {
		st := tn.node.Settings()
		st.FailCount = 25
		tn.node.settings.Store(&st)
	}
	stopWitness()
	// On a loaded machine, a late heartbeat makes a node refuse for a moment for
	// another reason (the other node, the role): only the refusal about the
	// witness counts, and the change is asked again, to the primary of the moment.
	primary := func() *testNode {
		if n2.node.IsPrimary() {
			return n2
		}
		return n1
	}
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		err := primary().node.ChangeKey(ctx, false, false)
		if err != nil && strings.Contains(err.Error(), "le témoin ne répond pas") {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not refused because of the witness: %v", err)
		}
	}
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		err := primary().node.ChangeKey(ctx, false, true)
		if err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	key := c.waitKey(old, n1, n2)
	keyWitness(t, t.TempDir(), c.addr, key)
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if primaries(n1, n2) == 1 {
			p := n1
			if n2.node.IsPrimary() {
				p = n2
			}
			if v := p.node.Status(ctx); v.Witness.Reachable && v.Writable && !v.Key.WitnessFileOld {
				return
			}
		}
		if time.Now().After(end) {
			t.Fatalf("the new witness is not used: %+v", n1.node.Status(ctx).Witness)
		}
	}
}

// A node left out after it received the new key gets nothing from it: another
// key takes its place.
func TestKeyChangeWithoutPreparedPeer(t *testing.T) {
	ctx := context.Background()
	l := newKeyLab(t)
	a, b := l.nodes["a"], l.nodes["b"]
	l.lose = func(n int) string { return map[bool]string{true: "request"}[n == 2] } // the witness, after b
	if err := a.ChangeKey(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	if a.keyRound(ctx) == nil || b.keys.Load().phase() != proto.KeyPrepared {
		t.Fatal("the other node has no new key")
	}
	l.down["b"] = true
	l.beat()
	if err := a.ChangeKey(ctx, true, false); err != nil {
		t.Fatal(err)
	}
	if err := a.keyRound(ctx); err != nil {
		t.Fatal(err)
	}
	ka, kb := a.keys.Load(), b.keys.Load()
	if ka.change != nil || ka.active.id == kb.active.id || ka.active.id == kb.other.id {
		t.Fatalf("%+v", a.keyStatus())
	}
	if handshake(a, b) == nil {
		t.Fatal("the node left out is still accepted")
	}
}

// While the key changes, a snapshot is read whichever key the primary shows.
func TestSnapshotDuringKeyChange(t *testing.T) {
	other := pki.GenerateClusterKey()
	k, err := newKeyring("a", testKey, &config.KeyChange{Other: other, Phase: proto.KeyPrepared}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*side{k.active, k.other} {
		box, _ := secrets.NewBox(s.kek)
		if got, err := k.unwrap(box.Seal([]byte("dek"), "cluster-dek")); err != nil || string(got) != "dek" {
			t.Fatalf("%q %v", got, err)
		}
	}
	box, _ := secrets.NewBox(make([]byte, 32))
	if _, err := k.unwrap(box.Seal([]byte("dek"), "cluster-dek")); err == nil {
		t.Fatal("read with another key")
	}
}
