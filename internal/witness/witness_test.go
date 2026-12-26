package witness

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
)

func TestLeaseRules(t *testing.T) {
	dir := t.TempDir()
	w, err := New(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.expires = now // fresh witness: nothing held

	a := proto.LeaseRequest{NodeID: "a", Name: "node1", Seq: 10, LeaseMs: 6000}
	r := w.Acquire(a)
	if !r.Granted || r.Epoch != 1 {
		t.Fatalf("first acquire: %+v", r)
	}
	a.Epoch = 1
	// The other node cannot take the role while the lease runs.
	b := proto.LeaseRequest{NodeID: "b", Name: "node2", Seq: 10, LeaseMs: 6000}
	if r := w.Acquire(b); r.Granted {
		t.Fatal("split brain: lease granted twice")
	}
	// Primary renews and commits up to seq 20 (secondary lagging).
	a.Seq = 20
	if r := w.Renew(a); !r.Granted || r.Committed != 20 {
		t.Fatalf("renew: %+v", r)
	}
	// Primary dies: after the lease, a stale secondary is still refused...
	now = now.Add(7 * time.Second)
	if r := w.Acquire(b); r.Granted {
		t.Fatal("stale node promoted: committed changes would be lost")
	}
	// ...an up-to-date one is accepted, with a new epoch.
	b.Seq = 20
	r = w.Acquire(b)
	if !r.Granted || r.Epoch != 2 || r.PrimaryID != "b" {
		t.Fatalf("failover: %+v", r)
	}
	// The old primary coming back cannot renew with its old epoch.
	if r := w.Renew(a); r.Granted {
		t.Fatal("old primary renewed after failover")
	}
	// Planned return: b transfers to a.
	b.Epoch = 2
	if r := w.Transfer(proto.LeaseRequest{NodeID: "b", Name: "node2", Epoch: 2, Seq: 25, To: "a", ToName: "node1", ToSeq: 25, LeaseMs: 6000}); !r.Granted || r.Epoch != 3 || r.PrimaryID != "a" {
		t.Fatalf("transfer: %+v", r)
	}
	// State survives a restart, and the lease is kept for a while.
	w2, _ := New(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if st := w2.State(); st.Epoch != 3 || st.PrimaryID != "a" || st.Committed != 25 || !st.LeaseActive {
		t.Fatalf("after restart: %+v", st)
	}
}

func u64(v uint64) *uint64 { return &v }

// A node whose last change is in an older epoch than the committed one has
// a divergent history: a higher seq must not make it eligible.
func TestCommittedEpoch(t *testing.T) {
	w, err := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.expires = now

	if r := w.Acquire(proto.LeaseRequest{NodeID: "a", Name: "node1", LastEpoch: u64(0), Seq: 98, LeaseMs: 6000}); !r.Granted || r.Epoch != 1 {
		t.Fatalf("acquire: %+v", r)
	}
	// a writes 99 and 100 in epoch 1, committed at the witness.
	r := w.Renew(proto.LeaseRequest{NodeID: "a", Name: "node1", Epoch: 1, LastEpoch: u64(1), Seq: 100, LeaseMs: 6000})
	if !r.Granted || r.Committed != 100 || r.CommittedEpoch != 1 {
		t.Fatalf("renew: %+v", r)
	}
	now = now.Add(7 * time.Second)
	// b wrote 99..101 alone in epoch 0: higher seq, but not a's changes.
	if r := w.Acquire(proto.LeaseRequest{NodeID: "b", Name: "node2", LastEpoch: u64(0), Seq: 101, LeaseMs: 6000}); r.Granted {
		t.Fatal("node with a divergent history elected: committed changes lost")
	}
	// An older node (no lastEpoch) is still compared on seq.
	if r := w.Acquire(proto.LeaseRequest{NodeID: "b", Name: "node2", Seq: 99, LeaseMs: 6000}); r.Granted {
		t.Fatal("stale node elected")
	}
	if r := w.Acquire(proto.LeaseRequest{NodeID: "b", Name: "node2", LastEpoch: u64(1), Seq: 100, LeaseMs: 6000}); !r.Granted || r.Epoch != 2 {
		t.Fatalf("up-to-date node refused: %+v", r)
	}
}

// A failed write changes nothing: no new epoch, no new committed position,
// no lease extension.
func TestSaveFailureKeepsState(t *testing.T) {
	dir := t.TempDir()
	w, err := New(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.expires = now
	a := proto.LeaseRequest{NodeID: "a", Name: "node1", LastEpoch: u64(0), Seq: 10, LeaseMs: 6000}
	if r := w.Acquire(a); !r.Granted {
		t.Fatalf("acquire: %+v", r)
	}
	a.Epoch = 1
	w.path = filepath.Join(dir, "missing", "witness.json") // writes fail from now on
	now = now.Add(5 * time.Second)
	a.Seq = 20
	if r := w.Renew(a); r.Granted {
		t.Fatal("renew granted although the state could not be saved")
	}
	now = now.Add(2 * time.Second) // past the first lease
	if st := w.State(); st.Committed != 10 || st.LeaseActive {
		t.Fatalf("state changed by a failed renew: %+v", st)
	}
	if r := w.Acquire(proto.LeaseRequest{NodeID: "b", Name: "node2", LastEpoch: u64(1), Seq: 10, LeaseMs: 6000}); r.Granted {
		t.Fatal("acquire granted although the state could not be saved")
	}
	if st := w.State(); st.Epoch != 1 || st.PrimaryID != "a" {
		t.Fatalf("state changed by a failed acquire: %+v", st)
	}
	// Writes work again: what the primary reported meanwhile (20) still
	// counts, a node that lacks it is refused.
	w.path = filepath.Join(dir, "witness.json")
	b := proto.LeaseRequest{NodeID: "b", Name: "node2", LastEpoch: u64(1), Seq: 19, LeaseMs: 6000}
	if r := w.Acquire(b); r.Granted {
		t.Fatal("a node without the last changes reported by the primary was elected")
	}
	b.LastEpoch, b.Seq = u64(0), 20 // the changes of a, that it reported in epoch 0
	if r := w.Acquire(b); !r.Granted || r.Epoch != 2 || r.Committed != 20 {
		t.Fatalf("up-to-date node refused: %+v", r)
	}
}

// The state belongs to the cluster of the key: another key starts afresh, any
// form of the key of the same cluster keeps it.
func TestStateOfTheClusterOfTheKey(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	keys := func(clusterKey string) (plain, install string) {
		k, err := pki.DeriveKeys(clusterKey)
		if err != nil {
			t.Fatal(err)
		}
		if install, err = k.WitnessInstallKey(); err != nil {
			t.Fatal(err)
		}
		return k.WitnessKey(), install
	}
	plain, install := keys("first cluster key 0123456789")
	_, other := keys("another cluster key 0123456789")
	dir := t.TempDir()
	path := filepath.Join(dir, "witness.json")
	// As 1.9.0 wrote it.
	if err := os.WriteFile(path, []byte(`{"epoch":5,"primaryId":"a","primaryName":"node1","committed":500,"committedEpoch":5,"leaseMs":6000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(key string) *Witness {
		t.Helper()
		w, err := New(dir, log)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Server(key); err != nil {
			t.Fatal(err)
		}
		return w
	}
	fresh := proto.LeaseRequest{NodeID: "new", Name: "new", LastEpoch: u64(1), Seq: 10, LeaseMs: 6000}
	renew := proto.LeaseRequest{NodeID: "a", Name: "node1", Epoch: 5, LastEpoch: u64(5), Seq: 500, LeaseMs: 6000}

	// Nothing tells that the older file is about another cluster: refused, with
	// what to do.
	w := start(other)
	w.expires = time.Now()
	if r := w.Acquire(fresh); r.Granted || !strings.Contains(r.Reason, "effacez sa mémoire") {
		t.Fatalf("older state, other cluster: %+v", r)
	}

	// The older file is adopted at the first renewal, whatever the key form.
	if r := start(plain).Renew(renew); !r.Granted {
		t.Fatalf("state of an older version lost: %+v", r)
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), `"cluster":"`) || strings.Contains(string(b), plain[5:20]) {
		t.Fatalf("state file: %s", b)
	}
	if st := start(install).State(); st.Epoch != 5 || st.Committed != 500 {
		t.Fatalf("state lost with the new form of the key: %+v", st)
	}
	w = start(install)
	w.expires = time.Now()
	if r := w.Acquire(fresh); r.Granted || strings.Contains(r.Reason, "effacez sa mémoire") {
		t.Fatalf("node of this cluster that is behind: %+v", r)
	}
	// A wrong key for a while changes nothing: no node reaches the witness.
	if st := start(other).State(); st.Epoch != 0 {
		t.Fatalf("state of another cluster used: %+v", st)
	}
	if st := start(install).State(); st.Epoch != 5 || st.PrimaryID != "a" {
		t.Fatalf("state lost by a wrong key: %+v", st)
	}
	// The nodes of the new cluster are elected at once, and it stays so.
	if r := start(other).Acquire(fresh); !r.Granted || r.Committed != 10 {
		t.Fatalf("new cluster refused: %+v", r)
	}
	if st := start(other).State(); st.PrimaryID != "new" || st.Committed != 10 {
		t.Fatalf("state of the new cluster: %+v", st)
	}
}

// A witness that lost its state file grants an epoch above the node's own,
// so the changes of the new term stay ordered after the previous ones and
// the committed position keeps moving.
func TestLostStateEpochAboveNode(t *testing.T) {
	w, err := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.expires = now
	r := w.Acquire(proto.LeaseRequest{NodeID: "a", Name: "node1", Epoch: 7, LastEpoch: u64(7), Seq: 100, LeaseMs: 6000})
	if !r.Granted || r.Epoch != 8 {
		t.Fatalf("acquire: %+v", r)
	}
	r = w.Renew(proto.LeaseRequest{NodeID: "a", Name: "node1", Epoch: 8, LastEpoch: u64(8), Seq: 101, LeaseMs: 6000})
	if !r.Granted || r.Committed != 101 || r.CommittedEpoch != 8 {
		t.Fatalf("renew: %+v", r)
	}
	now = now.Add(7 * time.Second)
	// The peer stuck at (7, 100) misses a committed change.
	if r := w.Acquire(proto.LeaseRequest{NodeID: "b", Name: "node2", Epoch: 7, LastEpoch: u64(7), Seq: 100, LeaseMs: 6000}); r.Granted {
		t.Fatal("node behind elected")
	}
	if r := w.Acquire(proto.LeaseRequest{NodeID: "b", Name: "node2", Epoch: 8, LastEpoch: u64(8), Seq: 101, LeaseMs: 6000}); !r.Granted || r.Epoch != 9 {
		t.Fatalf("up-to-date node refused: %+v", r)
	}
	// A transfer also moves above the epochs seen.
	if r := w.Transfer(proto.LeaseRequest{NodeID: "b", Name: "node2", Epoch: 9, LastEpoch: u64(8), Seq: 101, To: "a", ToName: "node1", ToSeq: 101, LeaseMs: 6000}); !r.Granted || r.Epoch != 10 {
		t.Fatalf("transfer: %+v", r)
	}
}

// After a restart the witness holds the role for the whole duration of the
// last lease granted, or the longest one when it is not known.
func TestRestartKeepsWholeLease(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		leaseMs int64
		state   string // state file replaced before the restart
		want    time.Duration
	}{
		{leaseMs: maxLease.Milliseconds(), want: maxLease},
		{leaseMs: 6000, want: 6 * time.Second},
		{leaseMs: 6000, state: `{"epoch":1,"primaryId":"a","committed":1}`, want: maxLease},
	} {
		dir := t.TempDir()
		w, err := New(dir, log)
		if err != nil {
			t.Fatal(err)
		}
		if r := w.Acquire(proto.LeaseRequest{NodeID: "a", Name: "node1", Seq: 1, LeaseMs: tc.leaseMs}); !r.Granted {
			t.Fatalf("acquire: %+v", r)
		}
		if tc.state != "" {
			if err := os.WriteFile(filepath.Join(dir, "witness.json"), []byte(tc.state), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if w, err = New(dir, log); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		b := proto.LeaseRequest{NodeID: "b", Name: "node2", Seq: 1, LeaseMs: 6000}
		w.now = func() time.Time { return start.Add(tc.want - time.Second) }
		if r := w.Acquire(b); r.Granted {
			t.Fatalf("%+v: granted while the lease may still run", tc)
		}
		w.now = func() time.Time { return start.Add(tc.want + time.Second) }
		if r := w.Acquire(b); !r.Granted {
			t.Fatalf("%+v: refused after the lease: %+v", tc, r)
		}
	}
}

// A made-up position is not recorded: no node could ever follow it.
func TestImplausiblePosition(t *testing.T) {
	w, err := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	a := proto.LeaseRequest{NodeID: "a", Name: "node1", Epoch: 4000, LastEpoch: u64(4000), Seq: 10, LeaseMs: 6000}
	big := a
	big.LastEpoch = u64(1<<63 - 3)
	if w.Acquire(big).Granted {
		t.Fatal("epoch without a next one accepted by a new witness")
	}
	// A witness that lost its state takes the positions of the nodes.
	r := w.Acquire(a)
	if !r.Granted || r.Epoch != 4001 {
		t.Fatalf("%+v", r)
	}
	a.Epoch = 4001
	for _, req := range []proto.LeaseRequest{
		{Epoch: 1<<63 - 3, Seq: 10},
		{Epoch: 4001, LastEpoch: u64(1 << 30), Seq: 10},
		{Epoch: 4001, Seq: 1 << 60},
		{Epoch: 4001, Seq: 10, ToSeq: 1 << 60},
	} {
		req.NodeID, req.Name, req.LeaseMs = "a", "node1", 6000
		if w.Acquire(req).Granted || w.Renew(req).Granted || w.Transfer(req).Granted {
			t.Fatalf("%+v accepted", req)
		}
	}
	a.Seq = 5_000_000 // a large import
	if r := w.Renew(a); !r.Granted || r.Epoch != 4001 || r.Committed != 5_000_000 {
		t.Fatalf("%+v", r)
	}
}
