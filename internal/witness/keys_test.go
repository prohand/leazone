package witness

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
)

func installKey(t *testing.T, clusterKey string) (install, id string) {
	t.Helper()
	k, err := pki.DeriveKeys(clusterKey)
	if err != nil {
		t.Fatal(err)
	}
	if install, err = k.WitnessInstallKey(); err != nil {
		t.Fatal(err)
	}
	if id, err = pki.WitnessCluster(install); err != nil {
		t.Fatal(err)
	}
	return install, id
}

func startKeys(t *testing.T, dir, key string) *Witness {
	t.Helper()
	w, err := New(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Server(key); err != nil {
		t.Fatal(err)
	}
	return w
}

// The witness keeps the key given by the nodes, and its state, when it restarts
// with the file it was installed with. Another key in the file wins.
func TestKeyGivenByTheNodes(t *testing.T) {
	first, id1 := installKey(t, "first cluster key 0123456789")
	second, id2 := installKey(t, "second cluster key 0123456789")
	third, id3 := installKey(t, "third cluster key 0123456789")
	other, idOther := installKey(t, "another cluster key 0123456789")
	dir := t.TempDir()
	w := startKeys(t, dir, first)
	r := w.Acquire(proto.LeaseRequest{NodeID: "a", Name: "node1", LastEpoch: u64(4), Epoch: 4, Seq: 50, LeaseMs: 6000})
	if !r.Granted || r.Key != id1 || r.KeyFileOld {
		t.Fatalf("%+v", r)
	}
	ask := func(op, key, keep string) proto.KeyAnswer {
		return w.ChangeKey(proto.KeyRequest{NodeID: "a", Epoch: 5, Op: op, Key: key, Keep: keep})
	}
	expect := func(file, id, next string) {
		t.Helper()
		w = startKeys(t, dir, file)
		k := w.keys.Load()
		if k.id != id || k.nextID != next {
			t.Fatalf("key %s next %q, want %s next %q", k.id, k.nextID, id, next)
		}
		if st := w.State(); st.Epoch != 5 || st.PrimaryID != "a" || st.Committed != 50 {
			t.Fatalf("state lost: %+v", st)
		}
	}
	for name, a := range map[string]proto.KeyAnswer{
		"commit, not prepared": ask(proto.KeyOpCommit, second, ""),
		"no key":               ask(proto.KeyOpPrepare, "", ""),
		"not a key":            ask(proto.KeyOpPrepare, "x", ""),
		"not the primary":      w.ChangeKey(proto.KeyRequest{NodeID: "b", Epoch: 5, Op: proto.KeyOpPrepare, Key: second}),
		"former primary":       w.ChangeKey(proto.KeyRequest{NodeID: "a", Epoch: 4, Op: proto.KeyOpPrepare, Key: second}),
	} {
		if a.OK {
			t.Errorf("%s: accepted", name)
		}
	}
	for range 2 { // each step can be asked again
		if a := ask(proto.KeyOpPrepare, second, ""); !a.OK {
			t.Fatal(a.Error)
		}
	}
	expect(first, id1, id2)
	if a := ask(proto.KeyOpAbort, "", id2); a.OK {
		t.Fatal("abort, keeping the new key")
	}
	if a := ask(proto.KeyOpAbort, "", id1); !a.OK {
		t.Fatal(a.Error)
	}
	expect(first, id1, "")
	for _, op := range []string{proto.KeyOpPrepare, proto.KeyOpCommit, proto.KeyOpCommit} {
		if a := ask(op, second, ""); !a.OK {
			t.Fatal(a.Error)
		}
	}
	expect(first, id2, "")
	if r := w.Renew(proto.LeaseRequest{NodeID: "a", Epoch: 5, LastEpoch: u64(4), Seq: 50, LeaseMs: 6000}); !r.Granted || r.Key != id2 || !r.KeyFileOld {
		t.Fatalf("%+v", r)
	}
	expect(first, id2, "") // the state now names the new key
	// After many changes, the file is still known.
	list := []string{id1}
	for i := range 3 * maxReplaced {
		if list = replaced(list, fmt.Sprint(i), id1); len(list) > maxReplaced {
			t.Fatalf("%d keys remembered", len(list))
		}
	}
	if list[len(list)-1] != id1 || list[len(list)-2] != fmt.Sprint(3*maxReplaced-1) {
		t.Fatalf("%v", list)
	}
	for _, op := range []string{proto.KeyOpPrepare, proto.KeyOpCommit} {
		if a := ask(op, third, ""); !a.OK {
			t.Fatal(a.Error)
		}
	}
	expect(first, id3, "")
	// The new key in the file, then the one of another cluster.
	expect(third, id3, "")
	if w.resp(true, "").KeyFileOld {
		t.Fatal("the file is up to date")
	}
	if w = startKeys(t, dir, other); w.keys.Load().id != idOther || w.State().Epoch != 0 {
		t.Fatalf("another cluster: %+v", w.State())
	}
	if fi, err := os.Stat(filepath.Join(dir, "witness-key.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi.Mode(), err)
	}
}

// With a key in the old format, anyone who has a copy is served: the key cannot
// be changed through the network.
func TestKeyChangeNeedsProtectedWitness(t *testing.T) {
	k, _ := pki.DeriveKeys("first cluster key 0123456789")
	second, _ := installKey(t, "second cluster key 0123456789")
	w := startKeys(t, t.TempDir(), k.WitnessKey())
	w.now = time.Now
	if r := w.Acquire(proto.LeaseRequest{NodeID: "a", LeaseMs: 6000}); !r.Granted {
		t.Fatalf("%+v", r)
	}
	if a := w.ChangeKey(proto.KeyRequest{NodeID: "a", Epoch: 1, Op: proto.KeyOpPrepare, Key: second}); a.OK {
		t.Fatal("accepted")
	}
}
