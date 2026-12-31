// Package witness is the tie-breaker of a two-node cluster. It runs on a
// third host ("leazone witness"), stores almost nothing (epoch, current
// primary, last committed config change) and grants a time-limited primary
// lease. A node becomes primary only with this lease, so two nodes cut from
// each other can never both be primary.
package witness

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/connlimit"
	"github.com/prohand/leazone/internal/version"
)

const (
	minLease = 2 * time.Second
	maxLease = 60 * time.Second
)

// persisted is what survives a restart.
type persisted struct {
	Epoch       uint64 `json:"epoch"`
	PrimaryID   string `json:"primaryId"`
	PrimaryName string `json:"primaryName"`
	Committed   uint64 `json:"committed"`
	// CommittedEpoch is the epoch of the committed change (0: unknown,
	// e.g. a state file written by an older version).
	CommittedEpoch uint64 `json:"committedEpoch,omitempty"`
	// LeaseMs is the duration of the last lease granted (0: unknown, e.g. a
	// state file written by an older version).
	LeaseMs int64 `json:"leaseMs,omitempty"`
	// Cluster tells which cluster the state is about (pki.WitnessCluster).
	// "": unknown, a state file written by an older version.
	Cluster string `json:"cluster,omitempty"`
}

// Witness holds the lease.
type Witness struct {
	path string
	log  *slog.Logger
	now  func() time.Time // monotonic clock in production
	// keys are the ones in use, read without mu. nil: tests without Server.
	keys   atomic.Pointer[keyring]
	fileID string // pki.WitnessCluster of the key of the file

	cluster string // written in the state file at each change (see bind)

	mu sync.Mutex
	st persisted
	// unsaved is the committed position that the primary reported and that
	// could not be written: as long as the witness runs, it counts to refuse
	// a node that is behind.
	unsaved persisted
	expires time.Time
}

// New loads the state file. After a restart the lease is considered held
// for one more lease period (the longest one when unknown): the primary may
// still rely on the lease it got just before.
func New(dataDir string, log *slog.Logger) (*Witness, error) {
	w := &Witness{path: filepath.Join(dataDir, "witness.json"), log: log, now: time.Now}
	b, err := os.ReadFile(w.path)
	if err == nil {
		if err := json.Unmarshal(b, &w.st); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	held := maxLease
	if w.st.LeaseMs > 0 {
		held = leaseOf(w.st.LeaseMs)
	}
	w.expires = w.now().Add(held)
	return w, nil
}

// bind ties the witness to the cluster of its key. The state of another
// cluster is left out: its committed position would refuse every node of a new
// one for ever. The file itself only changes with the first request granted,
// from a node that has the key: a wrong key given for a while loses nothing.
func (w *Witness) bind(witnessKey string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	k, err := w.loadKeys(witnessKey)
	if err != nil {
		return err
	}
	w.keys.Store(k)
	w.cluster = k.id
	// The same cluster under a key that was replaced: its state counts.
	if w.st.Cluster != "" && w.st.Cluster != k.id && !slices.Contains(k.Replaced, w.st.Cluster) {
		w.log.Warn("the witness key is the one of another cluster: starting with an empty state", "epoch", w.st.Epoch, "primary", w.st.PrimaryName)
		w.st = persisted{}
	}
	return nil
}

// commit saves st then makes it the current state, with a lease of leaseMs
// from now. On a write error nothing changes (neither the state nor the lease).
func (w *Witness) commit(st persisted, now time.Time, leaseMs int64) error {
	lease := leaseOf(leaseMs)
	st.LeaseMs, st.Cluster = lease.Milliseconds(), w.cluster
	if st != w.st {
		if err := w.save(st); err != nil {
			return err
		}
	}
	w.st, w.unsaved, w.expires = st, persisted{}, now.Add(lease)
	return nil
}

func (w *Witness) save(st persisted) error {
	b, _ := json.Marshal(st)
	return writeFile(w.path, b)
}

// writeFile replaces a file at once, readable by its owner only.
func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The name too must survive a power cut: the nodes count on what the
	// witness confirmed.
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func leaseOf(ms int64) time.Duration {
	d := time.Duration(ms) * time.Millisecond
	if d < minLease {
		d = minLease
	}
	if d > maxLease {
		d = maxLease
	}
	return d
}

func (w *Witness) resp(granted bool, reason string) proto.LeaseResponse {
	r := proto.LeaseResponse{Granted: granted, Epoch: w.st.Epoch, PrimaryID: w.st.PrimaryID, PrimaryName: w.st.PrimaryName,
		Committed: w.st.Committed, CommittedEpoch: w.st.CommittedEpoch, Reason: reason,
		Version: version.Version, P384: true}
	if k := w.keys.Load(); k != nil {
		r.Protected, r.Key, r.NextKey, r.KeyFileOld = k.protected, k.id, k.nextID, k.id != w.fileID
	}
	return r
}

// raise records (lastEpoch, seq) as committed when it is further than the
// current committed position. Without lastEpoch (older node) only the seq
// is known.
func (st *persisted) raise(lastEpoch *uint64, seq uint64) {
	if lastEpoch == nil {
		st.Committed = max(st.Committed, seq)
		return
	}
	if *lastEpoch > st.CommittedEpoch || (*lastEpoch == st.CommittedEpoch && seq > st.Committed) {
		st.CommittedEpoch, st.Committed = *lastEpoch, seq
	}
}

// behind reports whether a node at (lastEpoch, seq) may miss committed
// changes: its last change is older than the committed one, by seq or by
// epoch (a higher seq in an older epoch is a divergent history, not a
// more recent one).
func (st *persisted) behind(lastEpoch *uint64, seq uint64) bool {
	if seq < st.Committed {
		return true
	}
	return lastEpoch != nil && *lastEpoch < st.CommittedEpoch
}

// newEpoch is the epoch of a new primary term: above every epoch the
// witness or the node has seen. A witness that lost its state file starts
// again from 0: granting a lower epoch than the node's would make its new
// changes look older than its previous ones (and than the peer's).
func (st *persisted) newEpoch(r proto.LeaseRequest) uint64 {
	e := max(st.Epoch, st.CommittedEpoch, r.Epoch)
	if r.LastEpoch != nil {
		e = max(e, *r.LastEpoch)
	}
	return e + 1
}

// plausible reports whether the positions of a request can be real: an epoch
// grows by one at each election and a seq by one at each change. A made-up one
// recorded here would shut out every node, or leave no epoch above it. The
// first request a witness gets (new, or state file lost) sets the start.
func (st *persisted) plausible(r proto.LeaseRequest) bool {
	top := r.TopEpoch()
	if r.Seq > proto.MaxPosition || r.ToSeq > proto.MaxPosition || top > proto.MaxPosition {
		return false
	}
	return *st == (persisted{}) || proto.PlausibleEpoch(top, max(st.Epoch, st.CommittedEpoch))
}

const implausible = "numéro de mandat ou de modification anormal"

// Renew extends the lease of the current primary and records its last
// committed change.
func (w *Witness) Renew(r proto.LeaseRequest) proto.LeaseResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r.NodeID != w.st.PrimaryID || r.Epoch != w.st.Epoch {
		return w.resp(false, "ce nœud n'est plus le primaire")
	}
	if !w.st.plausible(r) {
		return w.resp(false, implausible)
	}
	next := w.st
	next.raise(r.LastEpoch, r.Seq)
	if err := w.commit(next, w.now(), r.LeaseMs); err != nil {
		w.unsaved = next
		return w.resp(false, "témoin : écriture impossible : "+err.Error())
	}
	return w.resp(true, "")
}

// Acquire grants the primary role to a node when the previous primary's
// lease has expired and the candidate has every committed change.
func (w *Witness) Acquire(r proto.LeaseRequest) proto.LeaseResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	if w.st.PrimaryID != "" && w.st.PrimaryID != r.NodeID && now.Before(w.expires) {
		return w.resp(false, "le primaire actuel ("+w.st.PrimaryName+") est toujours en vie")
	}
	if !w.st.plausible(r) {
		return w.resp(false, implausible)
	}
	if w.st.behind(r.LastEpoch, r.Seq) || w.unsaved.behind(r.LastEpoch, r.Seq) {
		reason := "ce nœud n'a pas toutes les modifications validées : il ne peut pas devenir primaire"
		if w.st.Cluster == "" {
			// The state of an older version: nothing tells whether it is about
			// this cluster, or an old one whose witness was kept.
			reason += ". Si ce témoin servait un autre cluster, effacez sa mémoire (README, « Clé du témoin »)"
		}
		return w.resp(false, reason)
	}
	next := w.st
	next.Epoch = next.newEpoch(r)
	next.PrimaryID, next.PrimaryName = r.NodeID, r.Name
	next.raise(r.LastEpoch, r.Seq)
	if err := w.commit(next, now, r.LeaseMs); err != nil {
		return w.resp(false, "témoin : écriture impossible : "+err.Error())
	}
	w.log.Info("primary lease granted", "node", r.Name, "epoch", w.st.Epoch)
	return w.resp(true, "")
}

// Transfer hands the lease from the current primary to another node
// (planned switchover, e.g. return of the original primary).
func (w *Witness) Transfer(r proto.LeaseRequest) proto.LeaseResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r.NodeID != w.st.PrimaryID || r.Epoch != w.st.Epoch {
		return w.resp(false, "seul le primaire actuel peut céder son rôle")
	}
	if !w.st.plausible(r) {
		return w.resp(false, implausible)
	}
	if r.ToSeq < w.st.Committed || r.ToSeq < r.Seq {
		return w.resp(false, "le nœud cible n'est pas à jour")
	}
	next := w.st
	next.Epoch = next.newEpoch(r)
	next.PrimaryID, next.PrimaryName = r.To, r.ToName
	next.raise(r.LastEpoch, r.Seq)
	if err := w.commit(next, w.now(), r.LeaseMs); err != nil {
		return w.resp(false, "témoin : écriture impossible : "+err.Error())
	}
	w.log.Info("primary lease transferred", "to", r.ToName, "epoch", w.st.Epoch)
	return w.resp(true, "")
}

// State reports the current state.
func (w *Witness) State() proto.WitnessState {
	w.mu.Lock()
	defer w.mu.Unlock()
	return proto.WitnessState{Epoch: w.st.Epoch, PrimaryID: w.st.PrimaryID, PrimaryName: w.st.PrimaryName,
		Committed: w.st.Committed, CommittedEpoch: w.st.CommittedEpoch, LeaseActive: w.now().Before(w.expires), Version: version.Version, Time: time.Now()}
}

// Handler exposes the witness API.
func (w *Witness) Handler() http.Handler {
	mux := http.NewServeMux()
	post := func(path string, fn func(proto.LeaseRequest) proto.LeaseResponse) {
		mux.HandleFunc("POST "+path, func(rw http.ResponseWriter, r *http.Request) {
			var req proto.LeaseRequest
			if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 1<<16)).Decode(&req); err != nil {
				http.Error(rw, "bad request", http.StatusBadRequest)
				return
			}
			// A node only speaks for itself: the node ID of the request is
			// the one of its client certificate.
			if id, ok := pki.PeerNodeID(r); !ok || req.NodeID == "" || id != req.NodeID {
				http.Error(rw, "le nœud indiqué n'est pas celui du certificat client", http.StatusForbidden)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(fn(req))
		})
	}
	post("/witness/v1/renew", w.Renew)
	post("/witness/v1/acquire", w.Acquire)
	post("/witness/v1/transfer", w.Transfer)
	mux.HandleFunc("POST /witness/v1/key", func(rw http.ResponseWriter, r *http.Request) {
		var req proto.KeyRequest
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 1<<16)).Decode(&req); err != nil {
			http.Error(rw, "bad request", http.StatusBadRequest)
			return
		}
		if id, ok := pki.PeerNodeID(r); !ok || req.NodeID == "" || id != req.NodeID {
			http.Error(rw, "le nœud indiqué n'est pas celui du certificat client", http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(w.ChangeKey(req))
	})
	mux.HandleFunc("GET /witness/v1/state", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(w.State())
	})
	return w.current(mux)
}

// ResolveKey picks the witness key from the configuration: the witness key
// (LEAZONE_WITNESS_KEY_FILE), or, for a deployment made before it existed,
// the cluster key (LEAZONE_CLUSTER_KEY_FILE), from which the witness key is
// derived. legacy is true in the second case: the witness then holds a
// secret that makes it a full cluster member, and should be given the
// witness key instead.
func ResolveKey(witnessKey, clusterKey string) (key string, legacy bool, err error) {
	switch {
	case witnessKey != "":
		if _, err := pki.WitnessCA(witnessKey); err != nil {
			return "", false, fmt.Errorf("LEAZONE_WITNESS_KEY_FILE : %w", err)
		}
		return witnessKey, false, nil
	case clusterKey != "":
		if pki.IsWitnessKey(clusterKey) {
			// The witness key was put in the old secret: use it as such.
			return clusterKey, false, nil
		}
		k, err := pki.DeriveKeys(clusterKey)
		if err != nil {
			return "", false, err
		}
		return k.WitnessKey(), true, nil
	}
	return "", false, errors.New("LEAZONE_WITNESS_KEY_FILE est requis pour le témoin (clé obtenue sur un nœud avec : leazone cluster witness-key)")
}

// Server is the HTTPS server of the witness (mutual TLS, see
// pki.WitnessServer), to serve with ServeTLS(ln, "", "").
func (w *Witness) Server(witnessKey string) (*http.Server, error) {
	if err := w.bind(witnessKey); err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: w.Handler(), TLSConfig: pki.Switching(func() *tls.Config { return w.keys.Load().tls }),
		ReadHeaderTimeout: 5 * time.Second}
	if w.keys.Load().protected {
		srv.ErrorLog = stdlog.New(&refusals{log: w.log}, "", 0)
	} else {
		srv.ErrorLog = slog.NewLogLogger(w.log.Handler(), slog.LevelDebug)
	}
	return srv, nil
}

// refusals logs the errors of the server, with a warning (every 10 minutes at
// most) for a client whose certificate is refused: a node of 1.8.0 or before,
// or someone who has the witness key.
type refusals struct {
	log  *slog.Logger
	mu   sync.Mutex
	last time.Time
}

func (r *refusals) Write(b []byte) (int, error) {
	msg := strings.TrimSpace(string(b))
	r.mu.Lock()
	warn := strings.Contains(msg, "certificate") && (r.last.IsZero() || time.Since(r.last) > 10*time.Minute)
	if warn {
		r.last = time.Now()
	}
	r.mu.Unlock()
	if warn {
		r.log.Warn("client refusé : il n'a pas de certificat de nœud. Un nœud en version 1.8.0 ou avant doit être mis à jour", "err", msg)
	} else {
		r.log.Debug(msg)
	}
	return len(b), nil
}

// Run serves the witness on listen.
func Run(ctx context.Context, listen, dataDir, witnessKey string, log *slog.Logger) error {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return err
	}
	w, err := New(dataDir, log)
	if err != nil {
		return err
	}
	srv, err := w.Server(witnessKey)
	if err != nil {
		return err
	}
	if k := w.keys.Load(); k.id != w.fileID {
		log.Warn("La clé du cluster a été changée : ce témoin utilise la nouvelle, reçue des nœuds. Mettez-la aussi dans son fichier " +
			"(page Cluster, bouton « Code d'adhésion et clé du témoin ») : sans elle, il ne marchera plus si son volume est effacé.")
	}
	if !w.keys.Load().protected {
		log.Warn("SÉCURITÉ : cette clé témoin a l'ancien format. Quelqu'un qui en a une copie peut bloquer le rôle de primaire. " +
			"Quand les deux nœuds sont à jour, remplacez-la par celle de la page Cluster (bouton « Code d'adhésion et clé du témoin ») ou de " +
			"« leazone cluster witness-key », puis recréez le conteneur du témoin (voir le README).")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	limited := connlimit.Cluster(srv, ln)
	log.Info("witness ready", "listen", listen, "epoch", w.State().Epoch, "primary", w.State().PrimaryName)
	if err := srv.ServeTLS(limited, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
