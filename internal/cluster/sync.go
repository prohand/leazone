package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/connlimit"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/keyex"
	"github.com/prohand/leazone/internal/secrets"
)

// ---- transport ----

func (n *Node) post(ctx context.Context, url string, in, out any) error {
	return n.do(ctx, http.MethodPost, url, in, out)
}

func (n *Node) do(ctx context.Context, method, url string, in, out any) error {
	_, err := n.doWith(ctx, n.client, maxAnswer, method, url, in, out)
	return err
}

// maxAnswer bounds an answer of a peer (snapshot, or full exchange with an
// older version), maxWitness one of the witness: a few short fields, from a
// host that is trusted less than a node.
const (
	maxAnswer  = 256 << 20
	maxWitness = 64 << 10
)

// doLong is do without the client's overall 10 s timeout, for the snapshot
// and the full exchange: ctx bounds them (60 s). It returns the header of
// the answer (see page).
func (n *Node) doLong(ctx context.Context, method, url string, in, out any) (http.Header, error) {
	return n.doWith(ctx, &http.Client{Transport: n.client.Transport, CheckRedirect: noRedirect}, maxAnswer, method, url, in, out)
}

// noRedirect: neither a node nor the witness redirects. Following one would
// send what the other nodes hold, or a request signed with the certificate of
// this node, to the address given by the one that answers.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// doWith reads an answer of at most limit bytes: a longer one is an error.
func (n *Node) doWith(ctx context.Context, c *http.Client, limit int64, method, url string, in, out any) (http.Header, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	n.sawTLS(req.URL.Host, resp.TLS)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{code: resp.StatusCode, msg: fmt.Sprintf("%s : HTTP %d %s", url, resp.StatusCode, clip(string(bytes.TrimSpace(raw[:min(len(raw), 4096)]))))}
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s : réponse de plus de %d Kio", url, limit>>10)
	}
	if out != nil {
		return resp.Header, json.Unmarshal(raw, out)
	}
	return resp.Header, nil
}

// sawTLS keeps how the connection to a peer or to the witness agreed on its
// keys, for the Cluster page.
func (n *Node) sawTLS(host string, cs *tls.ConnectionState) {
	k := keyex.Of(cs)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.witnessM == "container" && strings.TrimPrefix(n.d.Config.Witness, "https://") == host {
		n.witness.keyex = k
		return
	}
	for _, p := range n.peers {
		if strings.TrimPrefix(p.addr, "https://") == host {
			p.keyexOut = k
			return
		}
	}
}

// clip shortens a text of another host, kept in memory and shown.
func clip(s string) string {
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}

// statusError is an answer other than 200.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// leaseRefused is the answer of a witness that did not extend the lease of the
// node it still knows as the primary (see witnessCall).
type leaseRefused struct{ reason string }

func (e *leaseRefused) Error() string { return e.reason }

func (n *Node) witnessCall(ctx context.Context, op string, req proto.LeaseRequest) (proto.LeaseResponse, error) {
	var resp proto.LeaseResponse
	cctx, cancel := context.WithTimeout(ctx, n.interval())
	defer cancel()
	_, err := n.doWith(cctx, n.wclient, maxWitness, http.MethodPost, n.d.Config.Witness+"/witness/v1/"+op, req, &resp)
	resp.Reason, resp.PrimaryName = clip(resp.Reason), clip(resp.PrimaryName)
	if err == nil && resp.Granted && !proto.PlausibleEpoch(resp.Epoch, req.TopEpoch()) {
		// Written to the database, it would leave no epoch for the next
		// elections.
		resp.Granted = false
		err = fmt.Errorf("le témoin a donné un numéro de mandat anormal (%d) : arrêtez-le, supprimez son fichier witness.json, puis redémarrez-le", resp.Epoch)
	}
	if err == nil && op == "renew" && !resp.Granted && resp.PrimaryID == req.NodeID && resp.Epoch == req.Epoch {
		// The role is still the one of this node: the witness only cannot
		// extend its lease (disk full or read-only). That says no more about
		// the other node than a witness that does not answer.
		err = &leaseRefused{resp.Reason}
	}
	n.mu.Lock()
	n.witness.refusal = ""
	if err != nil {
		var refused *leaseRefused
		if errors.As(err, &refused) {
			n.witness.refusal = refused.reason
			if n.witness.lastErr != refused.reason {
				n.log().Warn("the witness does not extend the lease of this primary: treated as unreachable", "reason", refused.reason)
			}
		}
		n.witness.reachable, n.witness.lastErr = false, err.Error()
	} else {
		n.witness.reachable, n.witness.lastErr = true, ""
		if !resp.Granted {
			n.witness.lastErr = resp.Reason
		}
		n.witness.state = proto.WitnessState{Epoch: resp.Epoch, PrimaryID: resp.PrimaryID, PrimaryName: resp.PrimaryName,
			Committed: resp.Committed, LeaseActive: true, Version: clip(resp.Version), Time: time.Now()}
		n.witness.protected = &resp.Protected
		n.witness.key, n.witness.nextKey, n.witness.keyFileOld = clip(resp.Key), clip(resp.NextKey), resp.KeyFileOld
		n.witness.p384 = resp.P384
	}
	n.mu.Unlock()
	return resp, err
}

// answerFunc is a request of a peer: its answer (JSON) and status.
type answerFunc func(*http.Request) (any, int)

func (fn answerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	out, code := fn(r)
	if p, ok := out.(page); ok {
		out = p.rows
		if p.next != "" {
			w.Header().Set(nextHeader, p.next)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(out)
}

// serve runs the cluster HTTPS server (mutual TLS).
func (n *Node) serve(ctx context.Context) error {
	mux := http.NewServeMux()
	j := func(path string, fn answerFunc) { mux.HandleFunc(path, fn.ServeHTTP) }
	j("POST /cluster/v1/heartbeat", n.hHeartbeat)
	j("GET /cluster/v1/changes", n.hChanges)
	j("GET /cluster/v1/snapshot", n.hSnapshot)
	j("POST /cluster/v1/state", n.hState)
	j("GET /cluster/v1/state", n.hFullState)
	j("POST /cluster/v1/leases", n.hLeases)
	j("GET /cluster/v1/leases", n.hAllLeases)
	j("POST /cluster/v1/leases6", n.hLeases6)
	j("GET /cluster/v1/leases6", n.hAllLeases6)
	j("POST /cluster/v1/handoff", n.hHandoff)
	j("GET /cluster/v1/witness", n.hWitness)
	j("POST /cluster/v1/reapply", n.hReapply)
	j("POST /cluster/v1/reapply-batch", n.hReapplyBatch)
	j("GET /cluster/v1/stats", n.hStats)
	j("POST /cluster/v1/key", n.hKey)
	j("POST /cluster/v1/resync", func(*http.Request) (any, int) {
		n.mu.Lock()
		n.forceResync = true
		n.mu.Unlock()
		return map[string]bool{"ok": true}, http.StatusOK
	})
	ln, err := net.Listen("tcp", n.d.Config.ClusterListen)
	if err != nil {
		return fmt.Errorf("port de cluster %s : %w", n.d.Config.ClusterListen, err)
	}
	srv := &http.Server{Handler: n.currentKey(mux), TLSConfig: pki.Switching(func() *tls.Config { return n.keys.Load().server }), ReadHeaderTimeout: 5 * time.Second,
		// Refused handshakes (other cluster key or version) are expected
		// during an update: debug level only.
		ErrorLog: slog.NewLogLogger(n.log().Handler(), slog.LevelDebug)}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	limited := connlimit.Cluster(srv, ln)
	go func() {
		if err := srv.ServeTLS(limited, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			n.log().Error("cluster server", "err", err)
		}
	}()
	return nil
}

func (n *Node) peerByID(id string) *peer {
	for _, p := range n.peers {
		if p.status.NodeID == id {
			return p
		}
	}
	return nil
}

// errIdentity answers a request whose node ID is not the one of its client
// certificate: a node can only speak for itself.
var errIdentity = map[string]string{"error": "le nœud indiqué n'est pas celui du certificat client"}

// callerIs reports whether the client certificate of r is the one of node id.
func callerIs(r *http.Request, id string) bool {
	got, ok := pki.PeerNodeID(r)
	return ok && id != "" && got == id
}

func (n *Node) hHeartbeat(r *http.Request) (any, int) {
	var st proto.NodeStatus
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&st); err != nil {
		return map[string]string{"error": "bad request"}, http.StatusBadRequest
	}
	if !callerIs(r, st.NodeID) {
		return errIdentity, http.StatusForbidden
	}
	self := n.selfStatus(r.Context())
	if r.Context().Err() != nil {
		// Too late (database that does not answer): for the peer, this node
		// is down, so it must not count it for the quorum.
		return self, http.StatusServiceUnavailable
	}
	n.mu.Lock()
	p := n.peers[st.Addr]
	if p == nil {
		p = n.peerByID(st.NodeID)
	}
	if p != nil && !p.outdated(st) { // an old one does not tell that the peer is there
		p.lastIn, p.keyexIn = time.Now(), keyex.Of(r.TLS)
		n.peerStatus(p, self, st)
	}
	n.mu.Unlock()
	return self, http.StatusOK
}

// ---- config replication (primary side) ----

func (n *Node) hChanges(r *http.Request) (any, int) {
	ctx := r.Context()
	q := r.URL.Query()
	after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
	fepoch, _ := strconv.ParseUint(q.Get("epoch"), 10, 64)
	fopener := q.Get("opener") // node that opened fepoch on the follower ("" from older nodes)
	from := q.Get("node")
	if !callerIs(r, from) {
		return errIdentity, http.StatusForbidden
	}
	n.mu.Lock()
	if n.role != proto.RolePrimary {
		n.mu.Unlock()
		return map[string]string{"error": "not primary"}, http.StatusConflict
	}
	p := n.peerByID(from)
	frozen := p != nil && !p.compat.config
	n.mu.Unlock()
	epoch, seq := n.position(ctx)
	resp := proto.ChangesResponse{Epoch: epoch, Seq: seq, Frozen: frozen, DEK: dekFingerprint(n.d.Box.Key())}
	// The follower's position counts as acknowledged (failback, AfterWrite)
	// only when its history is ours up to that point: a divergent follower
	// with a high seq has not got our changes.
	if p != nil && after <= seq && n.d.Repl.HasFrom(ctx, after, fepoch, fopener) {
		n.mu.Lock()
		p.acked, p.ackedAt = after, time.Now()
		n.mu.Unlock()
	}
	if frozen {
		// Mixed versions: no config sync until aligned. Older followers ask
		// again at once: hold the answer for a heartbeat interval.
		select {
		case <-ctx.Done():
		case <-time.After(n.interval()):
		}
		return resp, http.StatusOK
	}
	if after == 0 && fepoch == 0 && seq > 0 {
		resp.Snapshot, resp.Reason = true, "nouveau nœud"
		return resp, http.StatusOK
	}
	if after > seq || !n.d.Repl.HasFrom(ctx, after, fepoch, fopener) {
		resp.Snapshot, resp.Reason = true, "historique différent"
		// Tell the follower where our history diverged from its epoch.
		if eps, err := n.d.Repl.Epochs(ctx); err == nil {
			var next uint64
			for _, e := range eps {
				if e.Epoch > fepoch && (next == 0 || e.StartSeq < next) {
					next = e.StartSeq
				}
			}
			resp.Changes = []proto.Change{{Epoch: fepoch, Seq: next}} // marker: divergent from this seq
		}
		return resp, http.StatusOK
	}
	if oldest := n.d.Repl.Oldest(ctx); oldest > 0 && after+1 < oldest {
		resp.Snapshot, resp.Reason = true, "trop en retard"
		return resp, http.StatusOK
	}
	// Long poll: wait up to 1 s for something new.
	deadline := time.Now().Add(time.Second)
	for {
		ch, err := n.d.Repl.ChangesAfter(ctx, after)
		if errors.Is(err, repl.ErrTooManyChanges) {
			resp.Snapshot, resp.Reason = true, "trop de modifications à la fois"
			return resp, http.StatusOK
		}
		if err != nil {
			return map[string]string{"error": err.Error()}, http.StatusInternalServerError
		}
		if len(ch) > 0 || time.Now().After(deadline) || ctx.Err() != nil {
			resp.Changes = ch
			resp.Epoch, resp.Seq = n.position(ctx)
			// Read after the rows: a backup restored during the wait changes
			// both, and rows of the new key must not come with the old one.
			resp.DEK = dekFingerprint(n.d.Box.Key())
			return resp, http.StatusOK
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (n *Node) hSnapshot(r *http.Request) (any, int) {
	var snap *proto.Snapshot
	key, err := n.withKey(func() (err error) {
		snap, err = n.d.Repl.Snapshot(r.Context())
		return err
	})
	if err != nil {
		return map[string]string{"error": err.Error()}, http.StatusInternalServerError
	}
	wrap, _ := secrets.NewBox(n.keys.Load().active.kek)
	snap.DEK = wrap.Seal(key, "cluster-dek")
	snap.Epochs, _ = n.d.Repl.Epochs(r.Context())
	return snap, http.StatusOK
}

// errKeyChanging: the data key kept changing while the rows were read.
var errKeyChanging = errors.New("la clé de données vient de changer (restauration) : nouvel essai")

// withKey runs read and returns the data key of the rows it read: again when a
// backup restored meanwhile changed the key.
func (n *Node) withKey(read func() error) ([]byte, error) {
	key := n.d.Box.Key()
	for range 3 {
		if err := read(); err != nil {
			return nil, err
		}
		now := n.d.Box.Key()
		if bytes.Equal(now, key) {
			return key, nil
		}
		key = now
	}
	return nil, errKeyChanging // the follower asks again
}

// ---- config replication (follower side) ----

func (n *Node) follow(ctx context.Context) {
	for ctx.Err() == nil {
		n.mu.Lock()
		var target pullTarget
		if n.role == proto.RoleSecondary {
			if p := n.livePrimary(); p != nil && p.compat.ok {
				target = pullTarget{addr: p.addr, compatMsg: p.compat.message, config: p.compat.config}
			}
		}
		force := n.forceResync && target.config // not from another version: it waits
		n.mu.Unlock()
		if target.addr == "" {
			time.Sleep(n.interval())
			continue
		}
		if err := n.pull(ctx, target, force); err != nil {
			n.log().Warn("config sync", "err", err)
			time.Sleep(n.interval())
		}
	}
}

// pullTarget is a copy of what the follower needs from the primary's peer
// entry (peers are updated concurrently by the heartbeats).
type pullTarget struct {
	addr      string
	compatMsg string
	config    bool // same schema: the configuration may be copied
}

func (n *Node) pull(ctx context.Context, p pullTarget, force bool) error {
	epoch, seq := n.position(ctx)
	if force {
		// Maybe a former primary: its lost changes are kept as conflicts
		// (none are found when the history is the primary's).
		return n.pullSnapshot(ctx, p, true, "resynchronisation demandée")
	}
	var resp proto.ChangesResponse
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	u := fmt.Sprintf("%s/cluster/v1/changes?after=%d&epoch=%d&node=%s&opener=%s", p.addr, seq, epoch, n.d.NodeID,
		url.QueryEscape(n.d.Repl.EpochNode(ctx, epoch)))
	if err := n.do(cctx, http.MethodGet, u, nil, &resp); err != nil {
		return err
	}
	n.mu.Lock()
	if resp.Frozen {
		n.frozen = p.compatMsg
	} else {
		n.frozen = ""
	}
	n.mu.Unlock()
	if resp.Frozen {
		// Mixed versions: nothing is sent, nothing is applied (the node is
		// not "synchronized"). Ask again after a heartbeat interval, the
		// primary does not hold the request.
		select {
		case <-ctx.Done():
		case <-time.After(n.interval()):
		}
		return nil
	}
	if !resp.Snapshot && resp.DEK != "" && resp.DEK != dekFingerprint(n.d.Box.Key()) {
		// The primary's data key changed (backup restored): rows ahead are
		// encrypted with a key we do not have yet. The snapshot carries it.
		resp.Snapshot, resp.Reason, resp.Changes = true, "clé de données changée (restauration)", nil
	}
	if resp.Snapshot {
		// One marker change: our history diverged from the primary's.
		return n.pullSnapshot(ctx, p, len(resp.Changes) == 1, resp.Reason)
	}
	if err := n.applyChanges(ctx, p, resp.Changes); err != nil {
		// Something does not fit (manual edit, bug): start over cleanly.
		n.log().Error("applying changes failed, taking a snapshot", "err", err)
		return n.pullSnapshot(ctx, p, false, "erreur d'application")
	}
	return nil
}

// applyChanges applies the changes received, only if still following (the
// role may have changed meanwhile: a node that became primary must never
// take changes from the peer).
func (n *Node) applyChanges(ctx context.Context, p pullTarget, changes []proto.Change) error {
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	if _, ok := n.following(p.addr); !ok {
		return nil
	}
	if len(changes) > 0 {
		if err := n.d.Repl.Apply(ctx, changes); err != nil {
			return err
		}
	}
	n.markApplied()
	if len(changes) > 0 {
		n.d.ConfigApplied(ctx)
	}
	return nil
}

// following tells whether this node still follows the primary at addr, and
// in which epoch.
func (n *Node) following(addr string) (epoch uint64, ok bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.role != proto.RoleSecondary {
		return 0, false
	}
	p := n.peers[addr]
	return n.epoch, p != nil && p.status.NodeID == n.primaryID
}

func (n *Node) markApplied() {
	n.mu.Lock()
	n.lastApplied = time.Now()
	n.mu.Unlock()
}

// errEmptyPrimary refuses the snapshot of a primary that has no account.
var errEmptyPrimary = errors.New("le primaire n'a aucune configuration (aucun compte) : synchronisation refusée " +
	"pour ne pas effacer celle de ce nœud. Arrêtez le nœud vide, remettez-le à zéro puis faites-le rejoindre le cluster")

// pullSnapshot replaces the config with the primary's. When our history
// diverged, the local changes the primary does not have are kept as
// conflicts first.
//
// The download may last until its timeout when the primary dies meanwhile:
// it is done without n.syncMu, which becomePrimary needs. It is then dropped
// unless this node still follows the same primary in the same epoch: it may
// have been primary since, even if it no longer is.
func (n *Node) pullSnapshot(ctx context.Context, p pullTarget, diverged bool, reason string) error {
	epoch, ok := n.following(p.addr)
	if !ok {
		return nil
	}
	var snap proto.Snapshot
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, err := n.doLong(cctx, http.MethodGet, p.addr+"/cluster/v1/snapshot", nil, &snap); err != nil {
		return err
	}
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	if now, ok := n.following(p.addr); !ok || now != epoch {
		return nil
	}
	// A primary without any account never received a configuration (a node
	// that joined, then took the role while alone): never let it wipe ours.
	if len(snap.Tables["users"]) == 0 && n.hasConfig(ctx) {
		return errEmptyPrimary
	}
	dek, err := n.keys.Load().unwrap(snap.DEK)
	if err != nil {
		return fmt.Errorf("clé de données du cluster illisible (clé de cluster différente ?) : %w", err)
	}
	if diverged {
		// After the download (a failed one is retried) and before the
		// journal is replaced; SaveConflicts is idempotent.
		k, err := n.d.Repl.SaveConflicts(ctx, snap.Epochs, snap.Seq)
		if err != nil {
			return fmt.Errorf("conflits : %w", err)
		}
		if k > 0 {
			n.log().Warn("changes made here were not replicated before the failover: kept as conflicts", "count", k)
			if n.d.Audit != nil {
				n.d.Audit(ctx, "cluster.conflicts", n.d.Config.NodeName, map[string]any{"count": k})
			}
		}
	}
	if err := n.applySnapshot(ctx, &snap, dek); err != nil {
		return err
	}
	n.mu.Lock()
	n.forceResync = false
	n.epoch = snap.Epoch // our own history, maybe with a newer epoch, is gone
	n.lastApplied = time.Now()
	n.mu.Unlock()
	n.log().Info("configuration synchronized from the primary (snapshot)", "reason", reason, "epoch", snap.Epoch, "seq", snap.Seq)
	n.d.ConfigApplied(ctx)
	return nil
}

// applySnapshot stores the snapshot and, when it changed, the data key its
// rows are encrypted with, in one transaction: a failure (or a crash) must not
// leave the old rows with the new key. Same scheme as backup.Restore.
func (n *Node) applySnapshot(ctx context.Context, snap *proto.Snapshot, dek []byte) error {
	if bytes.Equal(dek, n.d.Box.Key()) {
		return n.d.Repl.ApplySnapshot(ctx, snap)
	}
	if _, err := secrets.NewBox(dek); err != nil {
		return err
	}
	var swap func(key []byte) error
	err := n.d.Repl.ApplySnapshot(ctx, snap, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES ('dek', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			n.d.WrapDEK(dek)); err != nil {
			return err
		}
		swap = n.d.Box.BeginReplace()
		return nil
	})
	if swap != nil {
		if err != nil {
			_ = swap(nil) // rolled back: keep the current key
		} else if err = swap(dek); err == nil {
			n.log().Info("data encryption key adopted from the cluster primary")
		}
	}
	return err
}

// ---- state and leases ----

func (n *Node) hState(r *http.Request) (any, int) {
	var rows []proto.StateRow
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&rows); err != nil {
		return map[string]string{"error": "bad request"}, http.StatusBadRequest
	}
	if err := n.d.Repl.ApplyState(r.Context(), rows); err != nil {
		return map[string]string{"error": err.Error()}, http.StatusInternalServerError
	}
	return map[string]bool{"ok": true}, http.StatusOK
}

func (n *Node) hFullState(r *http.Request) (any, int) {
	from, paged := pageOf(r)
	if !paged {
		rows, err := n.d.Repl.FullState(r.Context())
		if err != nil {
			return map[string]string{"error": err.Error()}, http.StatusInternalServerError
		}
		return rows, http.StatusOK
	}
	rows, next, err := n.d.Repl.StatePage(r.Context(), from, pageSize)
	if err != nil {
		return map[string]string{"error": err.Error()}, http.StatusInternalServerError
	}
	return page{rows, next}, http.StatusOK
}

func toUpdate(l dhcpsrv.Lease) proto.LeaseUpdate {
	return proto.LeaseUpdate{ScopeID: l.ScopeID, IP: l.IP.String(), MAC: l.MAC, ClientID: l.ClientID, Hostname: l.Hostname,
		State: l.State, Starts: l.Starts, Ends: l.Ends, CircuitID: l.CircuitID, RemoteID: l.RemoteID, GIAddr: l.GIAddr,
		Owner: l.Owner, HLC: l.HLC, NameFrom: l.NameFrom, Named: named(l.DNSName)}
}

func named(dnsName string) *bool {
	b := dnsName != ""
	return &b
}

func fromUpdate(u proto.LeaseUpdate) (dhcpsrv.Lease, bool) {
	ip, err := netip.ParseAddr(u.IP)
	if err != nil || !ip.Is4() {
		return dhcpsrv.Lease{}, false // DHCPv4 leases only
	}
	return dhcpsrv.Lease{ScopeID: u.ScopeID, IP: ip, MAC: u.MAC, ClientID: u.ClientID, Hostname: u.Hostname, State: u.State,
		Starts: u.Starts, Ends: u.Ends, CircuitID: u.CircuitID, RemoteID: u.RemoteID, GIAddr: u.GIAddr, Owner: u.Owner, HLC: u.HLC,
		NameFrom: u.NameFrom, Named: u.Named}, true
}

func (n *Node) hLeases(r *http.Request) (any, int) {
	var ups []proto.LeaseUpdate
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&ups); err != nil {
		return map[string]string{"error": "bad request"}, http.StatusBadRequest
	}
	list := make([]dhcpsrv.Lease, 0, len(ups))
	for _, u := range ups {
		if l, ok := fromUpdate(u); ok {
			list = append(list, l)
		}
	}
	list, unknown := n.knownScopes(list)
	n.d.DHCP.MergeRemote(r.Context(), list) // the peer does not wait for our DNS
	if len(unknown) > 0 {
		// Our configuration is behind (scope not received or not loaded
		// yet): the sender keeps the leases and sends them again.
		return map[string]any{"error": "étendue inconnue sur ce nœud (configuration pas encore à jour)", "unknownScopes": unknown},
			http.StatusConflict
	}
	return map[string]bool{"ok": true}, http.StatusOK
}

// knownScopes splits leases between those of scopes loaded in the DHCP
// engine and the IDs of the others (which ApplyRemote would ignore).
func (n *Node) knownScopes(list []dhcpsrv.Lease) ([]dhcpsrv.Lease, []string) {
	known := list[:0:0]
	seen := map[string]bool{}
	var unknown []string
	for _, l := range list {
		if n.d.DHCP.Scope(l.ScopeID) != nil {
			known = append(known, l)
		} else if !seen[l.ScopeID] {
			seen[l.ScopeID] = true
			unknown = append(unknown, l.ScopeID)
		}
	}
	return known, unknown
}

// errUnknownScopes: the peer has leases of scopes this node does not know
// yet (its configuration is behind): the exchange is done again later.
var errUnknownScopes = errors.New("baux d'étendues inconnues ici (configuration pas encore à jour)")

// unknownScopesMax bounds how long a full exchange waits for the
// configuration of scopes the peer has: after that the leases of scopes
// still unknown are dropped (the configurations differ for good).
const unknownScopesMax = time.Minute

func (n *Node) hAllLeases(r *http.Request) (any, int) {
	return leasePage(r, n.d.DHCP.Leases(), v4Key, toUpdate)
}

// alivePeers returns the peers we can sync leases/state with.
func (n *Node) alivePeers() []*peer {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []*peer
	for _, p := range n.peers {
		if p.alive(n.deadAfter()) && p.compat.ok {
			out = append(out, p)
		}
	}
	return out
}

// syncLeasesNow sends pending lease changes and waits for the peer (500 ms
// max, including the wait for a shipment in progress: the lease then goes
// with the next one). It reports whether the peer has them. Called before
// each DHCPACK.
func (n *Node) syncLeasesNow(ctx context.Context) bool {
	cctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	return n.shipLeases(cctx)
}

// shipLeases sends the pending changes; true when every peer has them.
func (n *Node) shipLeases(ctx context.Context) bool {
	select {
	case n.shipSem <- struct{}{}:
		defer func() { <-n.shipSem }()
	case <-ctx.Done():
		return false
	}
	peers := n.alivePeers()
	if len(peers) == 0 {
		// Peer down: keep the outbox (capped by the engine); the full
		// exchange at its return also covers what was dropped.
		return false
	}
	// Leases of a scope deleted here meanwhile are dropped: the peer would
	// refuse them until it deletes the scope too.
	return n.d.DHCP.SendOutbox(func(out []dhcpsrv.Lease) []dhcpsrv.Lease {
		list, _ := n.knownScopes(out)
		if len(list) == 0 {
			return nil // sent with a shipment already in progress
		}
		return ship(ctx, n, peers, "/cluster/v1/leases", batches(latest(list, v4Key), toUpdate), nil)
	})
}

func (n *Node) shipState(ctx context.Context) {
	peers := n.alivePeers()
	if len(peers) == 0 {
		return
	}
	idsOut, rows, err := n.d.Repl.Outbox(ctx, 2000)
	if err == nil && len(rows) == 0 {
		return
	}
	for _, p := range peers {
		if err == nil {
			err = n.post(ctx, p.addr+"/cluster/v1/state", rows, nil)
		}
	}
	if err == nil {
		err = n.d.Repl.AckOutbox(ctx, idsOut[len(idsOut)-1])
	}
	// Tried again at the next round: a failure that lasts (a row refused by
	// the peer) holds back all that follows.
	if err != nil && !errors.Is(ctx.Err(), context.Canceled) && time.Since(n.shipErrAt) >= shipErrEvery {
		n.shipErrAt = time.Now()
		n.log().Warn("sessions, audit and history not sent to the peer, will retry", "err", err)
	}
}

// shipErrEvery bounds the pace of the shipState errors in the log.
const shipErrEvery = time.Minute

func (n *Node) shipLoop(ctx context.Context) {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Each its own time: a backlog of one does not hold the others.
			for _, ship := range []func(context.Context){
				func(ctx context.Context) { n.shipLeases(ctx) },
				func(ctx context.Context) { n.shipLeases6(ctx) },
				n.shipState,
			} {
				sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				ship(sctx)
				cancel()
			}
		}
	}
}

// fullExchange pulls all the leases of a peer that just came back. It fails
// unless they were received and applied: no new address meanwhile (see
// exchangePending). The rest is not needed for that: see stateExchange.
func (n *Node) fullExchange(ctx context.Context, p *peer) error {
	var unknown []string
	err := pull(ctx, n, p, "/cluster/v1/leases", func(ctx context.Context, ups []proto.LeaseUpdate) error {
		list := make([]dhcpsrv.Lease, 0, len(ups))
		for _, u := range ups {
			if l, ok := fromUpdate(u); ok {
				list = append(list, l)
			}
		}
		list, u := n.knownScopes(list)
		n.d.DHCP.ApplyRemote(ctx, list)
		unknown = append(unknown, u...)
		return nil
	})
	if err != nil {
		return fmt.Errorf("baux : %w", err)
	}
	unknown6, err := n.pullLeases6(ctx, p)
	if err != nil {
		return fmt.Errorf("baux IPv6 : %w", err)
	}
	if unknown = uniq(append(unknown, unknown6...)); len(unknown) > 0 {
		// Not done until the configuration (new scope) is applied here.
		return fmt.Errorf("%w : %v", errUnknownScopes, unknown)
	}
	return nil
}

// stateExchange pulls the sessions, the login guards, the audit log, the
// history... of a peer that just came back.
func (n *Node) stateExchange(ctx context.Context, p *peer) error {
	apply, err := n.d.Repl.FullStateMerger(ctx)
	if err != nil {
		return err
	}
	return pull(ctx, n, p, "/cluster/v1/state", apply)
}

// ---- planned switchover ----

// hWitness tells the primary whether the witness answers this node (see
// reachesWitness).
func (n *Node) hWitness(r *http.Request) (any, int) {
	if n.witnessM != "container" {
		return proto.WitnessCheck{Error: "aucun témoin réglé"}, http.StatusOK
	}
	ctx, cancel := context.WithTimeout(r.Context(), n.interval())
	defer cancel()
	if _, err := n.doWith(ctx, n.wclient, maxWitness, http.MethodGet, n.d.Config.Witness+"/witness/v1/state", nil, nil); err != nil {
		return proto.WitnessCheck{Error: err.Error()}, http.StatusOK
	}
	return proto.WitnessCheck{OK: true}, http.StatusOK
}

func (n *Node) hHandoff(r *http.Request) (any, int) {
	var h proto.Handoff
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&h); err != nil {
		return map[string]string{"error": "bad request"}, http.StatusBadRequest
	}
	if !callerIs(r, h.FromID) {
		return errIdentity, http.StatusForbidden
	}
	lastEpoch, seq := n.durable(r.Context())
	if seq != h.Seq {
		return map[string]string{"error": "pas à jour"}, http.StatusConflict
	}
	n.promoteMu.Lock()
	defer n.promoteMu.Unlock()
	n.mu.Lock()
	already := n.role == proto.RolePrimary && n.epoch >= h.Epoch
	n.mu.Unlock()
	if already { // the election just made this node primary
		return map[string]bool{"ok": true}, http.StatusOK
	}
	if n.witnessM == "container" {
		// The witness must have given us the role (lease transferred by the
		// old primary, epoch h.Epoch): renewing it proves it. Otherwise the
		// message is refused and the normal election decides.
		sent, ms := time.Now(), int64(n.Settings().LeaseMs)
		resp, err := n.witnessCall(r.Context(), "renew", proto.LeaseRequest{NodeID: n.d.NodeID, Name: n.d.Config.NodeName,
			Epoch: h.Epoch, Seq: seq, LastEpoch: &lastEpoch, LeaseMs: ms})
		if err != nil {
			return map[string]string{"error": "le témoin ne confirme pas le rôle : " + err.Error()}, http.StatusServiceUnavailable
		}
		if !resp.Granted || resp.Epoch != h.Epoch {
			return map[string]string{"error": "le témoin n'a pas donné le rôle à ce nœud : " + resp.Reason}, http.StatusConflict
		}
		n.mu.Lock()
		n.leaseGranted(sent, ms)
		n.mu.Unlock()
	} else if msg := n.staleHandoff(r.Context(), h); msg != "" {
		return map[string]string{"error": msg}, http.StatusConflict
	}
	if err := n.becomePrimary(context.WithoutCancel(r.Context()), h.Epoch, "retour du primaire d'origine"); err != nil {
		return map[string]string{"error": err.Error()}, http.StatusInternalServerError
	}
	return map[string]bool{"ok": true}, http.StatusOK
}

// staleHandoff tells why the role given by h is refused, "" if it is not.
// Without a witness that keeps the roles, a message sent before a cut and
// delivered after it would make a second primary: the sender took the role
// again meanwhile.
func (n *Node) staleHandoff(ctx context.Context, h proto.Handoff) string {
	known, err := n.d.Repl.MaxEpoch(ctx)
	if err != nil {
		return "base de données indisponible"
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if h.Epoch <= max(known, n.epoch) {
		return "rebascule dépassée : un nœud a pris le rôle depuis"
	}
	if p := n.livePrimary(); p != nil && p.status.NodeID != h.FromID {
		return "un autre nœud est primaire"
	}
	for _, p := range n.peers {
		if p.status.NodeID == h.FromID && p.alive(n.deadAfter()) {
			return ""
		}
	}
	return "rebascule dépassée : le nœud qui donne le rôle ne répondait plus"
}

// dekFingerprint identifies a data key without revealing it.
func dekFingerprint(key []byte) string {
	h := sha256.Sum256(append([]byte("leazone-dek-id:"), key...))
	return hex.EncodeToString(h[:8])
}
