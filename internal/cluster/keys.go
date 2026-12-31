package cluster

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/secrets"
)

// Change of the cluster key while the cluster runs.
//
// The primary leads it, one step at a time, each confirmed by every member
// before the next one:
//
//	1. prepare: the other node, then the witness, accept the new key too;
//	2. switch:  the primary, then the other node, show the new key;
//	3. commit:  the witness, the other node, then the primary refuse the old one.
//
// So two members always have a key in common, wherever it stops: a node that
// restarts goes on from what it saved, and the change goes on when everyone is
// back. If the role moves, the new primary leads the rest: it knows the new key
// or, if it was not told, nobody shows it yet, and it has the other node forget
// it. Going back is only possible before the switch.
//
// It is also how a cluster leaves the Ed25519 authorities of the keys made up to
// 1.13.1 for P-384 ones (pki.IsP384): every new key has them. A member that does
// not know them must be updated first.

// keyTimeout bounds a step on another member. A node derives the new key first,
// about a second on a small host.
const keyTimeout = 15 * time.Second

// side is what a node derives from one cluster key.
type side struct {
	key, id     string
	ca, wca     *pki.CA
	cert, wcert tls.Certificate // "node:<id>", from the node CA and the witness CA
	kek         []byte          // wraps the data key in snapshots
	install     string          // key of the witness
	witnessID   string          // pki.WitnessCluster of install
}

func newSide(nodeID, key string) (*side, error) {
	keys, err := pki.DeriveKeys(key)
	if err != nil {
		return nil, err
	}
	s := &side{key: key, id: keys.ID(), kek: keys.KEK()}
	if s.ca, err = keys.NodeCA(); err != nil {
		return nil, err
	}
	if s.cert, err = s.ca.Issue(pki.NodePrefix + nodeID); err != nil {
		return nil, err
	}
	if s.wca, err = keys.WitnessCA(); err != nil {
		return nil, err
	}
	if s.wcert, err = s.wca.Issue(pki.NodePrefix + nodeID); err != nil {
		return nil, err
	}
	if s.install, err = keys.WitnessInstallKey(); err != nil {
		return nil, err
	}
	s.witnessID, err = pki.WitnessCluster(s.install)
	return s, err
}

// keyring is the keys of a node and what is built from them. It never changes:
// a step of a change makes a new one.
type keyring struct {
	active    *side             // the key this node shows
	other     *side             // accepted too, nil without a change
	change    *config.KeyChange // nil without a change
	changedAt time.Time

	trust          *pki.CA // accepts the certificates of the nodes
	server         *tls.Config
	nodes, witness *http.Transport
}

func newKeyring(nodeID, key string, change *config.KeyChange, changedAt time.Time) (*keyring, error) {
	k := &keyring{change: change, changedAt: changedAt}
	var err error
	if k.active, err = newSide(nodeID, key); err != nil {
		return nil, err
	}
	k.trust = pki.Trust(k.active.ca)
	wtrust := pki.Trust(k.active.wca)
	if change != nil {
		if k.other, err = newSide(nodeID, change.Other); err != nil {
			return nil, err
		}
		k.trust, wtrust = pki.Trust(k.active.ca, k.other.ca), pki.Trust(k.active.wca, k.other.wca)
	}
	k.server = k.trust.ServerConfig(k.active.cert, pki.AnyNode)
	k.nodes = &http.Transport{DialTLSContext: k.trust.Dialer(k.active.cert, pki.AnyNode), Proxy: nil,
		MaxIdleConnsPerHost: 4, IdleConnTimeout: 60 * time.Second}
	wtls := wtrust.ClientConfig(k.active.cert, pki.OnlyWitness)
	wtls.Certificates = append(wtls.Certificates, k.active.wcert)
	k.witness = &http.Transport{TLSClientConfig: wtls, Proxy: nil, DisableCompression: true,
		MaxIdleConnsPerHost: 2, IdleConnTimeout: 60 * time.Second}
	return k, nil
}

func (k *keyring) phase() string {
	if k.change == nil {
		return ""
	}
	return k.change.Phase
}

// next is the new key of the change in progress (nil: none).
func (k *keyring) next() *side {
	switch k.phase() {
	case proto.KeyPrepared:
		return k.other
	case proto.KeySwitched:
		return k.active
	}
	return nil
}

// unwrap reads the data key of a snapshot: the primary wraps it with the key it
// shows, which may not be the one of this node.
func (k *keyring) unwrap(sealed string) ([]byte, error) {
	var err error
	for _, s := range []*side{k.active, k.other} {
		if s == nil {
			continue
		}
		box, _ := secrets.NewBox(s.kek)
		var dek []byte
		if dek, err = box.Open(sealed, "cluster-dek"); err == nil {
			return dek, nil
		}
	}
	return nil, err
}

// keyTransport sends each request with the keys in use at that time.
type keyTransport func() *http.Transport

func (t keyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return t().RoundTrip(r) }

// currentKey refuses the requests of a connection opened with a key that is no
// longer accepted.
func (n *Node) currentKey(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !n.keys.Load().trust.Accepts(r, pki.AnyNode) {
			w.Header().Set("Connection", "close")
			http.Error(w, "certificat d'une ancienne clé de cluster", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (n *Node) keyStatus() *proto.KeyStatus {
	k := n.keys.Load()
	st := &proto.KeyStatus{Active: k.active.id, Phase: k.phase(), Fixed: n.d.SaveKeys == nil, P384: true}
	if k.other != nil {
		st.Other = k.other.id
	}
	return st
}

// setKeys saves the keys, for good even if the power is cut, then uses them
// (n.keyMu held). The others count on what this node confirms.
func (n *Node) setKeys(ctx context.Context, key string, change *config.KeyChange, changedAt time.Time) error {
	if n.d.SaveKeys == nil {
		return errKeyFixed
	}
	k, err := newKeyring(n.d.NodeID, key, change, changedAt)
	if err != nil {
		return err
	}
	if err := n.d.SaveKeys(ctx, key, change, changedAt); err != nil {
		return err
	}
	if err := n.syncDB(); err != nil {
		return err
	}
	old := n.keys.Swap(k)
	old.nodes.CloseIdleConnections()
	old.witness.CloseIdleConnections()
	return nil
}

var (
	errKeyFixed = errors.New("la clé de cluster de ce nœud est réglée par l'environnement (LEAZONE_CLUSTER_KEY_FILE) : " +
		"elle se change à la main (voir le README, « Changer la clé du cluster »)")
	errKeyNoChange = errors.New("aucun changement de clé en cours")
	errPeerOld     = errors.New("l'autre nœud doit d'abord être mis à jour")
	errWitnessOld  = errors.New("le témoin doit d'abord être mis à jour")
)

// step applies one step to the keys of this node. Asked again, it does nothing.
func (n *Node) step(ctx context.Context, r proto.KeyRequest) error {
	n.keyMu.Lock()
	defer n.keyMu.Unlock()
	k := n.keys.Load()
	if r.Op == proto.KeyOpAbort {
		switch {
		case k.phase() == "" && k.active.id == r.Keep:
			return nil
		case k.phase() == proto.KeyPrepared && k.active.id == r.Keep:
			return n.setKeys(ctx, k.active.key, nil, k.changedAt)
		}
		return errors.New("ce nœud utilise déjà la nouvelle clé : le changement ne peut plus être annulé")
	}
	to, err := pki.DeriveKeys(r.Key)
	if err != nil {
		return err
	}
	shown, prepared := k.active.id == to.ID(), k.phase() == proto.KeyPrepared && k.other.id == to.ID()
	switch r.Op {
	case proto.KeyOpPrepare:
		if shown || prepared {
			return nil
		}
		if k.phase() == proto.KeySwitched {
			return errors.New("un autre changement de clé n'est pas terminé sur ce nœud")
		}
		return n.setKeys(ctx, k.active.key, &config.KeyChange{Other: r.Key, Phase: proto.KeyPrepared, StartedAt: time.Now(),
			WithoutWitness: r.WithoutWitness}, k.changedAt)
	case proto.KeyOpSwitch:
		if shown {
			return nil
		}
		if !prepared {
			return errors.New("ce nœud n'a pas reçu la nouvelle clé")
		}
		c := *k.change
		c.Other, c.Phase = k.active.key, proto.KeySwitched
		c.WithoutWitness = c.WithoutWitness || r.WithoutWitness
		return n.setKeys(ctx, r.Key, &c, k.changedAt)
	case proto.KeyOpCommit:
		if !shown {
			return errors.New("ce nœud n'utilise pas encore la nouvelle clé")
		}
		if k.phase() == "" {
			return nil
		}
		return n.setKeys(ctx, r.Key, nil, time.Now())
	}
	return errors.New("étape inconnue")
}

// hKey is a step asked by the primary.
func (n *Node) hKey(r *http.Request) (any, int) {
	var req proto.KeyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		return map[string]string{"error": "bad request"}, http.StatusBadRequest
	}
	if !callerIs(r, req.NodeID) {
		return errIdentity, http.StatusForbidden
	}
	n.mu.Lock()
	stale := req.Epoch < n.epoch || n.role == proto.RolePrimary
	n.mu.Unlock()
	if stale {
		return proto.KeyAnswer{Error: "le nœud qui le demande n'est plus le primaire"}, http.StatusOK
	}
	ctx, before := context.WithoutCancel(r.Context()), n.keys.Load().phase()
	if err := n.step(ctx, req); err != nil {
		return proto.KeyAnswer{Error: err.Error()}, http.StatusOK
	}
	if req.Op == proto.KeyOpAbort && before != "" && n.d.Audit != nil {
		// Asked for here before the role moved, it did not happen: said.
		n.d.Audit(ctx, "cluster.key.dropped", "cluster", nil)
	}
	n.log().Warn("cluster key change", "step", req.Op)
	return proto.KeyAnswer{OK: true}, http.StatusOK
}

// KeyChangeError explains why the key cannot be changed now.
type KeyChangeError struct{ Msg string }

func (e KeyChangeError) Error() string { return e.Msg }

// ChangeKey starts a change of the cluster key, or goes on with the one in
// progress without a member that no longer answers.
func (n *Node) ChangeKey(ctx context.Context, withoutPeer, withoutWitness bool) error {
	if n.d.SaveKeys == nil {
		return errKeyFixed
	}
	if err := n.Writable(); err != nil {
		return err
	}
	withoutWitness = withoutWitness && n.witnessM == "container"
	n.keyMu.Lock()
	defer n.keyMu.Unlock()
	k := n.keys.Load()
	if k.change != nil {
		withoutPeer, withoutWitness = withoutPeer || k.change.WithoutPeer, withoutWitness || k.change.WithoutWitness
	}
	if err := n.keyMembers(withoutPeer, withoutWitness); err != nil {
		return err
	}
	key := pki.GenerateClusterKey()
	c := config.KeyChange{Other: key, Phase: proto.KeyPrepared, StartedAt: time.Now()}
	if k.change != nil {
		c = *k.change
		// The node left out may have received the key that was prepared: another
		// one takes its place while that is still possible.
		if c.Phase == proto.KeyPrepared && withoutPeer && !c.WithoutPeer {
			c.Other = key
		}
	}
	c.WithoutPeer, c.WithoutWitness = withoutPeer, withoutWitness
	if err := n.setKeys(ctx, k.active.key, &c, k.changedAt); err != nil {
		return err
	}
	n.wakeKeys()
	return nil
}

// keyMembers checks that the members that take part can.
func (n *Node) keyMembers(withoutPeer, withoutWitness bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if withoutPeer && withoutWitness {
		// This primary would keep its role with neither of them.
		return KeyChangeError{"l'autre nœud et le témoin ne peuvent pas être laissés de côté en même temps : ce nœud perdrait son rôle de primaire. " +
			"Remettez d'abord le témoin en service"}
	}
	for _, p := range n.peers {
		alive := p.alive(n.deadAfter())
		switch {
		case withoutPeer && alive:
			return KeyChangeError{"l'autre nœud répond encore : arrêtez-le, ou coupez-le du réseau, avant de changer la clé sans lui"}
		case withoutPeer:
		case !alive || !p.compat.config:
			return KeyChangeError{"l'autre nœud ne répond pas, ou n'est pas dans la même version"}
		case p.status.Key == nil || !p.status.Key.P384:
			return KeyChangeError{errPeerOld.Error()}
		case p.status.Key.Fixed:
			return KeyChangeError{"la clé de l'autre nœud est réglée par son environnement (LEAZONE_CLUSTER_KEY_FILE) : " +
				"elle se change à la main (voir le README, « Changer la clé du cluster »)"}
		}
	}
	if n.witnessM != "container" || withoutWitness {
		return nil
	}
	w := n.witness
	switch {
	case !w.reachable || w.protected == nil:
		return KeyChangeError{"le témoin ne répond pas"}
	case w.key == "" || !w.p384:
		return KeyChangeError{errWitnessOld.Error()}
	case !*w.protected:
		return KeyChangeError{"la clé de ce témoin a l'ancien format : refaites d'abord les commandes du témoin (README, « Clé du témoin »)"}
	}
	return nil
}

// CancelKeyChange gives up the change in progress. Only before the switch: a
// node may show the new key after it.
func (n *Node) CancelKeyChange(ctx context.Context) error {
	if err := n.Writable(); err != nil {
		return err
	}
	n.keyMu.Lock()
	defer n.keyMu.Unlock()
	k := n.keys.Load()
	if k.change == nil {
		return errKeyNoChange
	}
	if k.phase() != proto.KeyPrepared {
		return KeyChangeError{"la nouvelle clé est déjà en service : le changement ne peut plus être annulé, seulement terminé"}
	}
	n.mu.Lock()
	known := true
	for _, p := range n.peers {
		// It may have led the change, and show the new key by now.
		if !k.change.WithoutPeer && (!p.alive(n.deadAfter()) || p.status.Key == nil || p.status.Key.Active != k.active.id) {
			known = false
		}
	}
	n.mu.Unlock()
	if !known {
		return KeyChangeError{"l'autre nœud doit répondre pour annuler : il utilise peut-être déjà la nouvelle clé"}
	}
	// The others forget the new key in the next round (see tidyKeys).
	if err := n.setKeys(ctx, k.active.key, nil, k.changedAt); err != nil {
		return err
	}
	n.wakeKeys()
	return nil
}

func (n *Node) wakeKeys() {
	select {
	case n.keyWake <- struct{}{}:
	default:
	}
}

func (n *Node) keyLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.keyWake:
		case <-time.After(n.interval()):
		}
		msg := ""
		if err := n.keyRound(ctx); err != nil {
			msg = err.Error()
		}
		n.mu.Lock()
		same := n.keyWait == msg
		n.keyWait = msg
		n.mu.Unlock()
		if msg != "" && !same {
			n.log().Warn("cluster key change waiting", "for", msg)
		}
	}
}

// keyRound takes the change as far as it can go now. It returns what it waits
// for. Everything can be done again, after an error or by another primary.
func (n *Node) keyRound(ctx context.Context) error {
	if n.d.SaveKeys == nil || n.Writable() != nil {
		return nil
	}
	k := n.keys.Load()
	if k.change == nil {
		return n.tidyKeys(ctx, k)
	}
	to, c := k.next(), k.change
	if c.Phase == proto.KeyPrepared {
		if err := n.askPeers(ctx, k, proto.KeyOpPrepare, to); err != nil {
			return err
		}
		if err := n.askWitness(ctx, k, proto.KeyOpPrepare, to); err != nil {
			return err
		}
		// Unless it was cancelled, or given another key, meanwhile.
		if !n.IsPrimary() || n.keys.Load() != k {
			return nil
		}
		if err := n.lead(ctx, k, proto.KeyOpSwitch, to); err != nil {
			return err
		}
		k = n.keys.Load()
	}
	if err := n.askPeers(ctx, k, proto.KeyOpSwitch, to); err != nil {
		return err
	}
	if err := n.askWitness(ctx, k, proto.KeyOpCommit, to); err != nil {
		return err
	}
	if err := n.askPeers(ctx, k, proto.KeyOpCommit, to); err != nil {
		return err
	}
	if !n.IsPrimary() {
		return nil
	}
	if err := n.lead(ctx, k, proto.KeyOpCommit, to); err != nil {
		return err
	}
	n.log().Warn("the cluster key was changed")
	if n.d.Audit != nil {
		n.d.Audit(ctx, "cluster.key.changed", "cluster", map[string]any{"withoutPeer": k.change.WithoutPeer, "withoutWitness": k.change.WithoutWitness})
	}
	return nil
}

// lead takes a step on this node, if its keys are still those of k.
func (n *Node) lead(ctx context.Context, k *keyring, op string, to *side) error {
	if n.keys.Load() != k {
		return errors.New("le changement de clé vient d'être modifié")
	}
	return n.step(ctx, proto.KeyRequest{Op: op, Key: to.key})
}

// tidyKeys: this primary has a single key. The other members are brought to it
// when they still have two, after a change that was cancelled or that the
// former primary could not end.
func (n *Node) tidyKeys(ctx context.Context, k *keyring) error {
	type todo struct {
		addr, op string
	}
	var peers []todo
	n.mu.Lock()
	for _, p := range n.peers {
		st := p.status.Key
		if st == nil || !p.alive(n.deadAfter()) || !p.compat.ok || st.Active != k.active.id {
			continue
		}
		switch st.Phase {
		case proto.KeyPrepared:
			peers = append(peers, todo{p.addr, proto.KeyOpAbort})
		case proto.KeySwitched:
			peers = append(peers, todo{p.addr, proto.KeyOpCommit})
		}
	}
	w := n.witness
	n.mu.Unlock()
	for _, p := range peers {
		if err := n.askPeer(ctx, p.addr, p.op, k.active, false); err != nil {
			return err
		}
		if p.op == proto.KeyOpCommit && n.d.Audit != nil {
			// The former primary, which would have written it, stopped just before.
			n.d.Audit(ctx, "cluster.key.changed", "cluster", nil)
		}
	}
	if n.witnessM != "container" || !w.reachable || w.nextKey == "" {
		return nil
	}
	op := proto.KeyOpAbort
	if w.nextKey == k.active.witnessID {
		op = proto.KeyOpCommit
	}
	return n.askWitness(ctx, k, op, k.active)
}

func (n *Node) askPeers(ctx context.Context, k *keyring, op string, to *side) error {
	if k.change != nil && k.change.WithoutPeer {
		return nil
	}
	n.mu.Lock()
	var addrs []string
	for a, p := range n.peers {
		// Put back to an older version since the change was asked: it would
		// accept the key, then derive other authorities from it.
		if op == proto.KeyOpPrepare && pki.IsP384(to.key) && p.alive(n.deadAfter()) && (p.status.Key == nil || !p.status.Key.P384) {
			n.mu.Unlock()
			return errPeerOld
		}
		addrs = append(addrs, a)
	}
	n.mu.Unlock()
	for _, a := range addrs {
		if err := n.askPeer(ctx, a, op, to, k.change != nil && k.change.WithoutWitness); err != nil {
			return err
		}
	}
	return nil
}

// keyRequest is a step for another member: key is the new key, in the form it
// takes there.
func (n *Node) keyRequest(op, key, keep string) proto.KeyRequest {
	n.mu.Lock()
	defer n.mu.Unlock()
	r := proto.KeyRequest{NodeID: n.d.NodeID, Epoch: n.epoch, Op: op, Key: key}
	if op == proto.KeyOpAbort {
		r.Key, r.Keep = "", keep
	}
	return r
}

func (n *Node) askPeer(ctx context.Context, addr, op string, to *side, withoutWitness bool) error {
	r := n.keyRequest(op, to.key, to.id)
	r.WithoutWitness = withoutWitness
	cctx, cancel := context.WithTimeout(ctx, keyTimeout)
	defer cancel()
	var a proto.KeyAnswer
	if _, err := n.doLong(cctx, http.MethodPost, addr+"/cluster/v1/key", r, &a); err != nil {
		return fmt.Errorf("l'autre nœud ne répond pas : %w", err)
	}
	if !a.OK {
		return errors.New("l'autre nœud refuse : " + clip(a.Error))
	}
	return nil
}

func (n *Node) askWitness(ctx context.Context, k *keyring, op string, to *side) error {
	if n.witnessM != "container" || k.change != nil && k.change.WithoutWitness {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, keyTimeout)
	defer cancel()
	var a proto.KeyAnswer
	if _, err := n.doWith(cctx, n.wclient, maxWitness, http.MethodPost, n.d.Config.Witness+"/witness/v1/key",
		n.keyRequest(op, to.install, to.witnessID), &a); err != nil {
		return fmt.Errorf("le témoin ne répond pas : %w", err)
	}
	if !a.OK {
		return errors.New("le témoin refuse : " + clip(a.Error))
	}
	return nil
}

// KeyView is the cluster key as shown on the Cluster page: never the key.
type KeyView struct {
	// Fixed: set by the environment, it cannot be changed from the page.
	Fixed bool `json:"fixed"`
	// Phase: "", "prepared" (can be cancelled) or "switched".
	Phase          string     `json:"phase"`
	StartedAt      *time.Time `json:"startedAt"`
	WithoutPeer    bool       `json:"withoutPeer"`
	WithoutWitness bool       `json:"withoutWitness"`
	// Waiting tells what holds the change back ("": nothing).
	Waiting   string     `json:"waiting"`
	ChangedAt *time.Time `json:"changedAt"`
	// WitnessFileOld: the file of the witness still has a replaced key.
	WitnessFileOld bool `json:"witnessFileOld"`
	// P384: the certificates made with the key in use are P-384. If not, a
	// change of the key brings the cluster to them.
	P384 bool `json:"p384"`
}

// keyView is called with n.mu held.
func (n *Node) keyView() KeyView {
	k := n.keys.Load()
	v := KeyView{Fixed: n.d.SaveKeys == nil, Phase: k.phase(), Waiting: n.keyWait, ChangedAt: tp(k.changedAt),
		WitnessFileOld: n.witnessM == "container" && n.witness.keyFileOld, P384: pki.IsP384(k.active.key)}
	if c := k.change; c != nil {
		v.StartedAt, v.WithoutPeer, v.WithoutWitness = tp(c.StartedAt), c.WithoutPeer, c.WithoutWitness
	}
	return v
}
