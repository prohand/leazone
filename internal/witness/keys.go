package witness

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
)

// The nodes change the cluster key without anyone going to the machine of the
// witness: the primary gives it its new key, kept in the data directory. The
// file it was installed with then has a key that is no longer valid.

// maxReplaced bounds the keys remembered as replaced. A node asks for each
// change, but nothing says that it is reasonable.
const maxReplaced = 64

// storedKeys is what the witness keeps about its keys (witness-key.json).
type storedKeys struct {
	// Key is the key in use.
	Key string `json:"key"`
	// Next is accepted too: the key is changing.
	Next string `json:"next,omitempty"`
	// Replaced lists the clusters (pki.WitnessCluster) of the keys that Key
	// replaces, the last one at the end.
	Replaced []string `json:"replaced,omitempty"`
}

// keyring is the keys in use.
type keyring struct {
	storedKeys
	id, nextID string // pki.WitnessCluster of Key and Next
	clients    *pki.CA
	tls        *tls.Config
	protected  bool
}

func newKeyring(st storedKeys) (*keyring, error) {
	k := &keyring{storedKeys: st}
	var err error
	if k.id, err = pki.WitnessCluster(st.Key); err != nil {
		return nil, err
	}
	if k.clients, k.protected, err = pki.WitnessClients(st.Key); err != nil {
		return nil, err
	}
	if st.Next != "" {
		if k.nextID, err = pki.WitnessCluster(st.Next); err != nil {
			return nil, err
		}
		next, _, err := pki.WitnessClients(st.Next)
		if err != nil {
			return nil, err
		}
		k.clients = pki.Trust(k.clients, next)
	}
	// The key in use until the end: every node has it, whatever its phase.
	k.tls, err = pki.WitnessServerFor(st.Key, k.clients)
	return k, err
}

func (w *Witness) keysPath() string { return filepath.Join(filepath.Dir(w.path), "witness-key.json") }

// loadKeys picks the keys to use: the ones received from the nodes, if they
// follow the one of the file. Any other key in the file was put there on
// purpose, and wins.
func (w *Witness) loadKeys(fileKey string) (*keyring, error) {
	id, err := pki.WitnessCluster(fileKey)
	if err != nil {
		return nil, err
	}
	w.fileID = id
	var st storedKeys
	b, err := os.ReadFile(w.keysPath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			return nil, errors.New(w.keysPath() + " illisible : " + err.Error())
		}
	}
	if stored, _ := pki.WitnessCluster(st.Key); id == stored || slices.Contains(st.Replaced, id) {
		// The stored one, also when it is the one of the file, which may be in
		// the old format (see pki.WitnessInstallKey).
		return newKeyring(st)
	}
	return newKeyring(storedKeys{Key: fileKey})
}

// replaced adds the key that was in use to the list. The one of the file always
// stays in it: without it, the witness would go back to that key at its next
// start.
func replaced(list []string, last, file string) []string {
	list = slices.DeleteFunc(slices.Clone(list), func(id string) bool { return id == last || id == file })
	if len(list) > maxReplaced-2 {
		list = list[len(list)-maxReplaced+2:]
	}
	if last != file {
		list = append(list, last)
	}
	return append(list, file)
}

// setKeys saves the keys, then uses them (w.mu held).
func (w *Witness) setKeys(st storedKeys) error {
	k, err := newKeyring(st)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(st)
	if err := writeFile(w.keysPath(), b); err != nil {
		return err
	}
	w.keys.Store(k)
	w.cluster = k.id
	return nil
}

// ChangeKey is a step of a change of the cluster key, asked by the primary.
func (w *Witness) ChangeKey(r proto.KeyRequest) proto.KeyAnswer {
	w.mu.Lock()
	defer w.mu.Unlock()
	refuse := func(msg string) proto.KeyAnswer { return proto.KeyAnswer{Error: msg} }
	k := w.keys.Load()
	if k == nil || !k.protected {
		// Anyone with a copy of its key could give it another one.
		return refuse("la clé de ce témoin a l'ancien format : refaites d'abord les commandes du témoin (README, « Clé du témoin »)")
	}
	if r.NodeID != w.st.PrimaryID || r.Epoch != w.st.Epoch {
		return refuse("ce nœud n'est plus le primaire")
	}
	var id string
	if r.Key != "" {
		_, protected, err := pki.WitnessClients(r.Key)
		if err != nil {
			return refuse(err.Error())
		}
		if !protected {
			return refuse("clé témoin incomplète")
		}
		id, _ = pki.WitnessCluster(r.Key)
	}
	st := k.storedKeys
	switch r.Op {
	case proto.KeyOpPrepare:
		if id == "" {
			return refuse("clé témoin manquante")
		}
		if id == k.id || id == k.nextID {
			return proto.KeyAnswer{OK: true}
		}
		st.Next = r.Key
	case proto.KeyOpCommit:
		if id != "" && id == k.id {
			return proto.KeyAnswer{OK: true}
		}
		if id == "" || id != k.nextID {
			return refuse("ce n'est pas la clé préparée")
		}
		st.Key, st.Next = st.Next, ""
	case proto.KeyOpAbort:
		if k.nextID == "" {
			return proto.KeyAnswer{OK: true}
		}
		if r.Keep != k.id {
			return refuse("ce n'est pas la clé en service")
		}
		st.Next = ""
	default:
		return refuse("étape inconnue")
	}
	if r.Op == proto.KeyOpCommit {
		st.Replaced = replaced(st.Replaced, k.id, w.fileID)
	}
	if err := w.setKeys(st); err != nil {
		return refuse("témoin : écriture impossible : " + err.Error())
	}
	w.log.Warn("cluster key change", "step", r.Op, "node", r.NodeID)
	return proto.KeyAnswer{OK: true}
}

// current refuses the requests of a connection opened with a key that is no
// longer valid.
func (w *Witness) current(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if k := w.keys.Load(); k != nil && !k.clients.Accepts(r, pki.AnyNode) {
			rw.Header().Set("Connection", "close")
			http.Error(rw, "certificat d'une ancienne clé de cluster", http.StatusForbidden)
			return
		}
		h.ServeHTTP(rw, r)
	})
}
