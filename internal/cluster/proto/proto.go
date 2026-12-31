// Package proto holds the messages exchanged between nodes and the witness.
package proto

import "time"

// Role of a node.
type Role string

// Roles and states shown in the UI.
const (
	RoleStandalone   Role = "standalone"   // no cluster configured
	RoleJoining      Role = "joining"      // starting, looking for the primary
	RoleSecondary    Role = "secondary"    // follows the primary
	RolePrimary      Role = "primary"      // source of truth
	RoleIsolated     Role = "isolated"     // lost the primary and cannot promote (no witness)
	RoleIncompatible Role = "incompatible" // versions too different to sync
)

// NodeStatus is sent in every heartbeat.
type NodeStatus struct {
	NodeID        string    `json:"nodeId"`
	Name          string    `json:"name"`
	Addr          string    `json:"addr"`
	PublicURL     string    `json:"publicUrl"`
	Role          Role      `json:"role"`
	Preferred     string    `json:"preferredRole"`
	Epoch         uint64    `json:"epoch"`
	Seq           uint64    `json:"seq"`
	ConfigHash    string    `json:"configHash"`
	Version       string    `json:"version"`
	Protocol      string    `json:"protocol"`
	Schema        int       `json:"schema"`
	VLANs         []string  `json:"vlans"` // "20@eno1.20=192.168.20.0/24"
	PrimaryID     string    `json:"primaryId"`
	PartnerDown   bool      `json:"partnerDown"`
	Time          time.Time `json:"time"`
	StartedAt     time.Time `json:"startedAt"`
	LastAppliedAt time.Time `json:"lastAppliedAt"`
	// UpNs: time since StartedAt when this was written, from a clock that never
	// goes back: the order of the messages of a node. 0 before 1.9.4.
	UpNs int64 `json:"upNs,omitempty"`
	// Key tells which cluster key the node uses. nil before 1.11.0: such a
	// node cannot take part in a change of the key.
	Key *KeyStatus `json:"key,omitempty"`
}

// Phases of a change of the cluster key on a node. In both, the node accepts
// the two keys. A node goes to the next phase only when every other member is
// known to be in the previous one, so two members always have a key in common.
const (
	KeyPrepared = "prepared" // shows the old key, has the new one
	KeySwitched = "switched" // shows the new key, still accepts the old one
)

// KeyStatus is the cluster key of a node, by the ID of the keys (pki.Keys.ID).
type KeyStatus struct {
	Active string `json:"active"`          // the one it shows
	Other  string `json:"other,omitempty"` // accepted too, while the key changes
	Phase  string `json:"phase,omitempty"` // "", KeyPrepared or KeySwitched
	// Fixed: the key is given by the environment, the node cannot change it.
	Fixed bool `json:"fixed,omitempty"`
	// P384: the node can take a key whose authorities are P-384 (pki.IsP384).
	// An older one would derive others from it and be cut off.
	P384 bool `json:"p384,omitempty"`
}

// Steps of a change of the cluster key, asked by the primary to the other node
// and to the witness (which only knows prepare, commit and abort). Each can be
// asked again.
const (
	KeyOpPrepare = "prepare" // accept Key too
	KeyOpSwitch  = "switch"  // show it
	KeyOpCommit  = "commit"  // accept no other
	KeyOpAbort   = "abort"   // forget it, keep the one in use
)

// KeyRequest is a step of a change of the cluster key.
type KeyRequest struct {
	NodeID string `json:"nodeId"`
	Epoch  uint64 `json:"epoch"`
	Op     string `json:"op"`
	// Key is the new key (abort: ""). A node gets the cluster key, the witness
	// only its own (pki.Keys.WitnessInstallKey).
	Key string `json:"key,omitempty"`
	// Keep is the ID of the key that stays (abort).
	Keep string `json:"keep,omitempty"`
	// WithoutWitness: the witness does not take part (see config.KeyChange).
	WithoutWitness bool `json:"withoutWitness,omitempty"`
}

// KeyAnswer is the answer to a KeyRequest.
type KeyAnswer struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// LeaseRequest asks the witness to renew or acquire the primary lease.
type LeaseRequest struct {
	NodeID  string `json:"nodeId"`
	Name    string `json:"name"`
	Epoch   uint64 `json:"epoch"`
	Seq     uint64 `json:"seq"`     // last config change the node has
	LeaseMs int64  `json:"leaseMs"` // requested lease duration
	// LastEpoch is the epoch of the node's last config change (Seq). With
	// Seq it orders histories: a node whose last change belongs to an older
	// epoch than the committed one misses changes even with a higher Seq.
	// Optional: nil from older nodes (the witness then only
	// compares Seq, as before).
	LastEpoch *uint64 `json:"lastEpoch,omitempty"`
	To        string  `json:"to"` // transfer: target node
	ToName    string  `json:"toName"`
	ToSeq     uint64  `json:"toSeq"`
}

// TopEpoch is the highest epoch of the request.
func (r LeaseRequest) TopEpoch() uint64 {
	if r.LastEpoch != nil {
		return max(r.Epoch, *r.LastEpoch)
	}
	return r.Epoch
}

// MaxPosition bounds an epoch or a seq: far above what a cluster reaches,
// and far below what SQLite can store.
const MaxPosition = 1 << 40

// PlausibleEpoch reports whether epoch can follow known, the highest one
// known: it grows by one at each election.
func PlausibleEpoch(epoch, known uint64) bool {
	return epoch <= MaxPosition && epoch <= known+1<<20
}

// LeaseResponse is the witness answer.
type LeaseResponse struct {
	Granted     bool   `json:"granted"`
	Epoch       uint64 `json:"epoch"`
	PrimaryID   string `json:"primaryId"`
	PrimaryName string `json:"primaryName"`
	Committed   uint64 `json:"committed"`
	// CommittedEpoch is the epoch of the committed change (0 if unknown).
	CommittedEpoch uint64 `json:"committedEpoch,omitempty"`
	Reason         string `json:"reason"`
	// Protected: the witness only serves nodes, not everyone who has its key
	// (see pki.WitnessServer). Version is "" up to 1.8.0.
	Protected bool   `json:"protected,omitempty"`
	Version   string `json:"version,omitempty"`
	// Key and NextKey name the key of the witness and the one it is asked to
	// take (pki.WitnessCluster). "" before 1.11.0.
	Key     string `json:"key,omitempty"`
	NextKey string `json:"nextKey,omitempty"`
	// KeyFileOld: the file of the witness still has a key that was replaced.
	KeyFileOld bool `json:"keyFileOld,omitempty"`
	// P384: as in KeyStatus.
	P384 bool `json:"p384,omitempty"`
}

// WitnessState is the public state of the witness.
type WitnessState struct {
	Epoch       uint64 `json:"epoch"`
	PrimaryID   string `json:"primaryId"`
	PrimaryName string `json:"primaryName"`
	Committed   uint64 `json:"committed"`
	// CommittedEpoch is the epoch of the committed change (0 if unknown).
	CommittedEpoch uint64    `json:"committedEpoch,omitempty"`
	LeaseActive    bool      `json:"leaseActive"`
	Version        string    `json:"version"`
	Time           time.Time `json:"time"`
}

// Change is one row change of a config table.
type Change struct {
	Seq   uint64 `json:"seq"`
	Epoch uint64 `json:"epoch"`
	Table string `json:"table"`
	PK    string `json:"pk"`
	Op    string `json:"op"`  // upsert | delete
	Row   string `json:"row"` // JSON object (upsert)
}

// ChangesResponse answers a follower's pull.
type ChangesResponse struct {
	Epoch    uint64   `json:"epoch"`
	Seq      uint64   `json:"seq"`
	Snapshot bool     `json:"snapshot"` // the follower must take a snapshot
	Reason   string   `json:"reason"`
	Changes  []Change `json:"changes"`
	Frozen   bool     `json:"frozen"`        // mixed versions: config is read-only
	DEK      string   `json:"dek,omitempty"` // fingerprint of the primary's data key
}

// Snapshot is the whole replicated configuration.
type Snapshot struct {
	Epoch  uint64                      `json:"epoch"`
	Seq    uint64                      `json:"seq"`
	Epochs []EpochStart                `json:"epochs"`
	DEK    string                      `json:"dek"` // data key wrapped with the cluster KEK
	Tables map[string][]map[string]any `json:"tables"`
	Hashes map[string]string           `json:"hashes"`
}

// EpochStart records when an epoch began.
type EpochStart struct {
	Epoch    uint64    `json:"epoch"`
	StartSeq uint64    `json:"startSeq"` // first seq written in this epoch
	NodeID   string    `json:"nodeId"`
	Name     string    `json:"name"`
	At       time.Time `json:"at"`
	Reason   string    `json:"reason"`
}

// StateRow is a replicated state row (sessions, usage counters, audit...).
type StateRow struct {
	Table string `json:"table"`
	Row   string `json:"row"`
	Op    string `json:"op"`
}

// LeaseUpdate is a replicated DHCP lease.
type LeaseUpdate struct {
	ScopeID   string    `json:"scopeId"`
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	ClientID  string    `json:"clientId"`
	Hostname  string    `json:"hostname"`
	State     string    `json:"state"`
	Starts    time.Time `json:"starts"`
	Ends      time.Time `json:"ends"`
	CircuitID string    `json:"circuitId"`
	RemoteID  string    `json:"remoteId"`
	GIAddr    string    `json:"giaddr"`
	DNSName   string    `json:"dnsName"`
	Owner     string    `json:"owner"`
	HLC       int64     `json:"hlc"`
	// NameFrom: see dhcpsrv.Lease. Unknown to the nodes before 1.9.4, which
	// check by themselves.
	NameFrom string `json:"nameFrom,omitempty"`
	// Named: whether this node gave the lease its DNS name. Unknown to the
	// nodes before 1.9.5, which send none.
	Named *bool `json:"named,omitempty"`
}

// LeaseUpdate6 is a replicated DHCPv6 lease.
type LeaseUpdate6 struct {
	ScopeID  string    `json:"scopeId"`
	IP       string    `json:"ip"`
	DUID     string    `json:"duid"`
	IAID     string    `json:"iaid"`
	MAC      string    `json:"mac"`
	Hostname string    `json:"hostname"`
	State    string    `json:"state"`
	Starts   time.Time `json:"starts"`
	Ends     time.Time `json:"ends"`
	Relay    string    `json:"relay"`
	Owner    string    `json:"owner"`
	HLC      int64     `json:"hlc"`
	Named    *bool     `json:"named,omitempty"` // as in LeaseUpdate
}

// WitnessCheck tells whether the witness answers a node.
type WitnessCheck struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Handoff asks a node to become primary (planned switchover).
type Handoff struct {
	FromID string `json:"fromId"`
	Epoch  uint64 `json:"epoch"`
	Seq    uint64 `json:"seq"`
}
