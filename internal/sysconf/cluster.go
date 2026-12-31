package sysconf

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/config"
)

// Cluster modes reported to the interface.
const (
	ModeNone = "none" // single node
	ModeUI   = "ui"   // high availability set from the interface
	ModeEnv  = "env"  // high availability set by environment variables
)

// joinPrefix starts a join code (it holds the cluster key: secret).
const joinPrefix = "lzj1-"

// ClusterView is the high availability setup of this node, without the key.
type ClusterView struct {
	NodeName      string `json:"nodeName"`
	Address       string `json:"address"`
	Peer          string `json:"peer"`
	Port          int    `json:"port"`
	Witness       string `json:"witness"`
	VIP           string `json:"vip"`
	VIPInterface  string `json:"vipInterface"`
	PreferredRole string `json:"preferredRole"`
}

// LocalAddress is an address of the host offered in the forms.
type LocalAddress struct {
	IP        string `json:"ip"`
	Interface string `json:"interface"`
	Prefix    string `json:"prefix"`
}

// ClusterInfo describes what the high availability page can do.
type ClusterInfo struct {
	Mode string `json:"mode"`
	// FixedBy names the environment variable or file that sets the
	// cluster (mode env).
	FixedBy   string         `json:"fixedBy,omitempty"`
	Settings  *ClusterView   `json:"settings,omitempty"`
	Addresses []LocalAddress `json:"addresses"`
	Hostname  string         `json:"hostname"`
	// NetAdmin: the container may manage a virtual IP.
	NetAdmin bool `json:"netAdmin"`
	// Pending: a cluster was created from the interface, it starts with
	// the next restart of this node.
	Pending bool `json:"pending"`
}

// ClusterRequest creates or changes the high availability of this node.
type ClusterRequest struct {
	NodeName string `json:"nodeName"`
	// Address: IP of this node; Peer: IP of the other node.
	Address string `json:"address"`
	Peer    string `json:"peer"`
	// Witness: "", "ping:IP[,IP2...]" or "https://IP:7443" (an IP alone means a
	// witness container on port 7443).
	Witness string `json:"witness"`
	// VIP: "" or an IP (the prefix length of its network is taken from
	// the interface), or IP/len.
	VIP           string `json:"vip"`
	PreferredRole string `json:"preferredRole"`
}

// Credentials are what the other node and the witness need.
type Credentials struct {
	// JoinCode is pasted on the second node (first start page).
	JoinCode string `json:"joinCode"`
	// WitnessKey is the only secret of the witness container.
	WitnessKey string `json:"witnessKey"`
	// Peer is the address of the other node.
	Peer string `json:"peer"`
}

// JoinResult tells what a node joined.
type JoinResult struct {
	Address string `json:"address"`
	Peer    string `json:"peer"`
}

type joinPayload struct {
	V       int    `json:"v"`
	Key     string `json:"k"`
	Primary string `json:"a"` // cluster address of the node that made the code
	Joiner  string `json:"p"` // cluster address of the node that joins
	Witness string `json:"w,omitempty"`
	VIP     string `json:"vip,omitempty"`
}

// Mode returns the cluster mode of this node.
func (m *Manager) Mode(ctx context.Context) (string, error) {
	if _, fixed := m.Cfg.Fixed[config.FixedCluster]; fixed {
		if m.Cfg.Clustered() {
			return ModeEnv, nil
		}
		return ModeNone, nil
	}
	n, err := m.Node(ctx)
	if err != nil {
		return "", err
	}
	if n.Cluster != nil {
		return ModeUI, nil
	}
	return ModeNone, nil
}

// ClusterInfo returns the state of the high availability page.
func (m *Manager) ClusterInfo(ctx context.Context) (ClusterInfo, error) {
	mode, err := m.Mode(ctx)
	if err != nil {
		return ClusterInfo{}, err
	}
	info := ClusterInfo{Mode: mode, Addresses: m.addresses()}
	info.Hostname, _ = os.Hostname()
	if m.HasCap != nil {
		info.NetAdmin = m.HasCap("NET_ADMIN")
	}
	if src, ok := m.Cfg.Fixed[config.FixedCluster]; ok {
		info.FixedBy = src
	}
	switch mode {
	case ModeEnv:
		v := m.viewFromConfig()
		info.Settings = &v
	case ModeUI:
		n, err := m.Node(ctx)
		if err != nil {
			return info, err
		}
		v := viewOf(n.Cluster)
		info.Settings = &v
		info.Pending = !m.Cfg.Clustered()
	}
	return info, nil
}

// viewOf describes a cluster saved from the interface.
func viewOf(c *Cluster) ClusterView {
	port := c.Port
	if port == 0 {
		port = DefaultClusterPort
	}
	return ClusterView{NodeName: c.NodeName, Address: c.Address, Peer: c.Peer, Port: port, Witness: c.Witness,
		VIP: c.VIP, VIPInterface: c.VIPInterface, PreferredRole: c.PreferredRole}
}

// viewFromConfig describes the cluster in effect.
func (m *Manager) viewFromConfig() ClusterView {
	cfg := m.Cfg
	v := ClusterView{NodeName: cfg.NodeName, Witness: cfg.Witness, VIP: cfg.VIP, VIPInterface: cfg.VIPInterface,
		PreferredRole: cfg.PreferredRole, Port: DefaultClusterPort}
	if u, err := url.Parse(cfg.ClusterAddr); err == nil {
		v.Address = u.Hostname()
		if p, err := strconv.Atoi(u.Port()); err == nil {
			v.Port = p
		}
	}
	if len(cfg.Peers) > 0 {
		if u, err := url.Parse(cfg.Peers[0]); err == nil {
			v.Peer = u.Hostname()
		}
	}
	return v
}

func (m *Manager) addresses() []LocalAddress {
	out := []LocalAddress{}
	if m.Ifaces == nil {
		return out
	}
	vip := m.activeVIP()
	for _, it := range m.Ifaces() {
		if virtualIface(it.Name) {
			continue
		}
		for _, a := range it.Addresses {
			ip := a.Prefix.Addr()
			if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip == vip {
				continue
			}
			out = append(out, LocalAddress{IP: ip.String(), Interface: it.Name, Prefix: a.Prefix.Masked().String()})
		}
	}
	return out
}

// activeVIP is the virtual IP in effect (zero when none): on the primary it is
// on the interface, but it is not an address of this server.
func (m *Manager) activeVIP() netip.Addr {
	p, err := netip.ParsePrefix(m.Cfg.VIP)
	if err != nil {
		return netip.Addr{}
	}
	return p.Addr()
}

// virtualIface tells the bridges of Docker and libvirt apart: never the
// address another server uses to reach this one.
func virtualIface(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// errOf returns a ValidationError with one message.
func errOf(field, msg string) ValidationError { return ValidationError{field: msg} }

// checkRequest validates a request and builds the cluster of this node.
// self tells whether the addresses are checked against this host.
func (m *Manager) checkRequest(in ClusterRequest, role string) (*Cluster, error) {
	errs := ValidationError{}
	c := &Cluster{NodeName: strings.TrimSpace(in.NodeName), Port: DefaultClusterPort, PreferredRole: role}
	if in.PreferredRole != "" {
		c.PreferredRole = in.PreferredRole
	}
	if c.PreferredRole != "primary" && c.PreferredRole != "secondary" {
		errs["preferredRole"] = "valeur attendue : primary ou secondary"
	}
	if c.NodeName == "" {
		c.NodeName, _ = os.Hostname()
	}
	if len(c.NodeName) > 64 || strings.ContainsAny(c.NodeName, " \t\r\n/\\") {
		errs["nodeName"] = "64 caractères au plus, sans espace"
	}
	self, err := netip.ParseAddr(strings.TrimSpace(in.Address))
	switch {
	case err != nil:
		errs["address"] = "adresse IP invalide"
	case self.Unmap() == m.activeVIP():
		errs["address"] = self.String() + " est l'IP virtuelle, pas une adresse de ce serveur"
	case !m.localAddr(self):
		errs["address"] = self.String() + " n'est pas une adresse de ce serveur"
	default:
		c.Address = self.Unmap().String()
	}
	peer, err := netip.ParseAddr(strings.TrimSpace(in.Peer))
	switch {
	case err != nil:
		errs["peer"] = "adresse IP invalide"
	case peer.Unmap() == self.Unmap():
		errs["peer"] = "l'autre nœud doit avoir une autre adresse"
	default:
		c.Peer = peer.Unmap().String()
	}
	w, msg := normalizeWitness(in.Witness)
	if msg != "" {
		errs["witness"] = msg
	}
	c.Witness = w
	if v := strings.TrimSpace(in.VIP); v != "" {
		vip, iface, msg := m.checkVIP(v)
		if msg != "" {
			errs["vip"] = msg
		} else if vip.Addr() == self.Unmap() || vip.Addr() == peer.Unmap() {
			errs["vip"] = "l'IP virtuelle doit être libre (ni ce nœud, ni l'autre)"
		}
		c.VIP, c.VIPInterface = vip.String(), iface
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return c, nil
}

// checkVIP returns the virtual IP with its prefix and the interface of
// this node in its network.
func (m *Manager) checkVIP(v string) (netip.Prefix, string, string) {
	var addr netip.Addr
	bits := -1
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return netip.Prefix{}, "", "format attendu : 192.168.1.10 ou 192.168.1.10/24"
		}
		addr, bits = p.Addr(), p.Bits()
	} else {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return netip.Prefix{}, "", "adresse IP invalide"
		}
		addr = a
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Prefix{}, "", "l'IP virtuelle doit être une adresse IPv4"
	}
	if addr != m.activeVIP() && m.localAddr(addr) {
		return netip.Prefix{}, "", addr.String() + " est déjà une adresse de ce serveur : choisissez une IP libre"
	}
	iface, pfx, ok := m.subnetOf(addr)
	if !ok {
		return netip.Prefix{}, "", "aucune interface de ce serveur n'est dans le réseau de " + addr.String()
	}
	if bits < 0 {
		bits = pfx.Bits()
	}
	if m.HasCap != nil && !m.HasCap("NET_ADMIN") {
		return netip.Prefix{}, "", "le conteneur n'a pas la capability NET_ADMIN : ajoutez « - NET_ADMIN » sous cap_add dans le compose, puis relancez-le"
	}
	return netip.PrefixFrom(addr, bits), iface, ""
}

// normalizeWitness accepts "", "ping:IP", "https://host:port" or an IP
// alone (witness container on port 7443).
func normalizeWitness(w string) (string, string) {
	w = strings.TrimSpace(w)
	switch {
	case w == "":
		return "", ""
	case strings.HasPrefix(w, "ping:"):
		var list []string
		seen := map[netip.Addr]bool{}
		for _, f := range strings.FieldsFunc(strings.TrimPrefix(w, "ping:"), func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return "", "adresse IP invalide : " + f + " (format attendu : 192.168.1.1, 192.168.1.254)"
			}
			if a = a.Unmap(); !seen[a] {
				seen[a] = true
				list = append(list, a.String())
			}
		}
		if len(list) == 0 {
			return "", "indiquez au moins une adresse IP à pinguer"
		}
		if len(list) > config.MaxPingWitness {
			return "", fmt.Sprintf("%d adresses au plus", config.MaxPingWitness)
		}
		return "ping:" + strings.Join(list, ","), ""
	case strings.HasPrefix(w, "https://"):
		u, err := url.Parse(w)
		if err != nil || u.Hostname() == "" {
			return "", "format attendu : https://192.168.1.4:7443"
		}
		port := u.Port()
		if port == "" {
			port = strconv.Itoa(DefaultClusterPort)
		}
		return "https://" + net.JoinHostPort(u.Hostname(), port), ""
	}
	if a, err := netip.ParseAddr(w); err == nil {
		return "https://" + net.JoinHostPort(a.String(), strconv.Itoa(DefaultClusterPort)), ""
	}
	return "", "format attendu : IP du témoin (conteneur), ou ping:IP"
}

// errMode: the cluster cannot be changed from the interface.
func (m *Manager) errMode(mode string) error {
	switch mode {
	case ModeEnv:
		return errOf("cluster", "la haute disponibilité est réglée par "+m.Cfg.Fixed[config.FixedCluster]+
			" : retirez ces variables du compose pour la gérer ici")
	case ModeUI:
		return errOf("cluster", "ce nœud est déjà dans un cluster")
	}
	if src, ok := m.Cfg.Fixed[config.FixedCluster]; ok {
		return errOf("cluster", "retirez "+src+" du compose pour gérer la haute disponibilité ici")
	}
	return errOf("cluster", "ce nœud n'est pas dans un cluster")
}

// checkWebPort refuses a cluster that would listen where the web interface of
// this node does: after the restart, the node could no longer start.
func (m *Manager) checkWebPort(n Node, c *Cluster) error {
	v, web := viewOf(c), m.webListen(n)
	if !sameListen(net.JoinHostPort(v.Address, strconv.Itoa(v.Port)), web) {
		return nil
	}
	how := "dans Paramètres > Général > Ce serveur, ou avec LEAZONE_HTTP_LISTEN au premier démarrage"
	if src, ok := m.Cfg.Fixed[config.FixedHTTPListen]; ok {
		how = "réglé par " + src
	}
	return fmt.Errorf("le port %d du cluster est déjà celui de l'interface web de ce serveur (%s) : changez d'abord celui de l'interface web (%s)", v.Port, web, how)
}

// CreateCluster makes this node the first node of a new cluster. It is in
// effect after the next restart: the administrator starts the witness
// first, otherwise this node would wait for it (isolated).
func (m *Manager) CreateCluster(ctx context.Context, in ClusterRequest) (Credentials, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode, err := m.Mode(ctx)
	if err != nil {
		return Credentials{}, err
	}
	if _, fixed := m.Cfg.Fixed[config.FixedCluster]; fixed || mode != ModeNone {
		return Credentials{}, m.errMode(mode)
	}
	c, err := m.checkRequest(in, "primary")
	if err != nil {
		return Credentials{}, err
	}
	key := pki.GenerateClusterKey()
	c.Key = m.Master.Seal([]byte(key), "cluster-key")
	n, err := m.Node(ctx)
	if err != nil {
		return Credentials{}, err
	}
	if err := m.checkWebPort(n, c); err != nil {
		return Credentials{}, errOf("address", err.Error())
	}
	n.Cluster = c
	if err := m.saveNode(ctx, n); err != nil {
		return Credentials{}, err
	}
	return credentials(key, c)
}

// credentials builds the join code and the witness key of a cluster.
func credentials(key string, c *Cluster) (Credentials, error) {
	port := strconv.Itoa(c.Port)
	v := 1
	if pki.IsP384(key) {
		v = 2 // refused by a version that would derive other certificates from this key
	}
	p := joinPayload{V: v, Key: key, Primary: "https://" + net.JoinHostPort(c.Address, port),
		Joiner: "https://" + net.JoinHostPort(c.Peer, port), Witness: c.Witness, VIP: c.VIP}
	b, err := json.Marshal(p)
	if err != nil {
		return Credentials{}, err
	}
	keys, err := pki.DeriveKeys(key)
	if err != nil {
		return Credentials{}, err
	}
	wk, err := keys.WitnessInstallKey()
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{JoinCode: joinPrefix + base64.RawURLEncoding.EncodeToString(b), WitnessKey: wk,
		Peer: c.Peer}, nil
}

// Credentials returns the join code and the witness key of the cluster in
// effect, to set up the other node or the witness again.
func (m *Manager) Credentials(ctx context.Context) (Credentials, error) {
	mode, err := m.Mode(ctx)
	if err != nil {
		return Credentials{}, err
	}
	switch mode {
	case ModeUI:
		n, err := m.Node(ctx)
		if err != nil {
			return Credentials{}, err
		}
		key, err := m.Master.Open(n.Cluster.Key, "cluster-key")
		if err != nil {
			return Credentials{}, err
		}
		c := *n.Cluster
		if c.Port == 0 {
			c.Port = DefaultClusterPort
		}
		return credentials(string(key), &c)
	case ModeEnv:
		if len(m.Cfg.Peers) == 1 {
			v := m.viewFromConfig()
			return credentials(m.Cfg.ClusterKey, &Cluster{Address: v.Address, Peer: v.Peer, Port: v.Port, Witness: v.Witness, VIP: v.VIP})
		}
	}
	return Credentials{}, m.errMode(ModeNone)
}

// DecodeJoinCode reads a join code.
func decodeJoinCode(code string) (joinPayload, error) {
	var p joinPayload
	code = strings.Join(strings.Fields(code), "")
	raw, ok := strings.CutPrefix(code, joinPrefix)
	if !ok {
		return p, errOf("joinCode", "code d'adhésion invalide : il commence par "+joinPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || json.Unmarshal(b, &p) != nil || p.V != 1 && p.V != 2 || len(p.Key) < pki.MinKeyLength {
		return p, errOf("joinCode", "code d'adhésion invalide ou incomplet : copiez-le en entier")
	}
	return p, nil
}

// JoinCluster makes this node (empty, first start) the second node of the
// cluster described by a join code. It is in effect after a restart.
func (m *Manager) JoinCluster(ctx context.Context, code, nodeName string) (JoinResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode, err := m.Mode(ctx)
	if err != nil {
		return JoinResult{}, err
	}
	if _, fixed := m.Cfg.Fixed[config.FixedCluster]; fixed || mode != ModeNone {
		return JoinResult{}, m.errMode(mode)
	}
	p, err := decodeJoinCode(code)
	if err != nil {
		return JoinResult{}, err
	}
	self, _ := url.Parse(p.Joiner)
	primary, _ := url.Parse(p.Primary)
	if self == nil || primary == nil || self.Hostname() == "" || primary.Hostname() == "" {
		return JoinResult{}, errOf("joinCode", "code d'adhésion invalide : adresses manquantes")
	}
	port, err := strconv.Atoi(self.Port())
	if err != nil || port < 1 || port > 65535 {
		port = DefaultClusterPort
	}
	c, err := m.checkRequest(ClusterRequest{NodeName: nodeName, Address: self.Hostname(), Peer: primary.Hostname(),
		Witness: p.Witness, VIP: p.VIP}, "secondary")
	if err != nil {
		if ve, ok := err.(ValidationError); ok {
			if msg, ok := ve["address"]; ok {
				return JoinResult{}, errOf("joinCode", "le premier nœud attend ce serveur à l'adresse "+self.Hostname()+
					" ("+msg+") : corrigez l'adresse de l'autre nœud sur le premier, puis copiez le nouveau code")
			}
			if msg, ok := ve["vip"]; ok {
				return JoinResult{}, errOf("joinCode", "IP virtuelle : "+msg)
			}
		}
		return JoinResult{}, err
	}
	c.Port = port
	c.Key = m.Master.Seal([]byte(p.Key), "cluster-key")
	n, err := m.Node(ctx)
	if err != nil {
		return JoinResult{}, err
	}
	if err := m.checkWebPort(n, c); err != nil {
		return JoinResult{}, errOf("joinCode", err.Error())
	}
	n.Cluster = c
	if err := m.saveNode(ctx, n); err != nil {
		return JoinResult{}, err
	}
	return JoinResult{Address: c.Address, Peer: c.Peer}, nil
}

// UpdateCluster changes the high availability setup of this node (in effect
// after a restart). The cluster key is kept.
func (m *Manager) UpdateCluster(ctx context.Context, in ClusterRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode, err := m.Mode(ctx)
	if err != nil {
		return err
	}
	if mode != ModeUI {
		return m.errMode(mode)
	}
	n, err := m.Node(ctx)
	if err != nil {
		return err
	}
	c, err := m.checkRequest(in, n.Cluster.PreferredRole)
	if err != nil {
		return err
	}
	c.Key, c.Port = n.Cluster.Key, n.Cluster.Port
	c.KeyChange, c.KeyChangedAt = n.Cluster.KeyChange, n.Cluster.KeyChangedAt
	if err := m.checkWebPort(n, c); err != nil {
		return errOf("address", err.Error())
	}
	n.Cluster = c
	return m.saveNode(ctx, n)
}

// SaveKeys stores the cluster key of this node and the change in progress (nil:
// none), see cluster.Deps. The node already uses them, or will once this
// returns.
func (m *Manager) SaveKeys(ctx context.Context, key string, change *config.KeyChange, changedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode, err := m.Mode(ctx)
	if err != nil {
		return err
	}
	if mode != ModeUI {
		return m.errMode(mode)
	}
	n, err := m.Node(ctx)
	if err != nil {
		return err
	}
	n.Cluster.Key, n.Cluster.KeyChange, n.Cluster.KeyChangedAt = m.Master.Seal([]byte(key), "cluster-key"), nil, changedAt
	if change != nil {
		c := *change
		c.Other = m.Master.Seal([]byte(change.Other), "cluster-key")
		n.Cluster.KeyChange = &c
	}
	return m.saveNode(ctx, n)
}

// KeyFixed tells whether the cluster key comes from the environment.
func (m *Manager) KeyFixed() bool {
	_, fixed := m.Cfg.Fixed[config.FixedCluster]
	return fixed
}

// LeaveCluster makes this node a single node again (after a restart). Its
// configuration is kept.
func (m *Manager) LeaveCluster(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode, err := m.Mode(ctx)
	if err != nil {
		return err
	}
	if mode != ModeUI {
		return m.errMode(mode)
	}
	n, err := m.Node(ctx)
	if err != nil {
		return err
	}
	n.Cluster = nil
	return m.saveNode(ctx, n)
}
