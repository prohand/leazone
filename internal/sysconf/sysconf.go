// Package sysconf holds the settings that used to need environment
// variables and are now changed from the web interface:
//
//   - general settings, shared by the nodes of a cluster (settings table,
//     replicated): public URL, trusted proxies, log level, automatic backups;
//   - settings of this node only (meta table, never replicated): web
//     interface address and high availability (cluster key, addresses,
//     witness, virtual IP).
//
// An environment variable or leazone.yaml still wins over a value saved
// here (config.Config.Fixed): the interface shows it read-only.
package sysconf

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/logging"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

// GeneralKey is the settings table key of the general settings.
const GeneralKey = "general"

// nodeMeta is the meta table key of the settings of this node.
const nodeMeta = "node_settings"

// DefaultClusterPort is the port of the cluster protocol.
const DefaultClusterPort = 7443

// General are the settings shared by every node.
type General struct {
	PublicURL      string   `json:"publicUrl"`
	TrustedProxies []string `json:"trustedProxies"`
	LogLevel       string   `json:"logLevel"`
	AutoBackup     bool     `json:"autoBackup"`
	// NoUpdateCheck turns off the daily check for a new release.
	NoUpdateCheck bool `json:"noUpdateCheck,omitempty"`
	// BackupPassword is sealed with the data key (shared by the nodes).
	BackupPassword string `json:"backupPasswordSealed,omitempty"`
}

// Node are the settings of this node only.
type Node struct {
	HTTPListen string   `json:"httpListen,omitempty"`
	Cluster    *Cluster `json:"cluster,omitempty"`
}

// Cluster is the high availability setup of this node.
type Cluster struct {
	NodeName string `json:"nodeName"`
	// Address is the IP of this node, Peer the IP of the other node.
	Address string `json:"address"`
	Peer    string `json:"peer"`
	Port    int    `json:"port"`
	// Witness: "" (none), "ping:IP[,IP2...]" or "https://IP:7443".
	Witness string `json:"witness"`
	// VIP is the virtual IP with its prefix length ("" = none).
	VIP           string `json:"vip"`
	VIPInterface  string `json:"vipInterface"`
	PreferredRole string `json:"preferredRole"`
	// Key is the cluster key, sealed with the local master key.
	Key string `json:"key"`
	// KeyChange is the change of the key in progress (its key is sealed too),
	// KeyChangedAt when the last one ended.
	KeyChange    *config.KeyChange `json:"keyChange,omitempty"`
	KeyChangedAt time.Time         `json:"keyChangedAt,omitzero"`
}

// Manager reads, checks and applies the settings.
type Manager struct {
	DB     *store.DB
	Box    *secrets.Box // data key (shared by the cluster)
	Master *secrets.Box // master key of this node
	Cfg    *config.Config
	Log    *slog.Logger
	// Ifaces lists the interfaces of the host.
	Ifaces func() []netif.Interface
	// HasCap tells whether the container grants a capability (NET_ADMIN).
	HasCap func(name string) bool

	mu sync.Mutex
}

// ---- general settings ----

// General returns the saved general settings (defaults when none).
func (m *Manager) General(ctx context.Context) (General, error) {
	g := General{LogLevel: "info", TrustedProxies: []string{}}
	if _, err := m.DB.GetSetting(ctx, GeneralKey, &g); err != nil {
		return g, err
	}
	if g.TrustedProxies == nil {
		g.TrustedProxies = []string{}
	}
	return g, nil
}

// ApplyGeneral puts the saved general settings in effect (startup, and
// after a replicated change or a restore).
func (m *Manager) ApplyGeneral(ctx context.Context) error {
	g, err := m.General(ctx)
	if err != nil {
		return err
	}
	if err := m.Cfg.SetDynamic(g.PublicURL, g.TrustedProxies); err != nil {
		m.Log.Warn("general settings: invalid saved value ignored", "err", err)
	}
	if _, fixed := m.Cfg.Fixed[config.FixedLogLevel]; !fixed && g.LogLevel != "" {
		logging.SetLevel(g.LogLevel)
	}
	return nil
}

// BackupPassword returns the password of the automatic backups ("" = off):
// LEAZONE_BACKUP_PASSWORD_FILE, else the one saved in the interface.
func (m *Manager) BackupPassword(ctx context.Context) string {
	if m.Cfg.BackupPass != "" {
		return m.Cfg.BackupPass
	}
	g, err := m.General(ctx)
	if err != nil || !g.AutoBackup || g.BackupPassword == "" {
		return ""
	}
	pw, err := m.Box.Open(g.BackupPassword, "settings:backup-password")
	if err != nil {
		m.Log.Warn("automatic backups: cannot read the saved password", "err", err)
		return ""
	}
	return string(pw)
}

// GeneralUpdate is a change of the general settings. A nil field is kept.
type GeneralUpdate struct {
	PublicURL      *string   `json:"publicUrl"`
	TrustedProxies *[]string `json:"trustedProxies"`
	LogLevel       *string   `json:"logLevel"`
	AutoBackup     *bool     `json:"autoBackup"`
	UpdateCheck    *bool     `json:"updateCheck"`
	// BackupPassword: "" keeps the saved password.
	BackupPassword string `json:"backupPassword"`
}

// ValidationError maps a field to a French message.
type ValidationError map[string]string

func (e ValidationError) Error() string {
	var parts []string
	for k, v := range e {
		parts = append(parts, k+" : "+v)
	}
	return strings.Join(parts, ", ")
}

// MinBackupPassword is the minimum length of the backup password.
const MinBackupPassword = 12

// SetGeneral checks and saves a change, then puts it in effect.
func (m *Manager) SetGeneral(ctx context.Context, in GeneralUpdate) (General, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.General(ctx)
	if err != nil {
		return g, err
	}
	errs := ValidationError{}
	fixed := func(name, field string) bool {
		if src, ok := m.Cfg.Fixed[name]; ok {
			errs[field] = "réglé par " + src + " : changez-le à cet endroit"
			return true
		}
		return false
	}
	if in.PublicURL != nil && *in.PublicURL != g.PublicURL && !fixed(config.FixedPublicURL, "publicUrl") {
		u, err := config.NormalizePublicURL(*in.PublicURL)
		if err != nil {
			errs["publicUrl"] = err.Error()
		}
		g.PublicURL = u
	}
	if in.TrustedProxies != nil && !fixed(config.FixedTrustedProxies, "trustedProxies") {
		var list []string
		for _, p := range *in.TrustedProxies {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			pfx, err := config.ParsePrefixOrAddr(p)
			if err != nil {
				errs["trustedProxies"] = "adresse ou réseau invalide : " + p
				continue
			}
			if pfx.IsSingleIP() {
				list = append(list, pfx.Addr().String())
			} else {
				list = append(list, pfx.String())
			}
		}
		if len(list) > 32 {
			errs["trustedProxies"] = "32 entrées au plus"
		}
		if list == nil {
			list = []string{}
		}
		g.TrustedProxies = list
	}
	if in.LogLevel != nil && *in.LogLevel != g.LogLevel && !fixed(config.FixedLogLevel, "logLevel") {
		switch *in.LogLevel {
		case "debug", "info", "warn", "error":
			g.LogLevel = *in.LogLevel
		default:
			errs["logLevel"] = "valeur attendue : debug, info, warn ou error"
		}
	}
	if in.AutoBackup != nil {
		g.AutoBackup = *in.AutoBackup
	}
	if in.UpdateCheck != nil {
		g.NoUpdateCheck = !*in.UpdateCheck
	}
	if in.BackupPassword != "" {
		if len([]rune(in.BackupPassword)) < MinBackupPassword {
			errs["backupPassword"] = fmt.Sprintf("%d caractères au moins", MinBackupPassword)
		} else {
			g.BackupPassword = m.Box.Seal([]byte(in.BackupPassword), "settings:backup-password")
		}
	}
	if g.AutoBackup && g.BackupPassword == "" && m.Cfg.BackupPass == "" {
		errs["backupPassword"] = "choisissez le mot de passe des sauvegardes"
	}
	if len(errs) > 0 {
		return g, errs
	}
	if err := m.DB.PutSetting(ctx, GeneralKey, g); err != nil {
		return g, err
	}
	return g, m.ApplyGeneral(ctx)
}

// ---- settings of this node ----

// Node returns the settings of this node.
func (m *Manager) Node(ctx context.Context) (Node, error) {
	var n Node
	raw, err := m.DB.Meta(ctx, nodeMeta)
	if err != nil || raw == "" {
		return n, err
	}
	return n, json.Unmarshal([]byte(raw), &n)
}

func (m *Manager) saveNode(ctx context.Context, n Node) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return m.DB.SetMeta(ctx, nodeMeta, string(b))
}

// ApplyNode puts the settings of this node in the configuration, before the
// node starts its services. Settings fixed by the environment win.
func (m *Manager) ApplyNode(ctx context.Context) error {
	n, err := m.Node(ctx)
	if err != nil {
		return err
	}
	cfg := m.Cfg
	if _, fixed := cfg.Fixed[config.FixedHTTPListen]; !fixed && n.HTTPListen != "" {
		cfg.HTTPListen = n.HTTPListen
	}
	if _, fixed := cfg.Fixed[config.FixedCluster]; fixed || n.Cluster == nil {
		return cfg.Revalidate()
	}
	c := n.Cluster
	key, err := m.Master.Open(c.Key, "cluster-key")
	if err != nil {
		return fmt.Errorf("clé de cluster illisible (clé maître changée ?) : %w", err)
	}
	if c.NodeName != "" {
		cfg.NodeName = c.NodeName
	}
	port := c.Port
	if port == 0 {
		port = DefaultClusterPort
	}
	cfg.ClusterKey, cfg.KeyChangedAt = string(key), c.KeyChangedAt
	if c.KeyChange != nil {
		other, err := m.Master.Open(c.KeyChange.Other, "cluster-key")
		if err != nil {
			return fmt.Errorf("clé de cluster illisible (clé maître changée ?) : %w", err)
		}
		change := *c.KeyChange
		change.Other = string(other)
		cfg.KeyChange = &change
	}
	cfg.ClusterListen = net.JoinHostPort(c.Address, strconv.Itoa(port))
	cfg.ClusterAddr = "https://" + cfg.ClusterListen
	cfg.Peers = []string{"https://" + net.JoinHostPort(c.Peer, strconv.Itoa(port))}
	cfg.Witness = c.Witness
	cfg.VIP = c.VIP
	cfg.VIPInterface = c.VIPInterface
	cfg.PreferredRole = c.PreferredRole
	if cfg.PreferredRole == "" {
		cfg.PreferredRole = "secondary"
	}
	return cfg.Revalidate()
}

// SetHTTPListen saves the address of the web interface of this node (in
// effect after a restart).
func (m *Manager) SetHTTPListen(ctx context.Context, listen string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if src, ok := m.Cfg.Fixed[config.FixedHTTPListen]; ok {
		return ValidationError{"httpListen": "réglé par " + src + " : changez-le à cet endroit"}
	}
	listen = strings.TrimSpace(listen)
	if p, err := strconv.Atoi(listen); err == nil {
		listen = ":" + strconv.Itoa(p) // a port alone
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return ValidationError{"httpListen": "format attendu : 8443, :8443 ou 192.168.1.2:8443"}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return ValidationError{"httpListen": "port invalide (1 à 65535)"}
	}
	if host != "" {
		a, err := netip.ParseAddr(host)
		if err != nil {
			return ValidationError{"httpListen": "adresse IP invalide : " + host}
		}
		// Released when the node stops: it could not listen at the next start.
		if a.Unmap() == m.activeVIP() {
			return ValidationError{"httpListen": host + " est l'IP virtuelle, pas une adresse de ce serveur : indiquez le port seul (ex. :8443), l'interface répond alors aussi à cette adresse"}
		}
		if !a.IsLoopback() && !m.localAddr(a) {
			return ValidationError{"httpListen": host + " n'est pas une adresse de ce serveur"}
		}
	}
	n, err := m.Node(ctx)
	if err != nil {
		return err
	}
	if m.clusterPortTaken(n, host, p) {
		return ValidationError{"httpListen": "le port " + port + " est celui du cluster sur ce serveur : choisissez-en un autre"}
	}
	n.HTTPListen = listen
	return m.saveNode(ctx, n)
}

// clusterPortTaken tells whether the cluster of this node, in effect or at
// the next start, listens on this host and port: opened first, it would keep
// the web interface, then the whole node, from starting.
func (m *Manager) clusterPortTaken(n Node, host string, port int) bool {
	var listen []string
	if m.Cfg.Clustered() {
		listen = append(listen, m.Cfg.ClusterListen)
	}
	if n.Cluster != nil {
		v := viewOf(n.Cluster)
		listen = append(listen, net.JoinHostPort(v.Address, strconv.Itoa(v.Port)))
	}
	web := net.JoinHostPort(host, strconv.Itoa(port))
	return slices.ContainsFunc(listen, func(l string) bool { return sameListen(l, web) })
}

// webListen is where the web interface of this node listens at the next
// start.
func (m *Manager) webListen(n Node) string {
	if _, fixed := m.Cfg.Fixed[config.FixedHTTPListen]; !fixed && n.HTTPListen != "" {
		return n.HTTPListen
	}
	return m.Cfg.HTTPListen
}

// sameListen tells whether two listen addresses (host:port) exclude each
// other: same port, and same address or every address of the host for one.
func sameListen(a, b string) bool {
	ha, pa, err := net.SplitHostPort(a)
	if err != nil {
		return false
	}
	hb, pb, err := net.SplitHostPort(b)
	if err != nil || pa != pb {
		return false
	}
	ia, erra := netip.ParseAddr(ha)
	ib, errb := netip.ParseAddr(hb)
	return erra != nil || errb != nil || ia.IsUnspecified() || ib.IsUnspecified() || ia.Unmap() == ib.Unmap()
}

// localAddr tells whether a is an address of an interface of the host.
func (m *Manager) localAddr(a netip.Addr) bool {
	_, ok := m.ifaceOf(a)
	return ok
}

// ifaceOf returns the interface that holds a.
func (m *Manager) ifaceOf(a netip.Addr) (netif.Interface, bool) {
	if m.Ifaces == nil {
		return netif.Interface{}, false
	}
	a = a.Unmap()
	for _, it := range m.Ifaces() {
		for _, ad := range it.Addresses {
			if ad.Prefix.Addr() == a {
				return it, true
			}
		}
	}
	return netif.Interface{}, false
}

// subnetOf returns the interface (and its prefix) whose network contains a
// (the virtual IP held by this node does not count).
func (m *Manager) subnetOf(a netip.Addr) (string, netip.Prefix, bool) {
	if m.Ifaces == nil {
		return "", netip.Prefix{}, false
	}
	vip := m.activeVIP()
	for _, it := range m.Ifaces() {
		for _, ad := range it.Addresses {
			if ad.Prefix.Addr().Is4() && ad.Prefix.Addr() != vip && ad.Prefix.Masked().Contains(a) {
				return it.Name, ad.Prefix, true
			}
		}
	}
	return "", netip.Prefix{}, false
}

// AdoptEnvironment copies, once, the settings an older install passed as
// environment variables into the database (general settings on a single
// node, web interface address of this node): the variables can then be
// removed from the compose without losing the values. While they are set,
// they still win.
func (m *Manager) AdoptEnvironment(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.Cfg
	n, err := m.Node(ctx)
	if err != nil {
		return err
	}
	if _, fixed := cfg.Fixed[config.FixedHTTPListen]; fixed && n.HTTPListen == "" && cfg.HTTPListen != ":8443" {
		n.HTTPListen = cfg.HTTPListen
		if err := m.saveNode(ctx, n); err != nil {
			return err
		}
	}
	// The general settings are replicated: only a node that writes its own
	// configuration (single node) adopts them.
	if cfg.Clustered() {
		return nil
	}
	var g General
	found, err := m.DB.GetSetting(ctx, GeneralKey, &g)
	if err != nil || found {
		return err
	}
	g = General{LogLevel: "info", TrustedProxies: []string{}}
	adopt := false
	if _, ok := cfg.Fixed[config.FixedPublicURL]; ok {
		g.PublicURL, adopt = cfg.PublicURL, true
	}
	if _, ok := cfg.Fixed[config.FixedTrustedProxies]; ok {
		g.TrustedProxies, adopt = append([]string{}, cfg.TrustedProxies...), true
	}
	if _, ok := cfg.Fixed[config.FixedLogLevel]; ok {
		switch lvl := strings.ToLower(cfg.LogLevel); lvl {
		case "debug", "info", "warn", "error":
			g.LogLevel, adopt = lvl, true
		}
	}
	if cfg.BackupPass != "" && len([]rune(cfg.BackupPass)) >= MinBackupPassword {
		g.AutoBackup, adopt = true, true
		g.BackupPassword = m.Box.Seal([]byte(cfg.BackupPass), "settings:backup-password")
	}
	if !adopt {
		return nil
	}
	m.Log.Info("settings of the environment saved in the database: the variables can be removed from the compose")
	return m.DB.PutSetting(ctx, GeneralKey, g)
}
