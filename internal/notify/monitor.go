package notify

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/auth"
)

// The monitor looks at the state of the node at a regular pace and turns
// the problems it finds into events (Raise / Resolve). Polling keeps the
// other packages unaware of the notifications; the one-off events (role
// change, automatic backup) are reported by their code (ClusterEvent,
// BackupResult).

// Sources give the monitor what it watches. A nil source is skipped.
type Sources struct {
	Cluster    func() ClusterState
	Forwarders func(ctx context.Context) ([]ForwarderState, error)
	Scopes     func(ctx context.Context) ([]ScopeState, error)
	// OtherDHCP gives each network, with the other DHCP server seen on it.
	OtherDHCP  func(ctx context.Context) ([]OtherDHCPState, error)
	TLS        func() CertState
	BlockLists func(ctx context.Context) ([]ListState, error)
	// NewDevices learns the devices with an active lease and returns those
	// never seen before.
	NewDevices func(ctx context.Context) ([]DeviceState, error)
	// Disk tells whether the disk of the data is nearly full (see Watched).
	Disk func() (low bool, free int64)
	// Accounts (see security.go).
	Locked    func(ctx context.Context) ([]auth.LockedLogin, error)
	Admins    func(ctx context.Context) (map[string]string, error)
	Tokens    func(ctx context.Context) ([]auth.ExpiringToken, error)
	AuditSize func(ctx context.Context) (n, most int, err error)
}

// DeviceState is a device seen for the first time.
type DeviceState struct {
	MAC, IP, Hostname, Scope string
}

// OtherDHCPState is a network and the other DHCP server seen on it ("" = none).
type OtherDHCPState struct {
	ScopeID, Scope     string
	Server, MAC, Given string
}

// ClusterState is the cluster seen from this node.
type ClusterState struct {
	Primary bool
	Peers   []PeerState
	// Witness: "container", "ping" or "none"; reachable only means
	// something on the primary (the only node that checks it).
	WitnessMode      string
	WitnessReachable bool
	WitnessRefusal   string // see cluster.Health
}

// PeerState is another node.
type PeerState struct {
	Key, Name string
	Online    bool
}

// ForwarderState is an enabled forwarder of this node.
type ForwarderState struct {
	ID, Label string
	Checked   bool // health known (at least one query or probe)
	Healthy   bool
	Error     string
}

// ScopeState is the fill level of an enabled DHCP scope.
type ScopeState struct {
	ID, Name, Network string
	Size, Used        int
	Threshold         int // percent
}

// CertState is the active HTTPS certificate.
type CertState struct {
	Subject  string
	NotAfter time.Time
	// Renewed: renewed by Leazone without help (self-signed): not watched.
	Renewed bool
	// File: given as a file on this node (not replicated).
	File bool
	// WarnBefore: how long before its end it is reported (0: tlsWarn).
	WarnBefore time.Duration
}

// ListState is a block list of this node.
type ListState struct {
	ID, Name, Error string
}

// Monitor timings.
const (
	monitorEvery = 30 * time.Second
	// monitorGrace: nothing is checked during the first minute (peers,
	// witness and forwarders are not known yet at start).
	monitorGrace = time.Minute
	// Problems that must last before a message (short failures are common).
	peerHold      = time.Minute
	witnessHold   = time.Minute
	forwarderHold = 2 * time.Minute
	// tlsWarn: a certificate that expires within this delay is reported
	// (unless CertState.WarnBefore tells another one).
	tlsWarn = 14 * 24 * time.Hour
)

// Monitor holds the start time of each problem seen (one goroutine).
type Monitor struct {
	S     *Service
	Src   Sources
	since map[string]time.Time

	devices  deviceQueue
	lockSent map[string]time.Time // last messages about locked logins
	admins   map[string]string    // the administrators at the last check
}

// Run checks every 30 seconds until ctx is done.
func (s *Service) Run(ctx context.Context, src Sources) {
	m := &Monitor{S: s, Src: src}
	m.checkAdmins(ctx) // the reference, not after the grace time
	select {
	case <-ctx.Done():
		return
	case <-time.After(monitorGrace):
	}
	t := time.NewTicker(monitorEvery)
	defer t.Stop()
	for {
		m.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// held reports whether a problem has lasted at least d (bad: still there).
func (m *Monitor) held(key string, bad bool, d time.Duration) bool {
	if m.since == nil {
		m.since = map[string]time.Time{}
	}
	if !bad {
		delete(m.since, key)
		return false
	}
	t, ok := m.since[key]
	if !ok {
		t = m.S.now()
		m.since[key] = t
	}
	return m.S.now().Sub(t) >= d
}

// Check looks at every source once.
func (m *Monitor) Check(ctx context.Context) {
	m.S.tellRole(ctx)
	if m.Src.Cluster != nil {
		m.checkCluster(ctx, m.Src.Cluster())
	}
	if m.Src.Forwarders != nil {
		if list, err := m.Src.Forwarders(ctx); err == nil {
			m.checkForwarders(ctx, list)
		}
	}
	if m.Src.Scopes != nil {
		if list, err := m.Src.Scopes(ctx); err == nil {
			m.checkScopes(ctx, list)
		}
	}
	if m.Src.OtherDHCP != nil {
		if list, err := m.Src.OtherDHCP(ctx); err == nil {
			m.checkOtherDHCP(ctx, list)
		}
	}
	if m.Src.TLS != nil {
		m.checkTLS(ctx, m.Src.TLS())
	}
	if m.Src.BlockLists != nil {
		if list, err := m.Src.BlockLists(ctx); err == nil {
			m.checkLists(ctx, list)
		}
	}
	if m.Src.Disk != nil {
		m.checkDisk(ctx)
	}
	m.checkSecurity(ctx)
	if m.Src.NewDevices != nil {
		if list, err := m.Src.NewDevices(ctx); err == nil {
			m.checkDevices(ctx, list)
		} else {
			m.S.Log.Warn("notifications: known devices", "err", err)
		}
	}
}

func (m *Monitor) checkDisk(ctx context.Context) {
	low, free := m.Src.Disk()
	ev := Event{Type: EvDisk, Key: "data", Scope: ScopeLocal, Severity: SevCritical, Title: "Disque presque plein sur " + m.S.Node,
		Text: fmt.Sprintf("Il reste %d Mo sur le disque des données du nœud %s. Les journaux DNS et DHCP sont suspendus pour garder la place des "+
			"baux et de la configuration : libérez de la place, ou réduisez la taille maximale des journaux.", free>>20, m.S.Node)}
	if low {
		m.S.Raise(ctx, ev)
		return
	}
	ev.Title = "Place retrouvée sur le disque de " + m.S.Node
	ev.Text = fmt.Sprintf("Il reste %d Mo sur le disque des données du nœud %s : les journaux DNS et DHCP reprennent.", free>>20, m.S.Node)
	m.S.Resolve(ctx, ev)
}

// maxDeviceMessages: past this number of new devices in one check, a
// single message lists them (a whole network that appears at once).
const maxDeviceMessages = 5

// maxDevicePerHour bounds the messages about new devices: a host that changes
// its MAC address all the time makes as many devices as it wants, and must not
// use up what the receiver accepts, or drown the other alerts. The devices
// that come meanwhile are listed in the next message.
const (
	maxDevicePerHour = 10
	// Past maxDevicePerDay messages in 24 hours, one every deviceSlow: many
	// receivers have a daily quota, the other alerts need it.
	maxDevicePerDay = 30
	deviceSlow      = 2 * time.Hour
)

// deviceQueue is what is known of the messages about new devices.
type deviceQueue struct {
	sent  []time.Time // the messages of the last 24 hours
	lines []string    // devices to report, the first ones
	count int
}

// room is the number of messages that may be sent now.
func (q *deviceQueue) room(now time.Time) int {
	n := len(q.sent)
	hour := 0
	for _, t := range q.sent {
		if now.Sub(t) < time.Hour {
			hour++
		}
	}
	left := maxDevicePerHour - hour
	if n+left > maxDevicePerDay {
		left = maxDevicePerDay - n
		if left <= 0 && now.Sub(q.sent[n-1]) >= deviceSlow {
			left = 1
		}
	}
	return max(left, 0)
}

func (m *Monitor) checkDevices(ctx context.Context, list []DeviceState) {
	q, now := &m.devices, m.S.now()
	for len(q.sent) > 0 && now.Sub(q.sent[0]) >= 24*time.Hour {
		q.sent = q.sent[1:]
	}
	if len(list) == 0 && q.count == 0 {
		return
	}
	// Each device is reported once (it is known from now on): the cooldown
	// must not swallow the next ones.
	defer m.S.Forget(EvDevice, nil)
	room := q.room(now)
	if q.count > 0 || len(list) > min(maxDeviceMessages, room) {
		for _, d := range list {
			if q.count++; len(q.lines) < 20 {
				q.lines = append(q.lines, deviceLabel(d))
			}
		}
		if room <= 0 {
			return
		}
		if more := q.count - len(q.lines); more > 0 {
			q.lines = append(q.lines, fmt.Sprintf("… et %d autres", more))
		}
		title := fmt.Sprintf("%d nouveaux appareils sur le réseau", q.count)
		if q.count == 1 {
			title = "Nouvel appareil sur le réseau"
		}
		if m.S.Notify(ctx, Event{Type: EvDevice, Key: "many", Scope: ScopeCluster, Severity: SevInfo,
			Title: title, Text: strings.Join(q.lines, "\n")}) {
			q.sent = append(q.sent, now)
		}
		q.lines, q.count = nil, 0
		return
	}
	for _, d := range list {
		name := d.Hostname
		if name == "" {
			name = d.MAC
		}
		// Nothing is sent, nor counted, when the event is off or the other
		// node sends it.
		if m.S.Notify(ctx, Event{Type: EvDevice, Key: d.MAC, Scope: ScopeCluster, Severity: SevInfo,
			Title: "Nouvel appareil : " + name, Text: "Appareil jamais vu : " + deviceLabel(d) + "."}) {
			q.sent = append(q.sent, now)
		}
	}
}

// deviceLabel: "aa:bb:… (tel) a reçu 10.0.0.11 dans l'étendue Maison".
func deviceLabel(d DeviceState) string {
	s := d.MAC
	if d.Hostname != "" {
		s += " (" + d.Hostname + ")"
	}
	if d.IP != "" {
		s += " a reçu " + d.IP
	}
	if d.Scope != "" {
		s += " dans l'étendue " + d.Scope
	}
	return s
}

func (m *Monitor) checkCluster(ctx context.Context, c ClusterState) {
	node := m.S.Node
	keep := map[string]bool{}
	for _, p := range c.Peers {
		keep[p.Key] = true
		name := p.Name
		if name == "" {
			name = p.Key
		}
		// Local: when the primary is gone, the other node must still say so.
		if m.held("peer|"+p.Key, !p.Online, peerHold) {
			m.S.Raise(ctx, Event{Type: EvPeer, Key: p.Key, Scope: ScopeLocal, Severity: SevCritical,
				Title: "Nœud " + name + " injoignable",
				Text: fmt.Sprintf("Le nœud %s ne répond plus au nœud %s. Si c'était le primaire, %s prend le relais quand le "+
					"témoin le permet.", name, node, node)})
		} else if p.Online {
			m.S.Resolve(ctx, Event{Type: EvPeer, Key: p.Key, Scope: ScopeLocal, Title: "Nœud " + name + " de nouveau joignable",
				Text: fmt.Sprintf("Le nœud %s répond de nouveau au nœud %s.", name, node)})
		}
	}
	m.S.Forget(EvPeer, keep)

	// Cluster-wide: only the primary renews the witness lease, so only it
	// knows whether the witness answers.
	if c.WitnessMode == "none" || c.WitnessMode == "" {
		return
	}
	if !c.Primary {
		m.held("witness", false, 0)
		m.S.Forget(EvWitness, nil) // the next primary watches it
		return
	}
	down := m.held("witness", !c.WitnessReachable, witnessHold)
	if down {
		title, what := "Témoin injoignable", fmt.Sprintf("Le primaire %s n'arrive plus à joindre le témoin.", node)
		if c.WitnessRefusal != "" {
			title, what = "Témoin en erreur", fmt.Sprintf("Le témoin ne confirme plus le rôle du primaire %s (%s).", node, c.WitnessRefusal)
		}
		m.S.Raise(ctx, Event{Type: EvWitness, Key: "witness", Scope: ScopeCluster, Severity: SevCritical, Title: title,
			Text: what + " Si l'autre nœud tombe aussi, plus aucun nœud ne pourra devenir primaire."})
	} else if c.WitnessReachable {
		m.S.Resolve(ctx, Event{Type: EvWitness, Key: "witness", Scope: ScopeCluster, Title: "Témoin de nouveau joignable",
			Text: fmt.Sprintf("Le primaire %s joint de nouveau le témoin.", node)})
	}
}

func (m *Monitor) checkForwarders(ctx context.Context, list []ForwarderState) {
	keep := map[string]bool{}
	for _, f := range list {
		keep[f.ID] = true
		bad := f.Checked && !f.Healthy
		if m.held("fwd|"+f.ID, bad, forwarderHold) {
			text := fmt.Sprintf("Le redirecteur %s ne répond plus au nœud %s depuis plus de 2 minutes.", f.Label, m.S.Node)
			if f.Error != "" {
				text += " Erreur : " + f.Error + "."
			}
			m.S.Raise(ctx, Event{Type: EvForwarder, Key: f.ID, Scope: ScopeLocal, Title: "Redirecteur DNS en panne : " + f.Label, Text: text})
		} else if f.Checked && f.Healthy {
			m.S.Resolve(ctx, Event{Type: EvForwarder, Key: f.ID, Scope: ScopeLocal, Title: "Redirecteur DNS rétabli : " + f.Label,
				Text: fmt.Sprintf("Le redirecteur %s répond de nouveau au nœud %s.", f.Label, m.S.Node)})
		}
	}
	m.S.Forget(EvForwarder, keep)
	for k := range m.since {
		if id, ok := strings.CutPrefix(k, "fwd|"); ok && !keep[id] {
			delete(m.since, k)
		}
	}
}

func (m *Monitor) checkScopes(ctx context.Context, list []ScopeState) {
	keep := map[string]bool{}
	for _, sc := range list {
		if sc.Size <= 0 || sc.Threshold <= 0 {
			continue
		}
		keep[sc.ID] = true
		pct := float64(sc.Used) * 100 / float64(sc.Size)
		if pct >= float64(sc.Threshold) {
			sev := SevWarning
			if sc.Used >= sc.Size {
				sev = SevCritical
			}
			m.S.Raise(ctx, Event{Type: EvScope, Key: sc.ID, Scope: ScopeCluster, Severity: sev,
				Title: fmt.Sprintf("Étendue DHCP %s remplie à %.0f %%", sc.Name, pct),
				Text: fmt.Sprintf("L'étendue %s (%s) utilise %d adresses sur %d (%.0f %%, seuil d'alerte %d %%). "+
					"Agrandissez la plage ou réduisez la durée des baux.", sc.Name, sc.Network, sc.Used, sc.Size, pct, sc.Threshold)})
		} else {
			m.S.Resolve(ctx, Event{Type: EvScope, Key: sc.ID, Scope: ScopeCluster,
				Title: fmt.Sprintf("Étendue DHCP %s sous son seuil", sc.Name),
				Text:  fmt.Sprintf("L'étendue %s (%s) utilise %d adresses sur %d (%.0f %%).", sc.Name, sc.Network, sc.Used, sc.Size, pct)})
		}
	}
	m.S.Forget(EvScope, keep)
}

func (m *Monitor) checkOtherDHCP(ctx context.Context, list []OtherDHCPState) {
	keep := map[string]bool{}
	for _, o := range list {
		keep[o.ScopeID] = true
		if o.Server == "" {
			m.S.Resolve(ctx, Event{Type: EvOtherDHCP, Key: o.ScopeID, Scope: ScopeCluster, Title: "Plus d'autre serveur DHCP sur " + o.Scope,
				Text: fmt.Sprintf("Aucun appareil de l'étendue %s n'a choisi un autre serveur DHCP depuis 24 heures.", o.Scope)})
			continue
		}
		m.S.Raise(ctx, Event{Type: EvOtherDHCP, Key: o.ScopeID, Scope: ScopeCluster, Severity: SevWarning, Title: "Autre serveur DHCP sur " + o.Scope,
			Text: fmt.Sprintf("L'appareil %s a choisi le serveur DHCP %s, qui n'est pas Leazone, et lui a demandé l'adresse %s (étendue %s). "+
				"Cherchez cette machine (box, routeur, machine virtuelle) et coupez son DHCP.", o.MAC, o.Server, o.Given, o.Scope)})
	}
	m.S.Forget(EvOtherDHCP, keep)
}

func (m *Monitor) checkTLS(ctx context.Context, c CertState) {
	// A certificate given as a file is this node's own: local. The others
	// are replicated: the primary reports them.
	scope := ScopeCluster
	if c.File {
		scope = ScopeLocal
	}
	warn := c.WarnBefore
	if warn == 0 {
		warn = tlsWarn
	}
	left := c.NotAfter.Sub(m.S.now())
	if c.Renewed || c.NotAfter.IsZero() || left >= warn {
		m.S.Resolve(ctx, Event{Type: EvTLS, Key: "https", Scope: scope, Title: "Certificat HTTPS renouvelé",
			Text: "Le certificat HTTPS a été remplacé : il expire le " + c.NotAfter.Format("02/01/2006") + "."})
		return
	}
	text := fmt.Sprintf("Le certificat HTTPS (%s) expire le %s, dans %d jours. Renouvelez-le dans Paramètres > HTTPS.",
		c.Subject, c.NotAfter.Format("02/01/2006"), int(left.Hours()/24))
	sev := SevWarning
	if left <= 0 {
		text = fmt.Sprintf("Le certificat HTTPS (%s) a expiré le %s : les navigateurs refusent la connexion.", c.Subject,
			c.NotAfter.Format("02/01/2006"))
		sev = SevCritical
	}
	m.S.Raise(ctx, Event{Type: EvTLS, Key: "https", Scope: scope, Severity: sev, Title: "Certificat HTTPS bientôt expiré", Text: text})
}

func (m *Monitor) checkLists(ctx context.Context, list []ListState) {
	keep := map[string]bool{}
	for _, l := range list {
		keep[l.ID] = true
		if l.Error != "" {
			m.S.Raise(ctx, Event{Type: EvBlocklist, Key: l.ID, Scope: ScopeLocal, Title: "Liste de blocage pas à jour : " + l.Name,
				Text: fmt.Sprintf("Le nœud %s n'a pas pu mettre à jour la liste %s : %s. L'ancienne version reste utilisée.", m.S.Node, l.Name, l.Error)})
		} else {
			m.S.Resolve(ctx, Event{Type: EvBlocklist, Key: l.ID, Scope: ScopeLocal, Title: "Liste de blocage à jour : " + l.Name,
				Text: fmt.Sprintf("Le nœud %s a de nouveau mis à jour la liste %s.", m.S.Node, l.Name)})
		}
	}
	m.S.Forget(EvBlocklist, keep)
}

// BackupResult reports the result of an automatic backup of this node.
func (s *Service) BackupResult(ctx context.Context, err error) {
	if err != nil {
		s.Raise(ctx, Event{Type: EvBackup, Key: "auto", Scope: ScopeLocal, Title: "Sauvegarde automatique en échec",
			Text: fmt.Sprintf("Le nœud %s n'a pas pu écrire sa sauvegarde automatique : %s.", s.Node, err)})
		return
	}
	s.Resolve(ctx, Event{Type: EvBackup, Key: "auto", Scope: ScopeLocal, Title: "Sauvegarde automatique rétablie",
		Text: fmt.Sprintf("Le nœud %s a de nouveau écrit sa sauvegarde automatique.", s.Node)})
}

// BackupOff forgets a failed automatic backup once they are turned off:
// nothing would ever end its alert.
func (s *Service) BackupOff() {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.states, stateKey(EvBackup, "auto"))
}

// BackupSent reports the result of a copy of the backup to a destination.
func (s *Service) BackupSent(ctx context.Context, id, name string, err error) {
	if err != nil {
		s.Raise(ctx, Event{Type: EvBackup, Key: destKey(id), Scope: ScopeLocal, Title: "Copie de sauvegarde en échec : " + name,
			Text: fmt.Sprintf("Le nœud %s n'a pas pu envoyer sa sauvegarde vers « %s » : %s. Nouvel essai automatique.", s.Node, name, err)})
		return
	}
	s.Resolve(ctx, Event{Type: EvBackup, Key: destKey(id), Scope: ScopeLocal, Title: "Copie de sauvegarde rétablie : " + name,
		Text: fmt.Sprintf("Le nœud %s a de nouveau envoyé sa sauvegarde vers « %s ».", s.Node, name)})
}

// BackupChecked reports whether the last copy of a destination can be restored.
func (s *Service) BackupChecked(ctx context.Context, id, name string, err error) {
	if err != nil {
		s.Raise(ctx, Event{Type: EvBackup, Key: checkKey(id), Scope: ScopeLocal, Severity: SevCritical, Title: "Copie de sauvegarde inutilisable : " + name,
			Text: fmt.Sprintf("Le nœud %s a relu la dernière copie de « %s », et elle ne pourrait pas être restaurée : %s. "+
				"Vérifiez cette destination, puis envoyez une nouvelle copie.", s.Node, name, err)})
		return
	}
	s.Resolve(ctx, Event{Type: EvBackup, Key: checkKey(id), Scope: ScopeLocal, Title: "Copie de sauvegarde de nouveau bonne : " + name,
		Text: fmt.Sprintf("Le nœud %s a relu la dernière copie de « %s » : elle peut être restaurée.", s.Node, name)})
}

// BackupSendStopped forgets a destination that is no longer used.
func (s *Service) BackupSendStopped(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.states, stateKey(EvBackup, destKey(id)))
	delete(s.states, stateKey(EvBackup, checkKey(id)))
}

func checkKey(id string) string { return "check:" + id }

func destKey(id string) string { return "dest:" + id }

// NewVersion tells that a newer release is published. Cluster-wide: the
// primary sends it once.
func (s *Service) NewVersion(ctx context.Context, current, latest, link string) {
	text := fmt.Sprintf("La version %s de Leazone est publiée (installée : %s).", latest, current)
	if link != "" {
		text += " Notes de version : " + link
	}
	s.Notify(ctx, Event{Type: EvUpdate, Key: latest, Scope: ScopeCluster, Severity: SevInfo,
		Title: "Leazone " + latest + " disponible", Text: text})
}

// Failover reason given by the cluster when the primary stopped answering.
const failoverReason = "le primaire ne répond plus"

// ClusterEvent turns a role change of this node (cluster audit actions
// "cluster.primary" and "cluster.stepdown") into a message. Local: the
// node that changes sends it (the other one may be down).
func (s *Service) ClusterEvent(ctx context.Context, action string, details map[string]any) {
	reason, _ := details["reason"].(string)
	switch action {
	case "cluster.primary":
		if reason == failoverReason {
			s.role(ctx, roleEvent{true, Event{Type: EvFailover, Key: "failover", Scope: ScopeLocal, Severity: SevCritical,
				Title: "Bascule : " + s.Node + " est maintenant primaire",
				Text: fmt.Sprintf("Le primaire ne répond plus : le nœud %s a pris le relais (DNS, DHCP, IP virtuelle). "+
					"Vérifiez l'autre nœud.", s.Node)}})
			return
		}
		s.role(ctx, roleEvent{true, Event{Type: EvRole, Key: "role", Scope: ScopeLocal, Title: s.Node + " est maintenant primaire",
			Text: fmt.Sprintf("Le nœud %s est devenu primaire (%s).", s.Node, reason)}})
	case "cluster.stepdown":
		s.role(ctx, roleEvent{false, Event{Type: EvRole, Key: "role", Scope: ScopeLocal, Title: s.Node + " n'est plus primaire",
			Text: fmt.Sprintf("Le nœud %s n'est plus primaire (%s).", s.Node, reason)}})
	}
}
