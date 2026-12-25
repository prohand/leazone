package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Scope tells which node sends an event in a cluster.
//
// Cluster-wide events describe a state both nodes share (replicated DHCP
// leases, the replicated certificate, the witness lease held by the
// primary): only the primary sends them, so the administrator gets one
// message, not two. Node-local events are seen by one node only, or must
// be sent even when the primary is gone (this node lost its peer, its own
// forwarders, block list downloads and automatic backups, its own role
// change): the node that sees them sends them, and the message names it.
// On a single node everything is sent. An isolated node (no primary
// anywhere) sends only its local events.
type Scope int

const (
	ScopeLocal Scope = iota
	ScopeCluster
)

// Severities.
const (
	SevWarning  = "warning"
	SevCritical = "critical"
	SevInfo     = "info"
	SevResolved = "resolved"
)

// Event is something to tell the administrators.
type Event struct {
	Type string // EvFailover...
	// Key identifies the subject within the type (scope ID, forwarder
	// ID...): the cooldown and the "resolved" message work per key.
	Key      string
	Scope    Scope
	Severity string // SevWarning by default
	Title    string
	Text     string
}

// Message is what the channels send.
type Message struct {
	Event    string    `json:"event"`
	Key      string    `json:"key"`
	Severity string    `json:"severity"`
	Resolved bool      `json:"resolved"`
	Title    string    `json:"title"`
	Text     string    `json:"message"`
	Node     string    `json:"node"`
	Time     time.Time `json:"time"`
}

// state is the memory of one event key (this node only, lost at restart:
// a problem still there after a restart is reported again).
type state struct {
	active   bool      // the problem is there (last report)
	notified bool      // its message was sent (a "resolved" one will follow)
	lastSent time.Time // last problem message, for the cooldown
}

func stateKey(typ, key string) string { return typ + "|" + key }

func (s *Service) st(k string) *state {
	if s.states == nil {
		s.states = map[string]*state{}
	}
	st := s.states[k]
	if st == nil {
		st = &state{}
		s.states[k] = st
	}
	return st
}

// mayCluster reports whether this node sends cluster-wide events.
func (s *Service) mayCluster() bool { return s.Primary == nil || s.Primary() }

// allowed tells whether an event may be sent now by this node, and returns
// the settings to send it with.
func (s *Service) allowed(ctx context.Context, ev Event) (config, bool) {
	if ev.Scope == ScopeCluster && !s.mayCluster() {
		return config{}, false
	}
	c, err := s.load(ctx)
	if err != nil {
		s.Log.Warn("notifications: settings unreadable", "err", err)
		return config{}, false
	}
	if !c.enabled(ev.Type) || !hasEnabled(c) {
		return config{}, false
	}
	return c, true
}

func hasEnabled(c config) bool {
	for _, ch := range c.Channels {
		if ch.Enabled {
			return true
		}
	}
	return false
}

// Raise reports a problem that lasts (call it at every check while it is
// there). It is sent once, unless the cooldown since the previous message
// of the same key has not passed: then it is sent when the cooldown ends,
// if it is still there. Resolve sends the end of the problem.
func (s *Service) Raise(ctx context.Context, ev Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st(stateKey(ev.Type, ev.Key))
	st.active = true
	if st.notified {
		return
	}
	c, ok := s.allowed(ctx, ev)
	if !ok {
		return
	}
	now := s.now()
	if !st.lastSent.IsZero() && now.Sub(st.lastSent) < c.cooldown() {
		return
	}
	st.notified, st.lastSent = true, now
	s.dispatch(c, s.message(ev, false))
}

// Resolve reports that a problem raised before is over. The message is
// only sent when the problem was (text: what is back to normal).
func (s *Service) Resolve(ctx context.Context, ev Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.states[stateKey(ev.Type, ev.Key)]
	if st == nil || !st.active {
		return
	}
	st.active = false
	if !st.notified {
		return
	}
	st.notified = false
	if c, ok := s.allowed(ctx, ev); ok {
		s.dispatch(c, s.message(ev, true))
	}
}

// Forget drops the memory of the keys of a type that are not in keep (a
// deleted scope or forwarder), without any message.
func (s *Service) Forget(typ string, keep map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.states {
		t, key, _ := strings.Cut(k, "|")
		if t == typ && !keep[key] {
			delete(s.states, k)
		}
	}
}

// Notify sends a one-off event (a new device), at most once per cooldown
// for the same key, and tells whether it was.
func (s *Service) Notify(ctx context.Context, ev Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.allowed(ctx, ev)
	return ok && s.once(c, ev, stateKey(ev.Type, ev.Key))
}

// once sends ev unless the cooldown of the state k has not passed (s.mu held).
func (s *Service) once(c config, ev Event, k string) bool {
	st := s.st(k)
	now := s.now()
	if !st.lastSent.IsZero() && now.Sub(st.lastSent) < c.cooldown() {
		return false
	}
	st.lastSent = now
	s.dispatch(c, s.message(ev, false))
	return true
}

// roleEvent is a change of role of this node.
type roleEvent struct {
	primary bool
	ev      Event
}

// role sends a change of role. Each direction has its own cooldown, so that a
// switch and the way back are both told. Past that, the change is kept for
// tellRole: a node that goes back and forth sends a few messages only, but the
// last one always gives its real role.
func (s *Service) role(ctx context.Context, e roleEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.heldRole = &e
	s.sendRole(ctx)
}

// tellRole sends the change of role kept by the cooldown, once it has passed,
// if the last message says something else.
func (s *Service) tellRole(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heldRole != nil && s.toldRole != nil && *s.toldRole == s.heldRole.primary {
		s.heldRole = nil
	}
	if s.heldRole != nil {
		s.sendRole(ctx)
	}
}

func (s *Service) sendRole(ctx context.Context) {
	e := *s.heldRole
	c, ok := s.allowed(ctx, e.ev)
	if !ok {
		s.heldRole, s.toldRole = nil, nil
		return
	}
	if s.once(c, e.ev, fmt.Sprintf("%s|%v", stateKey(e.ev.Type, e.ev.Key), e.primary)) {
		s.heldRole, s.toldRole = nil, &e.primary
	}
}

func (s *Service) message(ev Event, resolved bool) Message {
	m := Message{Event: ev.Type, Key: ev.Key, Severity: ev.Severity, Resolved: resolved, Title: ev.Title, Text: ev.Text,
		Node: s.Node, Time: s.now().UTC()}
	if m.Severity == "" {
		m.Severity = SevWarning
	}
	if resolved {
		m.Severity = SevResolved
	}
	return m
}

// ErrUnknownChannel is returned by Test for an id that is not saved.
var ErrUnknownChannel = errors.New("canal inconnu : enregistrez-le d'abord")

// Test sends a test message to one saved channel (enabled or not) and
// returns the error of the delivery. Only saved channels can be tested: a
// saved secret is never sent to an address that was not saved with it.
func (s *Service) Test(ctx context.Context, id string) (string, error) {
	c, err := s.load(ctx)
	if err != nil {
		return "", err
	}
	for _, ch := range c.Channels {
		if ch.ID != id {
			continue
		}
		m := Message{Event: "test", Key: "test", Severity: SevInfo, Title: "Test de notification Leazone",
			Text: fmt.Sprintf("Ce message de test confirme que le canal « %s » fonctionne.", ch.Name), Node: s.Node,
			Time: s.now().UTC()}
		ctx, cancel := context.WithTimeout(ctx, sendTimeout)
		defer cancel()
		return ch.Name, s.send(ctx, ch, m)
	}
	return "", ErrUnknownChannel
}

// send delivers m through one channel.
func (s *Service) send(ctx context.Context, ch storedChannel, m Message) error {
	secret := ""
	if ch.SecretEnc != "" {
		raw, err := s.Box.Open(ch.SecretEnc, aad(ch.ID))
		if err != nil {
			return fmt.Errorf("secret illisible : enregistrez-le de nouveau (%w)", err)
		}
		secret = string(raw)
	}
	switch ch.Type {
	case TypeWebhook:
		return s.sendWebhook(ctx, ch.ChannelFields, secret, m)
	case TypeNtfy:
		return s.sendNtfy(ctx, ch.ChannelFields, secret, m)
	case TypeEmail:
		return s.sendEmail(ctx, ch.ChannelFields, secret, m)
	case TypeSyslog:
		return s.sendSyslog(ctx, ch.ChannelFields, m)
	}
	return fmt.Errorf("type de canal inconnu %q", ch.Type)
}
