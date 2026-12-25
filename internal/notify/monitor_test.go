package notify

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// monitored returns a service sending to a webhook, its clock and a monitor.
func monitored(t *testing.T) (*Service, *hook, *time.Time, *Monitor) {
	s := newService(t)
	h := newHook(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	if _, err := s.Save(context.Background(), Input{Channels: []ChannelInput{webhookInput(h.srv.URL, "", "")}}); err != nil {
		t.Fatal(err)
	}
	return s, h, &now, &Monitor{S: s}
}

func events(h *hook) []string {
	var out []string
	for _, b := range h.got() {
		e := b.Event + ":" + b.Key
		if b.Resolved {
			e += ":resolved"
		}
		out = append(out, e)
	}
	return out
}

// same compares two lists of events in any order (deliveries run in parallel).
func same(a, b []string) bool {
	a, b = slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestMonitorForwardersAndScopes(t *testing.T) {
	s, h, now, m := monitored(t)
	ctx := context.Background()
	fwd := []ForwarderState{{ID: "f1", Label: "udp 9.9.9.9:53", Checked: true, Healthy: false, Error: "délai dépassé"},
		{ID: "f2", Label: "udp 1.1.1.1:53"}} // never checked: ignored
	scopes := []ScopeState{{ID: "s1", Name: "LAN", Network: "10.0.0.0/24", Size: 100, Used: 85, Threshold: 80},
		{ID: "s2", Name: "IoT", Size: 100, Used: 10, Threshold: 80}}
	m.Src = Sources{
		Forwarders: func(context.Context) ([]ForwarderState, error) { return fwd, nil },
		Scopes:     func(context.Context) ([]ScopeState, error) { return scopes, nil },
	}
	m.Check(ctx)
	s.Wait()
	// The scope at once, the forwarder only after 2 minutes down.
	if got := events(h); !same(got, []string{"dhcp.scope:s1"}) {
		t.Fatalf("first check: %v", got)
	}
	s.Wait()
	*now = now.Add(time.Minute)
	m.Check(ctx)
	s.Wait()
	*now = now.Add(61 * time.Second)
	m.Check(ctx)
	s.Wait()
	if got := events(h); !same(got, []string{"dhcp.scope:s1", "dns.forwarder:f1"}) {
		t.Fatalf("after 2 min: %v", got)
	}
	// A short failure is not reported; recovery is.
	fwd[0].Healthy, scopes[0].Used = true, 50
	m.Check(ctx)
	fwd[0].Healthy = false
	s.Wait()
	*now = now.Add(time.Minute)
	m.Check(ctx)
	s.Wait()
	if got := events(h); !same(got, []string{"dhcp.scope:s1", "dns.forwarder:f1", "dns.forwarder:f1:resolved", "dhcp.scope:s1:resolved"}) {
		t.Fatalf("recovery: %v", got)
	}
	if body := h.got()[0]; body.Severity != SevWarning || body.Node != "dns1" {
		t.Fatalf("scope message: %+v", body)
	}
}

func TestMonitorClusterAndTLS(t *testing.T) {
	s, h, now, m := monitored(t)
	ctx := context.Background()
	cs := ClusterState{Primary: true, WitnessMode: "container", WitnessReachable: true,
		Peers: []PeerState{{Key: "https://dns2:7443", Name: "dns2", Online: true}}}
	cert := CertState{Subject: "dns.example.org", NotAfter: now.Add(30 * 24 * time.Hour)}
	m.Src = Sources{Cluster: func() ClusterState { return cs }, TLS: func() CertState { return cert }}
	m.Check(ctx)
	cs.Peers[0].Online, cs.WitnessReachable = false, false
	cert.NotAfter = now.Add(10 * 24 * time.Hour)
	m.Check(ctx)
	s.Wait()
	*now = now.Add(time.Minute)
	m.Check(ctx)
	s.Wait()
	if got := events(h); !same(got, []string{"tls.expiry:https", "cluster.peer:https://dns2:7443", "cluster.witness:witness"}) {
		t.Fatalf("problems: %v", got)
	}
	// The secondary does not watch the witness (stale state); the
	// certificate was renewed.
	cs.Primary = false
	cs.Peers[0].Online = true
	cert.NotAfter = now.Add(90 * 24 * time.Hour)
	m.Check(ctx)
	s.Wait()
	if got := events(h); !same(got, []string{"tls.expiry:https", "cluster.peer:https://dns2:7443", "cluster.witness:witness",
		"cluster.peer:https://dns2:7443:resolved", "tls.expiry:https:resolved"}) {
		t.Fatalf("secondary: %v", got)
	}
	// A self-signed certificate renews itself: never reported.
	cert = CertState{Renewed: true, NotAfter: now.Add(time.Hour)}
	m.Check(ctx)
	s.Wait()
	if n := len(h.got()); n != 5 {
		t.Fatalf("self-signed: %v", events(h))
	}
}

func TestRoleAndBackupEvents(t *testing.T) {
	s, h, _, _ := monitored(t)
	ctx := context.Background()
	s.Primary = func() bool { return false }
	s.ClusterEvent(ctx, "cluster.primary", map[string]any{"reason": failoverReason, "epoch": 3})
	s.ClusterEvent(ctx, "cluster.stepdown", map[string]any{"reason": "le témoin a donné le rôle à un autre nœud"})
	s.ClusterEvent(ctx, "cluster.conflicts", map[string]any{"count": 2})
	s.BackupResult(ctx, errors.New("disque plein"))
	s.BackupResult(ctx, errors.New("disque plein"))
	s.BackupResult(ctx, nil)
	s.Wait()
	if got := events(h); !same(got, []string{"cluster.failover:failover", "cluster.role:role", "backup.failed:auto",
		"backup.failed:auto:resolved"}) {
		t.Fatalf("events: %v", got)
	}
	for _, b := range h.got() {
		if b.Event == EvFailover && b.Severity != SevCritical {
			t.Fatalf("failover: %+v", b)
		}
	}
}

func TestMonitorNewDevices(t *testing.T) {
	s, h, _, m := monitored(t)
	ctx := context.Background()
	var fresh []DeviceState
	m.Src = Sources{NewDevices: func(context.Context) ([]DeviceState, error) { return fresh, nil }}
	fresh = []DeviceState{{MAC: "aa:bb:cc:00:00:02", IP: "10.0.0.11", Hostname: "tel", Scope: "Maison"}}

	// Off until the admin turns it on.
	m.Check(ctx)
	s.Wait()
	if got := events(h); len(got) != 0 {
		t.Fatalf("off by default: %v", got)
	}
	if _, err := s.Save(ctx, Input{Channels: []ChannelInput{webhookInput(h.srv.URL, "", "")}, Events: map[string]bool{EvDevice: true}}); err != nil {
		t.Fatal(err)
	}
	m.Check(ctx)
	s.Wait()
	if got := events(h); !same(got, []string{"dhcp.device:aa:bb:cc:00:00:02"}) {
		t.Fatalf("one device: %v", got)
	}
	if b := h.got()[0]; b.Title != "Nouvel appareil : tel" || !strings.Contains(b.Text, "10.0.0.11 dans l'étendue Maison") {
		t.Fatalf("message: %+v", b)
	}
	// Many at once: one message.
	fresh = nil
	for i := range 8 {
		fresh = append(fresh, DeviceState{MAC: fmt.Sprintf("aa:bb:cc:00:01:%02x", i)})
	}
	m.Check(ctx)
	s.Wait()
	if got := events(h); len(got) != 2 || got[1] != "dhcp.device:many" {
		t.Fatalf("many: %v", got)
	}
	// Others right after: reported too, the cooldown does not apply.
	for i := range fresh {
		fresh[i].MAC = fmt.Sprintf("aa:bb:cc:00:02:%02x", i)
	}
	m.Check(ctx)
	s.Wait()
	if got := events(h); len(got) != 3 || got[2] != "dhcp.device:many" {
		t.Fatalf("second batch: %v", got)
	}
}

// A short-lived certificate has its own warning delay.
func TestMonitorShortLivedCertificate(t *testing.T) {
	s, h, now, m := monitored(t)
	ctx := context.Background()
	cert := CertState{NotAfter: now.Add(6 * 24 * time.Hour), WarnBefore: 24 * time.Hour}
	m.Src = Sources{TLS: func() CertState { return cert }}
	m.Check(ctx)
	s.Wait()
	if got := events(h); len(got) != 0 {
		t.Fatalf("too early: %v", got)
	}
	s.Wait()
	*now = now.Add(5*24*time.Hour + time.Hour)
	m.Check(ctx)
	s.Wait()
	if got := events(h); !same(got, []string{"tls.expiry:https"}) {
		t.Fatalf("not reported: %v", got)
	}
}

// A witness that answers but no longer confirms the role: the alert says why.
func TestMonitorWitnessRefusal(t *testing.T) {
	s, h, now, m := monitored(t)
	ctx := context.Background()
	m.Src = Sources{Cluster: func() ClusterState {
		return ClusterState{Primary: true, WitnessMode: "container", WitnessRefusal: "témoin : écriture impossible"}
	}}
	m.Check(ctx)
	*now = now.Add(10 * time.Minute)
	m.Check(ctx)
	s.Wait()
	got := h.got()
	if len(got) != 1 || !strings.Contains(got[0].Text, "écriture impossible") || strings.Contains(got[0].Text, "joindre") {
		t.Fatalf("alerts: %+v", got)
	}
}
