package dhcpsrv

import (
	"strings"
	"time"
	"unicode"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// Event is a DHCP event for the logs.
type Event struct {
	Time      time.Time
	Kind      string // offer, ack, nak, release, decline, expire, ignored
	MAC       string
	IP        string
	Hostname  string
	ScopeID   string
	ScopeName string
	Interface string
	Relay     string
	Detail    string
}

// ignoredEvery is the minimum interval between two "ignored" events of a
// client (entries older than that are purged by Sweep).
const ignoredEvery = time.Minute

// Version changes each time a lease changes (live views).
func (e *Engine) Version() uint64 { return e.version.Load() }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// emit reports what Handle did with a packet (ignored: why a request of
// a client this node serves got no answer).
func (e *Engine) emit(p Packet, r *Reply, ignored string) {
	m := p.Msg
	if m.OpCode != dhcpv4.OpcodeBootRequest {
		return
	}
	mt := m.MessageType()
	ev := Event{Time: e.Now(), MAC: m.ClientHWAddr.String(), Hostname: cleanHostname(m.HostName())}
	if gi := ipOf(m.GatewayIPAddr); gi.IsValid() && !gi.IsUnspecified() {
		ev.Relay = gi.String()
	}
	e.mu.Lock()
	s := e.renewScope(p) // same choice as handle
	if s == nil {
		s, _ = e.selectScope(p)
	}
	if s == nil && ev.Relay != "" && ignored == "" {
		_, ignored = e.relayScope(p, ipOf(m.GatewayIPAddr))
	}
	it, ok := e.ifaces[p.IfIndex]
	if ok {
		ev.Interface = it.Name
		if s == nil && ev.Relay == "" && e.dhcpOn[it.Name] && e.directScope(it) != nil {
			ignored = "demande envoyée depuis un autre réseau (" + p.Src.String() + ")"
		}
	}
	e.mu.Unlock()
	if s != nil {
		ev.ScopeID, ev.ScopeName = s.ID, s.Name
	}
	switch {
	case r != nil:
		ev.IP = ipOf(r.Msg.YourIPAddr).String()
		switch r.Msg.MessageType() {
		case dhcpv4.MessageTypeOffer:
			ev.Kind = "offer"
		case dhcpv4.MessageTypeAck:
			ev.Kind = "ack"
		case dhcpv4.MessageTypeNak:
			ev.Kind = "nak"
			want := ipOf(m.RequestedIPAddress())
			if !want.IsValid() || want.IsUnspecified() {
				want = ipOf(m.ClientIPAddr)
			}
			ev.IP = want.String()
			ev.Detail = "adresse demandée refusée"
			if msg := r.Msg.Message(); msg != "" {
				ev.Detail = msg
			}
		default:
			return
		}
	case ignored == "" && mt == dhcpv4.MessageTypeRelease:
		ev.Kind, ev.IP = "release", ipOf(m.ClientIPAddr).String()
	case ignored == "" && mt == dhcpv4.MessageTypeDecline:
		ev.Kind, ev.IP = "decline", ipOf(m.RequestedIPAddress()).String()
		ev.Detail = "le client a détecté un conflit d'adresse"
	case ignored != "" && (mt == dhcpv4.MessageTypeRelease || mt == dhcpv4.MessageTypeDecline),
		(s == nil || ignored != "") && (mt == dhcpv4.MessageTypeDiscover || mt == dhcpv4.MessageTypeRequest):
		// Explain why a client gets nothing, at most once a minute per MAC.
		if last, ok := e.ignored.Load(ev.MAC); ok && ev.Time.Sub(last.(time.Time)) < ignoredEvery {
			return
		}
		e.ignored.Store(ev.MAC, ev.Time)
		ev.Kind = "ignored"
		switch mt {
		case dhcpv4.MessageTypeRelease:
			ev.IP = ipOf(m.ClientIPAddr).String()
		case dhcpv4.MessageTypeDecline:
			ev.IP = ipOf(m.RequestedIPAddress()).String()
		}
		if ignored != "" {
			ev.Detail = ignored
		} else if ev.Relay != "" {
			ev.Detail = "aucune étendue pour le relais " + ev.Relay
		} else {
			ev.Detail = "aucune étendue sur cette interface (ou DHCP désactivé)"
		}
	default:
		return // not ours (other node in HA) or nothing to report
	}
	if ev.IP == "invalid IP" {
		ev.IP = ""
	}
	e.OnEvent(ev)
}

// cleanHostname makes the host name a client sends safe to store and show:
// valid UTF-8 without control characters, at most 64 characters (it is
// written by the client and read in logs, exports and terminals).
func cleanHostname(h string) string {
	h = strings.ToValidUTF8(h, "")
	h = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, h)
	if r := []rune(h); len(r) > 64 {
		h = string(r[:64])
	}
	return strings.TrimSpace(h)
}
