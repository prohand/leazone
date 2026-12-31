package dhcpsrv

import (
	"log/slog"
	"net/netip"
	"time"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// Another DHCP server on a network breaks it: its clients get a wrong gateway
// or addresses in use. Clients name the server they chose in the request they
// broadcast, so it is seen without sending anything. The other node is a server
// too, with an address of its own on each network: a lease it gave arrives
// within seconds, a client without one was served by someone else.

const (
	// chosenWait is how long the lease of the other node has to arrive.
	chosenWait = 30 * time.Second
	// maxChosen bounds the requests kept meanwhile, for each scope: anyone can
	// send them, and one is enough.
	maxChosen = 32
	// otherKept is how long a server is reported after the last client it had.
	otherKept = 24 * time.Hour
)

// OtherServer is a DHCP server that is not of this cluster.
type OtherServer struct {
	ScopeID string
	Server  netip.Addr
	MAC     string // client that chose it
	Given   netip.Addr
	At      time.Time
}

type chosen struct {
	OtherServer
	cid string
}

// chose notes the server chosen by a client (e.mu held).
func (e *Engine) chose(p Packet, s *scopeRT, sid, want netip.Addr, mac, cid string) {
	// A relay may put its own address there.
	if p.renewing || !want.IsValid() || want.IsUnspecified() || e.own[sid] || e.fixed[sid] || sid == ipOf(p.Msg.GatewayIPAddr) {
		return
	}
	l := e.chosen[s.ID]
	for _, c := range l {
		if c.MAC == mac && c.Server == sid {
			return
		}
	}
	if len(l) >= maxChosen {
		return
	}
	if e.chosen == nil {
		e.chosen = map[string][]chosen{}
	}
	e.chosen[s.ID] = append(l, chosen{OtherServer{ScopeID: s.ID, Server: sid, MAC: mac, Given: want, At: e.Now()}, cid})
}

// OtherServers returns the other DHCP server last seen on each network. synced
// tells whether the leases of the other node arrive (true without one): while
// they do not, nothing can be said of a server.
func (e *Engine) OtherServers(synced bool) []OtherServer {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !synced {
		e.chosen = nil
	}
	now := e.Now()
	for id, l := range e.chosen {
		var wait []chosen
		for _, c := range l {
			if e.scopes[id] == nil {
				break
			}
			if since := now.Sub(c.At); since >= 0 && since < chosenWait {
				wait = append(wait, c)
				continue
			}
			if x := e.leases[id][dhcpconf.U32(c.Given)]; x != nil && x.sameClient(c.MAC, c.cid) && !x.Ends.Before(c.At) {
				continue // given by the other node
			}
			// Given by it too, then found in use by the client: the conflict that
			// replaces the lease does not tell whose it was.
			if x := e.leases[id][dhcpconf.U32(c.Given)]; x != nil && x.State == StateDeclined && x.Owner != e.NodeID &&
				x.Starts.After(c.At.Add(-SameAnswer)) {
				continue
			}
			if old, known := e.others[id]; !known || old.Server != c.Server {
				e.logs.Log(slog.LevelWarn, "another DHCP server answers on this network", "scope", e.scopes[id].Name, "server", c.Server, "mac", c.MAC, "ip", c.Given)
			}
			if e.others == nil {
				e.others = map[string]OtherServer{}
			}
			e.others[id] = c.OtherServer
		}
		if len(wait) == 0 {
			delete(e.chosen, id)
		} else {
			e.chosen[id] = wait
		}
	}
	var out []OtherServer
	for id, o := range e.others {
		if e.scopes[id] == nil || now.Sub(o.At) >= otherKept {
			delete(e.others, id)
			continue
		}
		out = append(out, o)
	}
	return out
}
