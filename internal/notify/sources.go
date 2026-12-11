package notify

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnsmgr"
	"github.com/prohand/leazone/internal/modules"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/tlsmgr"
)

// Watched are the components of a node the monitor looks at (nil: not
// watched).
type Watched struct {
	DB       *store.DB
	Cluster  *cluster.Node
	DNS      *dnsmgr.Manager
	DHCP     *dhcpsrv.Engine
	DHCPConf *dhcpconf.Store
	TLS      *tlsmgr.Manager
	Blocking *blocking.Manager
}

// SourcesOf builds the sources of the monitor from the components.
func SourcesOf(w Watched) Sources {
	var src Sources
	if w.Cluster != nil {
		src.Cluster = func() ClusterState {
			h := w.Cluster.Health()
			c := ClusterState{Primary: h.Role == proto.RolePrimary, WitnessMode: h.WitnessMode, WitnessReachable: h.WitnessReachable}
			for _, p := range h.Peers {
				c.Peers = append(c.Peers, PeerState{Key: p.Addr, Name: p.Name, Online: p.Online})
			}
			return c
		}
	}
	if w.DNS != nil {
		src.Forwarders = func(ctx context.Context) ([]ForwarderState, error) {
			fws, err := w.DNS.Store.Forwarders(ctx)
			if err != nil {
				return nil, err
			}
			health := w.DNS.Engine.Health()
			var out []ForwarderState
			for _, f := range fws {
				if !f.Enabled {
					continue
				}
				h, ok := health[f.ID]
				out = append(out, ForwarderState{ID: f.ID, Label: forwarderLabel(f), Checked: ok && h.LastCheckAt != nil,
					Healthy: h.Healthy, Error: h.LastError})
			}
			return out, nil
		}
	}
	if w.DHCP != nil && w.DHCPConf != nil {
		src.Scopes = func(ctx context.Context) ([]ScopeState, error) {
			scopes, err := w.DHCPConf.Scopes(ctx)
			if err != nil {
				return nil, err
			}
			usage := w.DHCP.Usage()
			var out []ScopeState
			for _, sc := range scopes {
				if !sc.Enabled {
					continue
				}
				u := usage[sc.ID]
				out = append(out, ScopeState{ID: sc.ID, Name: sc.Name, Network: sc.Network, Size: u.Size, Used: u.Used,
					Threshold: sc.AlertThreshold})
			}
			return out, nil
		}
	}
	if w.TLS != nil {
		src.TLS = func() CertState {
			i := w.TLS.Info()
			return CertState{Subject: i.Subject, NotAfter: i.NotAfter, Renewed: i.Source == tlsmgr.SourceSelfSigned,
				File: i.Source == tlsmgr.SourceFile}
		}
	}
	if w.Blocking != nil && w.DB != nil {
		src.BlockLists = func(ctx context.Context) ([]ListState, error) {
			mods, err := modules.Get(ctx, w.DB)
			if err != nil || !mods.Blocking {
				return nil, err // module off: nothing to watch
			}
			lists, err := w.Blocking.Store.Lists(ctx)
			if err != nil {
				return nil, err
			}
			var out []ListState
			for _, l := range lists {
				if l.Enabled {
					out = append(out, ListState{ID: l.ID, Name: l.Name, Error: l.Error})
				}
			}
			return out, nil
		}
	}
	return src
}

// forwarderLabel names a forwarder in a message ("udp 9.9.9.9:53", the DoH
// address, with the domain of a conditional forwarder).
func forwarderLabel(f *dnsconf.Forwarder) string {
	l := f.Protocol + " " + net.JoinHostPort(f.Address, strconv.Itoa(f.Port))
	if f.Protocol == dnsconf.ProtoDoH && f.DoHURL != "" {
		l = f.DoHURL
	}
	if d := strings.TrimSuffix(f.Domain, "."); d != "" {
		l += " (pour " + d + ")"
	}
	return l
}
