package dnssrv

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// placeBlocker notes the local address it is told.
type placeBlocker struct {
	nameBlocker
	local *netip.Addr
}

func (b placeBlocker) Filter(_ string, _, local netip.Addr, _ bool) (bool, bool) {
	*b.local = local
	return true, false
}

type linkLocalWriter struct {
	nullWriter
	udp bool
}

func (w *linkLocalWriter) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.ParseIP("fd00::1")} }
func (w *linkLocalWriter) RemoteAddr() net.Addr {
	if w.udp {
		return &net.UDPAddr{IP: net.ParseIP("fe80::5"), Zone: "eth0.30"}
	}
	return &net.TCPAddr{IP: net.ParseIP("fe80::5"), Zone: "eth0.30"}
}

// The blocker is told the interface of a link-local client.
func TestLinkLocalClientInterface(t *testing.T) {
	var local netip.Addr
	e := New(quiet, 0)
	e.SetBlocker(placeBlocker{"", &local})
	st := dnsconf.DefaultSettings()
	st.RecursionNetworks = []string{"fe80::/10"}
	e.Load(nil, nil, []*dnsconf.Forwarder{fwd("f", "", "udp", "127.0.0.1", 1)}, st)
	for _, udp := range []bool{true, false} {
		local = netip.Addr{}
		e.ServeDNS(&linkLocalWriter{udp: udp}, new(dns.Msg).SetQuestion("x.example.", dns.TypeA))
		if local.Zone() != "eth0.30" {
			t.Fatalf("udp=%v: %q", udp, local)
		}
	}
}
