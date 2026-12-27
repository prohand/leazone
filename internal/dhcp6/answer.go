package dhcp6

import (
	"net"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
)

// Info is what the clients receive.
type Info struct {
	DNS     []net.IP
	Domains []string
	Refresh time.Duration
}

// Reasons a packet gets no answer (counted in the status).
const (
	IgnoredStateful = "stateful" // Solicit, Request...: see Engine
	IgnoredOther    = "other"    // for another server, with IA options, unknown type
	IgnoredBad      = "invalid"  // unreadable packet
)

// Answer builds the reply to a received packet: nil and a reason when there
// is nothing to answer. Information-Request is answered, directly or through
// relays (Relay-Forward -> Relay-Reply).
func Answer(data []byte, serverID dhcpv6.DUID, info Info) (dhcpv6.DHCPv6, string) {
	pkt, err := dhcpv6.FromBytes(data)
	if err != nil {
		return nil, IgnoredBad
	}
	return answerInfo(pkt, serverID, info)
}

func answerInfo(pkt dhcpv6.DHCPv6, serverID dhcpv6.DUID, info Info) (dhcpv6.DHCPv6, string) {
	msg, err := pkt.GetInnerMessage()
	if err != nil {
		return nil, IgnoredBad
	}
	switch msg.Type() {
	case dhcpv6.MessageTypeInformationRequest:
	case dhcpv6.MessageTypeSolicit, dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind,
		dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
		return nil, IgnoredStateful
	default:
		return nil, IgnoredOther
	}
	// RFC 8415 §16.12: discard an Information-Request for another server or
	// with address options.
	if sid := msg.Options.ServerID(); sid != nil && (serverID == nil || !sid.Equal(serverID)) {
		return nil, IgnoredOther
	}
	if msg.GetOneOption(dhcpv6.OptionIANA) != nil || msg.GetOneOption(dhcpv6.OptionIATA) != nil || msg.GetOneOption(dhcpv6.OptionIAPD) != nil {
		return nil, IgnoredOther
	}

	rep := &dhcpv6.Message{MessageType: dhcpv6.MessageTypeReply, TransactionID: msg.TransactionID}
	if cid := msg.GetOneOption(dhcpv6.OptionClientID); cid != nil {
		rep.AddOption(cid)
	}
	if serverID != nil {
		dhcpv6.WithServerID(serverID)(rep)
	}
	if len(info.DNS) > 0 {
		dhcpv6.WithDNS(info.DNS...)(rep)
	}
	if len(info.Domains) > 0 {
		dhcpv6.WithDomainSearchList(info.Domains...)(rep)
	}
	if info.Refresh > 0 {
		dhcpv6.WithInformationRefreshTime(info.Refresh)(rep)
	}
	return wrap(pkt, rep)
}

// wrap sends a reply back through the relays the request came by.
func wrap(pkt dhcpv6.DHCPv6, rep *dhcpv6.Message) (dhcpv6.DHCPv6, string) {
	if relay, ok := pkt.(*dhcpv6.RelayMessage); ok {
		out, err := dhcpv6.NewRelayReplFromRelayForw(relay, rep)
		if err != nil {
			return nil, IgnoredBad
		}
		echoRelayPort(relay, out)
		return out, ""
	}
	return rep, ""
}

// echoRelayPort copies the Relay Source Port option of each relay in the reply
// for it: without it, a relay does not know which port the next one listens on
// (RFC 8357 §5.2).
func echoRelayPort(relay *dhcpv6.RelayMessage, reply dhcpv6.DHCPv6) {
	for relay != nil {
		out, ok := reply.(*dhcpv6.RelayMessage)
		if !ok {
			return
		}
		if o := relay.GetOneOption(dhcpv6.OptionRelayPort); o != nil {
			out.AddOption(o)
		}
		relay, _ = relay.Options.RelayMessage().(*dhcpv6.RelayMessage)
		reply = out.Options.RelayMessage()
	}
}

// ownRelayPort tells whether a relay listens on the port it sends from
// (RFC 8357), and not on the one of the relays.
func ownRelayPort(pkt dhcpv6.DHCPv6) bool {
	relay, ok := pkt.(*dhcpv6.RelayMessage)
	return ok && relay.GetOneOption(dhcpv6.OptionRelayPort) != nil
}
