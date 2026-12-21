package dhcp6

import (
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
)

// A client on the loopback interface asks for its DNS servers.
func TestServerLoopback(t *testing.T) {
	lo := loopbackName(t)
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 here:", err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()

	s := New(port, nil)
	s.Apply(Config{Enabled: true, Interfaces: []string{lo}, DNSServers: []string{"fd00::53"}, Domains: []string{"maison.lan"}, RefreshHours: 1})
	defer s.Close()
	st := s.Status()
	if !st.Listening {
		t.Fatalf("not listening: %+v", st)
	}

	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := infoRequest(t)
	if _, err := c.WriteTo(req.ToBytes(), &net.UDPAddr{IP: net.IPv6loopback, Port: port}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := c.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := dhcpv6.MessageFromBytes(buf[:n])
	if err != nil || rep.Type() != dhcpv6.MessageTypeReply || len(rep.Options.DNS()) != 1 {
		t.Fatalf("reply: %v %v", rep, err)
	}
	// The server counts the reply just after sending it: the client can read
	// the reply before the counter moves.
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		st := s.Status()
		if st.Answered == 1 && st.LastRequest != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status: %+v", st)
		}
	}

	// Turned off: the port is closed.
	s.Apply(Config{Interfaces: []string{lo}})
	if st := s.Status(); st.Listening {
		t.Fatal("still listening")
	}
}

func loopbackName(t *testing.T) string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Name
		}
	}
	t.Skip("no loopback")
	return ""
}
