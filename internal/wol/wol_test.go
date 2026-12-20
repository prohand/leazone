package wol

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPacket(t *testing.T) {
	p, err := Packet("aa:bb:cc:dd:ee:ff")
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 102 {
		t.Fatalf("len = %d, want 102", len(p))
	}
	if !bytes.Equal(p[:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("header = %x", p[:6])
	}
	mac := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	for i := range 16 {
		if !bytes.Equal(p[6+i*6:12+i*6], mac) {
			t.Fatalf("repeat %d = %x", i, p[6+i*6:12+i*6])
		}
	}
	for _, bad := range []string{"", "zz:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee", "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01"} {
		if _, err := Packet(bad); err == nil {
			t.Errorf("Packet(%q) accepted", bad)
		}
	}
}

func TestBroadcast(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.20.0/24": "192.168.20.255",
		"10.1.2.3/16":     "10.1.255.255",
		"172.16.0.0/30":   "172.16.0.3",
		"2001:db8::/64":   "255.255.255.255",
	} {
		if got := Broadcast(netip.MustParsePrefix(in)).String(); got != want {
			t.Errorf("Broadcast(%s) = %s, want %s", in, got, want)
		}
	}
	if got := Broadcast(netip.Prefix{}).String(); got != "255.255.255.255" {
		t.Errorf("Broadcast(invalid) = %s", got)
	}
}

func TestSendLoopback(t *testing.T) {
	// Port 9 needs no privilege to send to, but receiving needs a listener on it:
	// check the bytes on a high port instead, through the same code path.
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	pkt, _ := Packet("01:02:03:04:05:06")
	conn, err := net.DialUDP("udp4", nil, l.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	buf := make([]byte, 200)
	_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := l.ReadFromUDP(buf)
	if err != nil || n != 102 || !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("read %d bytes, err %v", n, err)
	}
	// And Send itself must not fail on loopback.
	if err := Send(context.Background(), "01:02:03:04:05:06", netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
}
