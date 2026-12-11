package dnsupdate

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A second TSIG record naming a wider key, after a valid signature made
// with a narrow key, must not give the rights of the wider key (miekg/dns
// verifies the first TSIG, IsTsig returns the last one).
func TestUpdateSecondTSIGRefused(t *testing.T) {
	e := newEnv(t)
	sec, _ := base64.StdEncoding.DecodeString(e.acme)
	// Attacker holds only the "acme" key (TXT _acme-challenge only).
	// Build header with ARCOUNT=1 (what the server sees after stripTsig decrements 2->1)
	// so: pack with one dummy extra? Simpler: sign by hand.
	now := time.Now().Unix()
	// Pack the message without TSIG but with ARCOUNT=1 in header.
	m2 := update("maison.lan")
	m2.Id = 1234
	m2.Insert([]dns.RR{rr(t, "evil.maison.lan. 300 IN A 6.6.6.6")})
	body, _ := m2.Pack()
	binary.BigEndian.PutUint16(body[10:], 1) // what the verifier will see
	// TSIG variables buffer like miekg tsigBuffer.
	tsig := &dns.TSIG{Hdr: dns.RR_Header{Name: "acme.maison.lan.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA512, Fudge: 300, TimeSigned: uint64(now)}
	vars := make([]byte, 0, 256)
	nm := make([]byte, 255)
	n, _ := dns.PackDomainName("acme.maison.lan.", nm, 0, nil, false)
	vars = append(vars, nm[:n]...)
	vars = append(vars, 0, 255, 0, 0, 0, 0) // class ANY, ttl 0
	n, _ = dns.PackDomainName(dns.HmacSHA512, nm, 0, nil, false)
	vars = append(vars, nm[:n]...)
	ts := make([]byte, 10)
	ts[0] = byte(now >> 40)
	ts[1] = byte(now >> 32)
	binary.BigEndian.PutUint32(ts[2:], uint32(now))
	binary.BigEndian.PutUint16(ts[6:], 300)
	vars = append(vars, ts[:8]...)
	vars = append(vars, 0, 0, 0, 0) // error, otherlen
	h := hmac.New(sha512.New, sec)
	h.Write(body)
	h.Write(vars)
	tsig.MAC = hex.EncodeToString(h.Sum(nil))
	tsig.MACSize = uint16(len(tsig.MAC) / 2)
	tsig.OrigId = 1234
	// Second, forged TSIG naming the privileged key "full".
	forged := &dns.TSIG{Hdr: dns.RR_Header{Name: "full.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA256, Fudge: 300, TimeSigned: uint64(now), MAC: "00112233", MACSize: 4, OrigId: 1234}
	buf := make([]byte, 1024)
	off1, _ := dns.PackRR(tsig, buf, 0, nil, false)
	off2, _ := dns.PackRR(forged, buf, off1, nil, false)
	pkt := append([]byte{}, body...)
	binary.BigEndian.PutUint16(pkt[10:], 2)
	pkt = append(pkt, buf[:off2]...)
	conn, _ := net.Dial("udp", e.addr)
	defer conn.Close()
	conn.Write(pkt)
	rb := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	k, err := conn.Read(rb)
	if err != nil {
		t.Fatal(err)
	}
	var r dns.Msg
	r.Unpack(rb[:k])
	if r.Rcode == dns.RcodeSuccess || len(e.records("evil", "A")) != 0 {
		t.Fatalf("update accepted with the rights of the forged key: %s", dns.RcodeToString[r.Rcode])
	}
}
