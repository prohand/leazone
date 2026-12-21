package dnsxfr

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnssrv"
)

const zone = "maison.lan."

var key = &dnssrv.TSIGKey{ID: "k", Transfer: true, Name: "copie.", Algorithm: dns.HmacSHA256, Secret: []byte("0123456789abcdef0123456789abcdef")}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func soa(t *testing.T, serial int) dns.RR {
	return rr(t, fmt.Sprintf("%s 300 IN SOA ns.maison.lan. a.maison.lan. %d 3600 600 86400 60", zone, serial))
}

// msg is one message of a fake server.
type msg struct {
	rrs      []dns.RR
	unsigned bool
	forged   bool // changed after the signature
	rcode    int
}

// fakeServer answers one request with the given messages, signed with k when
// the request is. An unsigned message is covered by the next signature.
func fakeServer(t *testing.T, k *dnssrv.TSIGKey, msgs []msg) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var l [2]byte
		_, _ = io.ReadFull(c, l[:])
		raw := make([]byte, binary.BigEndian.Uint16(l[:]))
		_, _ = io.ReadFull(c, raw)
		q := new(dns.Msg)
		if q.Unpack(raw) != nil {
			return
		}
		mac := ""
		if ts := q.IsTsig(); ts != nil {
			mac = ts.MAC
		}
		var pending []byte
		first := true
		for _, x := range msgs {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Rcode, m.Answer = x.rcode, x.rrs
			var out []byte
			if mac == "" || x.unsigned {
				out, _ = m.Pack()
				pending = append(pending, out...)
			} else {
				m.SetTsig(k.Name, k.Algorithm, 300, time.Now().Unix())
				if out, mac, err = dns.TsigGenerateWithProvider(m, chainedSigner{*k, pending, mac}, mac, !first); err != nil {
					t.Error(err)
					return
				}
				pending, first = nil, false
			}
			if x.forged {
				out[len(out)/3] ^= 1
			}
			if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
				return
			}
		}
		_, _ = io.Copy(io.Discard, c)
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

type chainedSigner struct {
	dnssrv.TSIGKey
	pending []byte
	mac     string
}

func (c chainedSigner) Generate(b []byte, t *dns.TSIG) ([]byte, error) {
	if len(c.pending) > 0 {
		raw, _ := hex.DecodeString(c.mac)
		n := 2 + len(raw)
		b = append(append(append([]byte{}, b[:n]...), c.pending...), b[n:]...)
	}
	return c.TSIGKey.Generate(b, t)
}

// What a transfer accepts and refuses from the other server.
func TestFetch(t *testing.T) {
	s, a, b := soa(t, 7), rr(t, "www.maison.lan. 300 IN A 192.0.2.1"), rr(t, "nas.maison.lan. 300 IN A 192.0.2.2")
	other := *key
	other.Secret = []byte("another secret of thirty-two by.")
	small := Limits{Bytes: 300, Records: 3, Time: 3 * time.Second}
	many := func(n int, last bool) (out []msg) {
		out = append(out, msg{rrs: []dns.RR{s, a}})
		for range n {
			out = append(out, msg{rrs: []dns.RR{b}, unsigned: true})
		}
		return append(out, msg{rrs: []dns.RR{s}, unsigned: !last})
	}
	for _, c := range []struct {
		name string
		k    *dnssrv.TSIGKey // of the server, nil = no signature on either side
		msgs []msg
		lim  Limits
		want string // "" = accepted
		n    int
	}{
		{"one message", nil, []msg{{rrs: []dns.RR{s, a, b, s}}}, DefaultLimits, "", 3},
		{"one record per message", nil, []msg{{rrs: []dns.RR{s}}, {rrs: []dns.RR{a}}, {rrs: []dns.RR{s}}}, DefaultLimits, "", 2},
		{"signed", key, []msg{{rrs: []dns.RR{s, a}}, {rrs: []dns.RR{b}}, {rrs: []dns.RR{s}}}, DefaultLimits, "", 3},
		{"some messages unsigned", key, many(5, true), DefaultLimits, "", 7},
		{"too many unsigned", key, many(120, true), DefaultLimits, "sans signature", 0},
		{"end unsigned", key, many(3, false), DefaultLimits, "sans signature", 0},
		{"first unsigned", key, []msg{{rrs: []dns.RR{s, a, s}, unsigned: true}}, DefaultLimits, "sans signature", 0},
		{"another secret", &other, []msg{{rrs: []dns.RR{s, a, s}}}, DefaultLimits, "signature", 0},
		{"forged", key, []msg{{rrs: []dns.RR{s, a, b, s}, forged: true}}, DefaultLimits, "", -1},
		{"forged between two signatures", key, []msg{{rrs: []dns.RR{s}}, {rrs: []dns.RR{a}, unsigned: true, forged: true}, {rrs: []dns.RR{s}}}, DefaultLimits, "", -1},
		{"no SOA first", nil, []msg{{rrs: []dns.RR{a, s}}}, DefaultLimits, "SOA", 0},
		{"changed meanwhile", nil, []msg{{rrs: []dns.RR{s, a, soa(t, 8)}}}, DefaultLimits, "incohérent", 0},
		{"records after the end", nil, []msg{{rrs: []dns.RR{s, a, s, b}}}, DefaultLimits, "incohérent", 0},
		{"empty message", nil, []msg{{rrs: []dns.RR{s, a}}, {}}, DefaultLimits, "vide", 0},
		{"refused", nil, []msg{{rcode: dns.RcodeRefused}}, DefaultLimits, "REFUSED", 0},
		{"too many records", nil, []msg{{rrs: []dns.RR{s, a, b, a, b, s}}}, small, "trop grande", 0},
		{"too large", nil, []msg{{rrs: []dns.RR{s, rr(t, "x.maison.lan. IN TXT \""+strings.Repeat("x", 250)+"\"")}}, {rrs: []dns.RR{s}}}, small, "trop grande", 0},
		{"stopped halfway", nil, []msg{{rrs: []dns.RR{s, a}}}, Limits{1000, 10, 500 * time.Millisecond}, "trop long", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var k *dnssrv.TSIGKey
			if c.k != nil {
				k = key
			}
			got, err := Fetch(context.Background(), fakeServer(t, c.k, c.msgs), zone, k, c.lim)
			switch {
			case c.n < 0: // refused, one way or another
				if err == nil {
					t.Fatal("accepted")
				}
			case c.want == "":
				if err != nil || len(got) != c.n {
					t.Fatalf("%v, %d records", err, len(got))
				}
			case err == nil || !strings.Contains(err.Error(), c.want):
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestSOA(t *testing.T) {
	// Not authoritative: the answer of a resolver proves nothing.
	if _, err := SOA(context.Background(), fakeServer(t, nil, []msg{{rrs: []dns.RR{soa(t, 7)}}}), zone, nil); err == nil || !strings.Contains(err.Error(), "autorité") {
		t.Fatalf("got %v", err)
	}
}

func TestEncode(t *testing.T) {
	in := []dns.RR{soa(t, 7), rr(t, "a.maison.lan. 5 IN TXT \"x y\" \"z\""), rr(t, `u.maison.lan. 5 IN TYPE65300 \# 3 010203`)}
	data, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Decode(data)
	if err != nil || len(out) != len(in) {
		t.Fatal(out, err)
	}
	for i := range in {
		if in[i].String() != out[i].String() {
			t.Errorf("%s != %s", in[i], out[i])
		}
	}
	if _, err := Decode(data[:len(data)/2]); err == nil {
		t.Error("truncated data accepted")
	}
}
