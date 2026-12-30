// Package dnsxfr copies a zone from another DNS server (AXFR over TCP, RFC
// 5936, or its differences alone: IXFR, RFC 1995) and tells the other servers that a zone changed (NOTIFY, RFC 1996).
//
// What comes from the other server is hostile until proved otherwise: the
// size, the number of records and the time of a transfer are bounded, and
// with a TSIG key nothing is used before the last signature is checked.
package dnsxfr

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnssrv"
)

// Limits of a transfer.
type Limits struct {
	Bytes   int           // received
	Records int           // in the zone
	Time    time.Duration // from the connection to the last message
}

// DefaultLimits are far above a home or company zone.
var DefaultLimits = Limits{Bytes: 32 << 20, Records: 100_000, Time: 2 * time.Minute}

const (
	dialTimeout = 5 * time.Second
	readTimeout = 15 * time.Second // for one message
	soaTimeout  = 10 * time.Second
	// maxUnsigned is the most messages between two signatures (RFC 8945
	// §5.3.1).
	maxUnsigned = 99
	fudge       = 300
)

// conn is a TCP connection to a DNS server, with the state of the TSIG
// signatures of one request.
type conn struct {
	net.Conn
	key *dnssrv.TSIGKey

	id       uint16
	mac      string // last MAC: of the request, then of the answers
	first    bool
	pending  []byte // messages received since the last signature
	unsigned int
	received int
}

func dial(ctx context.Context, addr netip.AddrPort, key *dnssrv.TSIGKey) (*conn, func(), error) {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, nil, humanError(err)
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	return &conn{Conn: c, key: key}, func() { stop(); c.Close() }, nil
}

// ask sends a query, signed when there is a key.
func (c *conn) ask(zone string, qtype uint16) error { return c.askFrom(zone, qtype, nil) }

// askFrom is ask with the SOA of the copy held (IXFR).
func (c *conn) askFrom(zone string, qtype uint16, held *dns.SOA) error {
	m := new(dns.Msg)
	m.SetQuestion(zone, qtype)
	if held != nil {
		m.Ns = []dns.RR{held}
	}
	m.RecursionDesired = false
	c.id, c.mac, c.first, c.pending, c.unsigned = m.Id, "", true, nil, 0
	var raw []byte
	var err error
	if c.key != nil {
		m.SetTsig(c.key.Name, c.key.Algorithm, fudge, time.Now().Unix())
		raw, c.mac, err = dns.TsigGenerateWithProvider(m, *c.key, "", false)
	} else {
		raw, err = m.Pack()
	}
	if err != nil {
		return err
	}
	_ = c.SetWriteDeadline(time.Now().Add(readTimeout))
	_, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...))
	return humanError(err)
}

// read returns the next answer once its signature is checked. An unsigned
// message between two signed ones is returned too: it is only proved by the
// next signature, so nothing may be used before finished says so.
func (c *conn) read(zone string, qtype uint16) (*dns.Msg, error) {
	_ = c.SetReadDeadline(time.Now().Add(readTimeout))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, humanError(err)
	}
	raw := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, raw); err != nil {
		return nil, humanError(err)
	}
	c.received += len(raw) + 2
	m := new(dns.Msg)
	if err := m.Unpack(raw); err != nil {
		return nil, fmt.Errorf("réponse illisible : %w", err)
	}
	if !m.Response || m.Opcode != dns.OpcodeQuery || m.Id != c.id {
		return nil, errors.New("réponse sans rapport avec la question")
	}
	if len(m.Question) > 0 && (!strings.EqualFold(m.Question[0].Name, zone) || m.Question[0].Qtype != qtype) {
		return nil, errors.New("réponse sans rapport avec la question")
	}
	t := m.IsTsig()
	if m.Rcode != dns.RcodeSuccess {
		return nil, rcodeError(m.Rcode, t) // a failure either way: the signature does not matter
	}
	if c.key == nil {
		return m, nil
	}
	if t == nil {
		if c.unsigned++; c.first || c.unsigned > maxUnsigned {
			return nil, errors.New("réponse sans signature TSIG")
		}
		c.pending = append(c.pending, raw...)
		return m, nil
	}
	if err := dns.TsigVerifyWithProvider(raw, chained{*c.key, c.pending, c.mac}, c.mac, !c.first); err != nil {
		if errors.Is(err, dns.ErrTime) {
			return nil, errors.New("signature TSIG hors délai : vérifiez l'heure des deux serveurs")
		}
		return nil, fmt.Errorf("signature TSIG refusée : %w", err)
	}
	c.mac, c.first, c.pending, c.unsigned = t.MAC, false, nil, 0
	return m, nil
}

// finished checks that nothing received is left without a signature.
func (c *conn) finished() error {
	if c.key != nil && len(c.pending) > 0 {
		return errors.New("transfert sans signature TSIG à la fin")
	}
	return nil
}

// chained checks a signature that also covers the unsigned messages before
// it: they come between the previous MAC and the message.
type chained struct {
	dnssrv.TSIGKey
	pending []byte
	mac     string
}

func (c chained) Verify(msg []byte, t *dns.TSIG) error {
	if len(c.pending) > 0 {
		n := min(2+len(c.mac)/2, len(msg))
		msg = append(append(append([]byte{}, msg[:n]...), c.pending...), msg[n:]...)
	}
	return c.TSIGKey.Verify(msg, t)
}

// SOA asks a server for the SOA of a zone it is authoritative for.
func SOA(ctx context.Context, addr netip.AddrPort, zone string, key *dnssrv.TSIGKey) (*dns.SOA, error) {
	ctx, cancel := context.WithTimeout(ctx, soaTimeout)
	defer cancel()
	c, done, err := dial(ctx, addr, key)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := c.ask(zone, dns.TypeSOA); err != nil {
		return nil, err
	}
	m, err := c.read(zone, dns.TypeSOA)
	if err != nil {
		return nil, err
	}
	if !m.Authoritative {
		return nil, errors.New("ce serveur ne fait pas autorité pour la zone")
	}
	for _, rr := range m.Answer {
		if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) && soa.Hdr.Rdlength > 0 {
			return soa, nil
		}
	}
	return nil, errors.New("ce serveur n'a pas de SOA pour la zone")
}

// Fetch copies a whole zone (AXFR). The SOA comes first, and only once.
func Fetch(ctx context.Context, addr netip.AddrPort, zone string, key *dnssrv.TSIGKey, lim Limits) ([]dns.RR, error) {
	ctx, cancel := context.WithTimeout(ctx, lim.Time)
	defer cancel()
	c, done, err := dial(ctx, addr, key)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := c.ask(zone, dns.TypeAXFR); err != nil {
		return nil, err
	}
	var out []dns.RR
	for {
		m, err := c.read(zone, dns.TypeAXFR)
		if err != nil {
			if ctx.Err() != nil {
				err = errors.New("transfert trop long")
			}
			return nil, err
		}
		if len(m.Answer) == 0 {
			return nil, errors.New("transfert interrompu par une réponse vide")
		}
		for i, rr := range m.Answer {
			soa, isSOA := rr.(*dns.SOA)
			switch {
			case len(out) == 0 && (!isSOA || !strings.EqualFold(soa.Hdr.Name, zone) || soa.Hdr.Rdlength == 0):
				return nil, errors.New("le transfert ne commence pas par le SOA de la zone")
			case len(out) > 0 && isSOA:
				if i != len(m.Answer)-1 || soa.Serial != out[0].(*dns.SOA).Serial {
					return nil, errors.New("transfert incohérent : deuxième SOA inattendu")
				}
				return out, c.finished()
			}
			if len(out) >= lim.Records {
				return nil, fmt.Errorf("zone trop grande : plus de %d enregistrements", lim.Records)
			}
			out = append(out, rr)
		}
		if c.received > lim.Bytes {
			return nil, fmt.Errorf("zone trop grande : plus de %d Mo", lim.Bytes>>20)
		}
	}
}

// Notify tells a server that a zone changed, and waits for its answer. It
// tries a few times: NOTIFY goes over UDP.
func Notify(ctx context.Context, addr netip.AddrPort, zone string, key *dnssrv.TSIGKey) error {
	var err error
	for i := range 3 {
		m := new(dns.Msg)
		m.SetNotify(zone)
		c := &dns.Client{Net: "udp", Timeout: time.Duration(2<<i) * time.Second}
		if key != nil {
			c.TsigProvider = *key
			m.SetTsig(key.Name, key.Algorithm, fudge, time.Now().Unix())
		}
		var r *dns.Msg
		if r, _, err = c.ExchangeContext(ctx, m, addr.String()); err == nil {
			if r.Rcode != dns.RcodeSuccess {
				return rcodeError(r.Rcode, r.IsTsig())
			}
			return nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return humanError(err)
}

func rcodeError(rcode int, t *dns.TSIG) error {
	if t != nil {
		switch t.Error {
		case dns.RcodeBadKey:
			return errors.New("ce serveur ne connaît pas la clé TSIG")
		case dns.RcodeBadSig:
			return errors.New("ce serveur refuse la signature : le secret de la clé TSIG est différent")
		case dns.RcodeBadTime:
			return errors.New("ce serveur refuse la signature : les deux serveurs n'ont pas la même heure")
		}
	}
	switch rcode {
	case dns.RcodeRefused:
		return errors.New("refusé par ce serveur (REFUSED) : il doit autoriser l'adresse de Leazone ou la clé TSIG")
	case dns.RcodeNotAuth:
		return errors.New("ce serveur ne fait pas autorité pour la zone (NOTAUTH)")
	}
	return errors.New("réponse " + dns.RcodeToString[rcode])
}

// humanError puts the usual network failures in plain words.
func humanError(err error) error {
	var ne net.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, net.ErrClosed), errors.Is(err, context.DeadlineExceeded):
		return errors.New("ce serveur ne répond pas")
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("connexion fermée par ce serveur")
	}
	return fmt.Errorf("connexion impossible : %w", err)
}

// Encode writes records in the form kept in the database.
func Encode(rrs []dns.RR) ([]byte, error) {
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	buf := make([]byte, 1<<17) // a record is at most 64 KiB, plus its name
	for _, rr := range rrs {
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			return nil, fmt.Errorf("enregistrement illisible : %w", err)
		}
		if _, err := zw.Write(buf[:n]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Decode reads what Encode wrote.
func Decode(data []byte) ([]dns.RR, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	var out []dns.RR
	for off := 0; off < len(raw); {
		// A window: the names are not compressed, so a record stands alone.
		rr, n, err := dns.UnpackRR(raw[off:min(off+1<<17, len(raw))], 0)
		if err != nil {
			return nil, err
		}
		out = append(out, rr)
		off += n
	}
	return out, nil
}
