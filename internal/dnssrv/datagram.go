package dnssrv

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Queries over UDP, to the forwarders and to the servers of the zones. A
// datagram proves nothing of its sender: besides the source port and the id,
// the letters of the name are sent in random case, and the answer must have
// them back (draft-vixie-dnsext-dns0x20). A server that changes the case is
// asked again over TCP, then without that check when it has no TCP.

const (
	// After wrongCaseMax answers in a row with other letters, a forwarder is
	// asked without random case for plainCaseFor.
	wrongCaseMax = 3
	plainCaseFor = 30 * time.Minute
)

// errWrongCase is returned for an answer to the question whose name does not
// have the letters sent.
var errWrongCase = errors.New("réponse avec d'autres majuscules que la question")

// letterCase remembers whether a forwarder keeps the case of the names.
type letterCase struct {
	mu    sync.Mutex
	wrong int       // answers with the wrong case in a row
	until time.Time // no random case before
}

// plain tells to ask without random case.
func (l *letterCase) plain(now time.Time) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return now.Before(l.until)
}

// note records an answer to a name sent in random case.
func (l *letterCase) note(kept bool, now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if kept {
		l.wrong = 0
		return
	}
	if l.wrong++; l.wrong >= wrongCaseMax {
		l.until = now.Add(plainCaseFor)
	}
}

// exchangeDatagram sends q over UDP, then over TCP when the answer is
// truncated or does not have the case of the name sent. With resend, the query
// is sent once more after that time. l may be nil.
func exchangeDatagram(ctx context.Context, c *dns.Client, q *dns.Msg, addr string, resend time.Duration, l *letterCase) (*dns.Msg, error) {
	random := !l.plain(time.Now())
	r, mixed, err := exchangeUDPLoop(ctx, c, q, addr, resend, random)
	wrong := errors.Is(err, errWrongCase)
	if mixed && (err == nil || wrong) {
		l.note(!wrong, time.Now())
	}
	if !wrong && (err != nil || !r.Truncated) {
		return r, err
	}
	tctx := ctx
	if end, ok := ctx.Deadline(); wrong && ok {
		// The rest is for a last try over UDP: this server may have no TCP.
		var cancel context.CancelFunc
		tctx, cancel = context.WithTimeout(ctx, time.Until(end)/2)
		defer cancel()
	}
	tcp := *c
	tcp.Net = "tcp"
	r, _, err = tcp.ExchangeContext(tctx, q, addr)
	if err == nil || !wrong || ctx.Err() != nil {
		return r, err
	}
	// Another socket and another id: a forged answer to the first query is of
	// no use here.
	again := *q
	again.Id = dns.Id()
	r, _, err2 := exchangeUDPLoop(ctx, c, &again, addr, resend, false)
	if err2 != nil || r.Truncated {
		return nil, err
	}
	r.Id = q.Id
	return r, nil
}

// exchangeUDPLoop sends a query over UDP and waits for its answer. With
// resend, it is sent again after that time: one lost packet must not make the
// only forwarder fail. The socket and the id do not change, so a late answer
// to the first copy is still good.
//
// With random, the case of the letters of the name is random, and an answer
// with another one is errWrongCase. mixed tells that some were upper case: a
// server that does not keep the case could not give a right answer. The answer returned has the
// name as in q.
func exchangeUDPLoop(ctx context.Context, c *dns.Client, q *dns.Msg, addr string, resend time.Duration, random bool) (r *dns.Msg, mixed bool, err error) {
	wire, err := q.Pack()
	if err != nil {
		return nil, false, err
	}
	name := wireName(wire)
	asked := bytes.Clone(name)
	if random {
		mixed = randomCase(name)
	}
	sent, _, err := dns.UnpackDomainName(wire, wireHeader)
	if err != nil {
		return nil, false, err
	}
	conn, err := c.DialContext(ctx, addr)
	if err != nil {
		return nil, mixed, err
	}
	defer conn.Close()
	conn.UDPSize = c.UDPSize
	end, ok := ctx.Deadline()
	if !ok {
		end = time.Now().Add(c.Timeout)
	}
	// read returns the next message. The name of its question is written as in
	// q before the rest is read: the other names may point to it.
	read := func() (*dns.Msg, error) {
		p, err := conn.ReadMsgHeader(nil)
		if err != nil {
			return nil, err
		}
		same := bytes.HasPrefix(p[wireHeader:], name)
		if same {
			copy(p[wireHeader:], asked)
		}
		r := new(dns.Msg)
		if err := r.Unpack(p); err != nil {
			return r, err
		}
		if !same && random && len(r.Question) > 0 && answersTo(q, r) {
			return r, errWrongCase
		}
		for _, rr := range r.Answer {
			if h := rr.Header(); h.Name == sent { // written in full
				h.Name = q.Question[0].Name
			}
		}
		return r, nil
	}
	_ = conn.SetWriteDeadline(end)
	for resent := resend == 0; ; resent = true {
		if _, err := conn.Write(wire); err != nil {
			return nil, mixed, err
		}
		until := end
		if t := time.Now().Add(resend); !resent && t.Before(end) {
			until = t
		}
		_ = conn.SetReadDeadline(until)
		r, err := read()
		// Anything else is not the answer: a forged one, maybe, for another of
		// the queries running. An unreadable one has no question to compare.
		for err == nil && !answersTo(q, r) || err != nil && r != nil && r.Id != q.Id {
			r, err = read()
		}
		var ne net.Error
		if err != nil && errors.As(err, &ne) && ne.Timeout() && until.Before(end) && ctx.Err() == nil {
			continue
		}
		return r, mixed, err
	}
}

const wireHeader = 12 // size of the header of a message

// wireName returns the name of the question of a query, as packed.
func wireName(wire []byte) []byte {
	end := wireHeader
	for end < len(wire) && wire[end] != 0 {
		end += 1 + int(wire[end])
	}
	return wire[wireHeader:min(end+1, len(wire))]
}

// randomCase gives each letter of a packed name a random case, and tells
// whether at least one is upper case. The length of a label is below 64, so
// never a letter.
func randomCase(name []byte) (upper bool) {
	var bits uint64
	left := 0
	for i, b := range name {
		if b |= 0x20; b < 'a' || b > 'z' {
			continue
		}
		if left == 0 {
			bits, left = rand.Uint64(), 64
		}
		if bits&1 == 1 {
			b -= 0x20
			upper = true
		}
		name[i] = b
		bits, left = bits>>1, left-1
	}
	return upper
}
