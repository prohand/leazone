package dnssrv

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"
)

// Encrypted DNS: over TLS (DoT, RFC 7858) on a port of its own, and over HTTPS
// (DoH, RFC 8484) on the one of the interface. Both only answer the recursion
// networks: a handshake costs more than a query, and the others have no use for
// it (a secondary server uses plain DNS with a signature).

// SetDoT turns DNS over TLS on or off; the next SetListeners applies it.
func (e *Engine) SetDoT(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dot = on && e.TLS != nil
}

func (e *Engine) startDoT(l *listener) {
	hostport := net.JoinHostPort(l.addr.IP.String(), strconv.Itoa(e.DoTPort))
	ln, err := net.Listen("tcp", hostport)
	if err != nil {
		l.dotErr = bindError(err, l.addr.IP, e.DoTPort)
		e.log.Error("DNS listen failed", "addr", hostport, "proto", "dot", "err", l.dotErr)
		return
	}
	cfg := e.TLS.Clone()
	cfg.NextProtos = []string{"dot"}
	l.dotErr = ""
	// The handshake is done by the first read, so within ReadTimeout and apart
	// for each connection.
	l.dot = &dns.Server{Listener: tls.NewListener(e.dotConns.wrap(&localListener{ln, e}), cfg), Handler: e, ReadTimeout: 5 * time.Second,
		IdleTimeout: func() time.Duration { return 10 * time.Second }, TsigProvider: e.TsigProvider(), MsgAcceptFunc: AcceptMsg}
	l.dotDone = make(chan struct{})
	go serve(e.log, l.dot, l.dotDone)
	e.log.Info("DNS over TLS listening", "addr", hostport)
}

func (l *listener) stopDoT() {
	if l.dot == nil {
		return
	}
	if err := l.dot.Shutdown(); err != nil {
		_ = l.dot.Listener.Close()
	}
	waitServe(l.dotDone)
	l.dot = nil
}

// localListener closes the connections from outside the recursion networks.
type localListener struct {
	net.Listener
	e *Engine
}

func (l *localListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.e.mayRecurse(l.e.st.Load(), addrOf(conn.RemoteAddr())) {
			return conn, nil
		}
		conn.Close()
	}
}

// DoH reports whether DNS over HTTPS is on, and whether it answers client.
func (e *Engine) DoH(client netip.Addr) (on, allowed bool) {
	st := e.st.Load()
	return st.doh, e.mayRecurse(st, client)
}

// AnswerHTTPS answers a query received over HTTPS on the address local (nil:
// not a query it takes).
func (e *Engine) AnswerHTTPS(ctx context.Context, r *dns.Msg, client, local netip.Addr) *dns.Msg {
	// Transfers, updates and signed queries are for servers: not here.
	if r.Response || len(r.Answer) > 0 || len(r.Ns) > 1 || len(r.Extra) > 2 || r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 || r.IsTsig() != nil ||
		r.Question[0].Qtype == dns.TypeAXFR || r.Question[0].Qtype == dns.TypeIXFR {
		return nil
	}
	e.queries.Add(1)
	start := time.Now()
	resp, src := e.handleFrom(ctx, r, client, local)
	if resp == nil {
		return nil
	}
	if resp.Truncate(dns.MaxMsgSize); resp.Truncated {
		e.failed.Add(1)
		resp, src = new(dns.Msg).SetRcode(r, dns.RcodeServerFailure), SourceError
	}
	e.observe(r, resp, client, src, start)
	return resp
}
