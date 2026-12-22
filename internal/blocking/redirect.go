package blocking

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// A list server is not trusted: a redirect must not make Leazone, which sits
// inside the network, send a request to a service the server cannot reach.
// An address on the local network typed by the administrator is fine.

// How far inside an address is.
const (
	levelPublic  = iota
	levelPrivate // private networks
	levelHost    // this host, or the link
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// levelOf is a variable for the tests, which only have loopback servers.
var levelOf = func(a netip.Addr) int {
	a = a.Unmap()
	switch {
	case a.IsLoopback(), a.IsUnspecified(), a.IsLinkLocalUnicast(), a.IsMulticast():
		return levelHost
	case a.IsPrivate(), cgnat.Contains(a):
		return levelPrivate
	}
	return levelPublic
}

var (
	errInternal  = errors.New("redirection vers une adresse interne refusée")
	errDowngrade = errors.New("redirection de https vers http refusée")
	errRedirects = errors.New("trop de redirections")
)

// hops follows one download through its redirects.
type hops struct {
	redirected atomic.Bool
	level      atomic.Int32 // of the address the administrator chose
}

// allow checks the address of a connection about to be made.
func (h *hops) allow(a netip.Addr) error {
	l := int32(levelOf(a))
	if !h.redirected.Load() {
		h.level.Store(max(h.level.Load(), l))
		return nil
	}
	if l > h.level.Load() {
		return errInternal
	}
	return nil
}

type hopsKey struct{}

// listClient is the client that downloads the lists.
func listClient() *http.Client {
	d := &net.Dialer{Timeout: 30 * time.Second}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 15 * time.Second,
		// Each request checks the address it goes to: no connection left open
		// by the download of another list.
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := *d
			if h, ok := ctx.Value(hopsKey{}).(*hops); ok {
				// After the name is resolved, whatever the DNS answers.
				d.Control = func(_, address string, _ syscall.RawConn) error {
					ap, err := netip.ParseAddrPort(address)
					if err != nil {
						return err
					}
					return h.allow(ap.Addr())
				}
			}
			return d.DialContext(ctx, network, addr)
		}}
	return &http.Client{Timeout: 2 * time.Minute, Transport: tr, CheckRedirect: checkRedirect}
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > 5 {
		return errRedirects
	}
	if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errDowngrade
	}
	h, ok := req.Context().Value(hopsKey{}).(*hops)
	if !ok {
		return nil
	}
	// Through a proxy, the address dialled is the one of the proxy: what can
	// be told is in the URL.
	if p, err := http.ProxyFromEnvironment(via[0]); err == nil && p != nil {
		h.level.Store(int32(urlLevel(via[0].URL)))
		if int32(urlLevel(req.URL)) > h.level.Load() {
			return errInternal
		}
		h.level.Store(levelHost) // the proxy itself may be on this host
	}
	h.redirected.Store(true)
	return nil
}

func urlLevel(u *url.URL) int {
	host := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(host); err == nil {
		return levelOf(a)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return levelHost
	}
	return levelPublic
}
