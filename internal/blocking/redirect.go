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

// A list server is not trusted, nor is the owner of its name: neither a
// redirect nor a DNS answer must make Leazone, which sits inside the network,
// send a request to a service they cannot reach. A server of the local network
// is fine when the address typed by the administrator says so: an IP address
// or a local name (see localName).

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
	errInternal   = errors.New("redirection vers une adresse interne refusée")
	errUnknown    = errors.New("redirection refusée : l'adresse de ce serveur ne peut pas être vérifiée derrière le proxy")
	errPublicName = errors.New("ce nom public désigne une adresse interne : si la liste est sur votre réseau, indiquez son adresse IP " +
		"ou un nom local (.lan, .internal… ou une zone de Leazone)")
	errDowngrade = errors.New("redirection de https vers http refusée")
	errRedirects = errors.New("trop de redirections")
)

// localSuffixes are the names that cannot be bought on the Internet.
var localSuffixes = []string{"lan", "local", "localhost", "localdomain", "internal", "intranet", "private", "home", "corp", "home.arpa"}

// inDomain reports whether host is domain or a name below it.
func inDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// hostOf is the host of an address, in lower case and without final dot.
func hostOf(u *url.URL) string { return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") }

// localName reports whether a host typed by the administrator clearly names
// a machine of the network. zones tells the domains Leazone serves (or asks a
// server of the network for); nil: none.
func localName(host string, zones func(host string) bool) bool {
	if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") {
		return true
	}
	for _, d := range localSuffixes {
		if inDomain(host, d) {
			return true
		}
	}
	return zones != nil && zones(host)
}

// The proxy of a request and the addresses of a name (tests replace them).
var (
	proxyOf  = http.ProxyFromEnvironment
	lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
)

// hops follows one download through its redirects.
type hops struct {
	local      bool // the address typed is one of the network (localName)
	redirected atomic.Bool
	proxied    atomic.Bool  // the connection goes to a proxy, not to the server
	level      atomic.Int32 // of the address the administrator chose
}

// allow checks the address of a connection about to be made.
func (h *hops) allow(a netip.Addr) error {
	if h.proxied.Load() {
		return nil // checked by viaProxy
	}
	l := int32(levelOf(a))
	switch {
	case h.redirected.Load():
		if l > h.level.Load() {
			return errInternal
		}
	case l > levelPublic && !h.local:
		return errPublicName
	default:
		h.level.Store(max(h.level.Load(), l))
	}
	return nil
}

// viaProxy checks a request that a proxy sends: the address it connects to is
// not seen here, so the name is resolved to tell. first is the request for
// the address typed.
func (h *hops) viaProxy(ctx context.Context, u *url.URL, first bool) error {
	host := hostOf(u)
	l, known := int32(levelPublic), true
	if a, err := netip.ParseAddr(host); err == nil {
		l = int32(levelOf(a))
	} else if inDomain(host, "localhost") {
		l = levelHost
	} else {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		addrs, err := lookupIP(ctx, host)
		known = err == nil && len(addrs) > 0
		for _, a := range addrs {
			l = max(l, int32(levelOf(a)))
		}
	}
	switch {
	case first && l > levelPublic && !h.local:
		return errPublicName
	case first:
		h.level.Store(l) // unknown: often only the proxy resolves public names
	case !known:
		return errUnknown
	case l > h.level.Load():
		return errInternal
	}
	return nil
}

// request checks a request about to be sent.
func (h *hops) request(req *http.Request, first, sameHost bool) error {
	p, err := proxyOf(req)
	if err != nil {
		return err
	}
	h.proxied.Store(p != nil)
	if p == nil || sameHost {
		return nil
	}
	return h.viaProxy(req.Context(), req.URL, first)
}

type hopsKey struct{}

// listClient is the client that downloads the lists.
func listClient() *http.Client {
	d := &net.Dialer{Timeout: 30 * time.Second}
	tr := &http.Transport{Proxy: func(r *http.Request) (*url.URL, error) { return proxyOf(r) }, TLSHandshakeTimeout: 15 * time.Second,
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
	last := via[len(via)-1].URL
	if last.Scheme == "https" && req.URL.Scheme != "https" {
		return errDowngrade
	}
	h, ok := req.Context().Value(hopsKey{}).(*hops)
	if !ok {
		return nil
	}
	h.redirected.Store(true)
	// The server just asked, on another path: already checked.
	return h.request(req, false, h.proxied.Load() && strings.EqualFold(req.URL.Host, last.Host))
}
