package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpsrv"
)

// Leases and state are exchanged in messages bounded in bytes: their number
// and their size depend on what the clients of the network send.

// pageSize is the size of a page of a full exchange and of a shipment (more
// only for a single row larger than that).
const pageSize = 4 << 20

// A full exchange is read by pages: GET ...?page=<cursor> ("" for the first
// one), the cursor of the next page is in the header nextHeader of the answer
// (absent: last page). An older node ignores the parameter and sends
// everything at once, without the header; it asks without the parameter, and
// gets everything.
const (
	pageParam  = "page"
	nextHeader = "Leazone-Next-Page"
)

// page is an answer with the cursor of the next one.
type page struct {
	rows any
	next string
}

// pageOf returns the cursor asked by r, and whether it asks for a page.
func pageOf(r *http.Request) (string, bool) {
	q := r.URL.Query()
	return q.Get(pageParam), q.Has(pageParam)
}

// pull reads path of a peer page by page and gives each one to apply.
func pull[T any](ctx context.Context, n *Node, p *peer, path string, apply func(context.Context, []T) error) error {
	for at := ""; ; {
		next, err := func() (string, error) {
			cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			var rows []T
			h, err := n.doLong(cctx, http.MethodGet, p.addr+path+"?"+pageParam+"="+url.QueryEscape(at), nil, &rows)
			if err != nil {
				return "", err
			}
			return h.Get(nextHeader), apply(cctx, rows)
		}()
		if err != nil || next == "" {
			return err
		}
		if next == at {
			return errors.New("échange complet : la même page est revenue")
		}
		at = next
	}
}

// leaseKey is the address of a lease; the leases of the engines are sorted
// by scope then address.
type leaseKey struct {
	scope string
	ip    netip.Addr
}

func v4Key(l dhcpsrv.Lease) leaseKey { return leaseKey{l.ScopeID, l.IP} }
func v6Key(l dhcp6.Lease) leaseKey   { return leaseKey{l.ScopeID, l.IP} }

func (k leaseKey) String() string { return k.scope + "/" + k.ip.String() }

func (k leaseKey) after(o leaseKey) bool {
	return k.scope > o.scope || (k.scope == o.scope && o.ip.Less(k.ip))
}

// leasePage answers a full exchange with the page of all that r asks for.
func leasePage[L, U any](r *http.Request, all []L, key func(L) leaseKey, wire func(L) U) (any, int) {
	from, paged := pageOf(r)
	if from != "" {
		i := strings.LastIndexByte(from, '/')
		ip, err := netip.ParseAddr(from[i+1:])
		if i < 0 || err != nil {
			return map[string]string{"error": "bad request"}, http.StatusBadRequest
		}
		last := leaseKey{from[:i], ip}
		for len(all) > 0 && !key(all[0]).after(last) {
			all = all[1:]
		}
	}
	out := make([]U, 0, len(all))
	size := 0
	for i, l := range all {
		u := wire(l)
		if paged {
			b, err := json.Marshal(u)
			if err != nil {
				return map[string]string{"error": err.Error()}, http.StatusInternalServerError
			}
			if size += len(b) + 1; size > pageSize && i > 0 {
				return page{out, key(all[i-1]).String()}, http.StatusOK
			}
		}
		out = append(out, u)
	}
	return out, http.StatusOK
}

// latest keeps the last change of each address: the others no longer
// matter to the peer.
func latest[L any](list []L, key func(L) leaseKey) []L {
	last := make(map[leaseKey]int, len(list))
	for i, l := range list {
		last[key(l)] = i
	}
	out := make([]L, 0, len(last))
	for i, l := range list {
		if last[key(l)] == i {
			out = append(out, l)
		}
	}
	return out
}

// batch is a shipment of leases, encoded.
type batch[L any] struct {
	list []L
	rows []json.RawMessage
}

// batches splits list in shipments of about pageSize bytes at most (the peer
// reads 64 MiB).
func batches[L, U any](list []L, wire func(L) U) []batch[L] {
	var out []batch[L]
	size := 0
	for _, l := range list {
		b, err := json.Marshal(wire(l))
		if err != nil {
			continue
		}
		if size += len(b) + 1; len(out) == 0 || size > pageSize {
			out, size = append(out, batch[L]{}), len(b)+1
		}
		cur := &out[len(out)-1]
		cur.list, cur.rows = append(cur.list, l), append(cur.rows, b)
	}
	return out
}

// ship sends the batches to every peer and returns the leases not
// acknowledged. A batch refused for a scope unknown to the peer does not hold
// the next ones; any other error does. ok, if set, tells the errors that
// count as an acknowledgement.
func ship[L any](ctx context.Context, n *Node, peers []*peer, path string, list []batch[L], ok func(error) bool) (left []L) {
	for i, b := range list {
		for _, p := range peers {
			err := n.post(ctx, p.addr+path, b.rows, nil)
			if err == nil || (ok != nil && ok(err)) {
				continue
			}
			var s *statusError
			if errors.As(err, &s) && s.code == http.StatusConflict {
				left = append(left, b.list...)
				break
			}
			for _, b := range list[i:] {
				left = append(left, b.list...)
			}
			return left
		}
	}
	return left
}
