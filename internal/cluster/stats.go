package cluster

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/stats"
)

// hStats returns the hourly statistics of this node (?from=&to=, unix
// seconds) to a peer building the cluster-wide statistics.
func (n *Node) hStats(r *http.Request) (any, int) {
	from, err1 := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	to, err2 := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
	if err1 != nil || err2 != nil || to <= from || to-from > 400*24*3600 {
		return map[string]string{"error": "from/to invalides"}, http.StatusBadRequest
	}
	if n.d.StatsHours == nil {
		return []stats.Hour{}, http.StatusOK
	}
	list, err := n.d.StatsHours(r.Context(), from, to)
	if err != nil {
		return map[string]string{"error": err.Error()}, http.StatusInternalServerError
	}
	if list == nil {
		list = []stats.Hour{}
	}
	return list, http.StatusOK
}

// PeerHours is the statistics of a peer (Err set when it could not be read:
// offline, or a version without statistics).
type PeerHours struct {
	ID    string
	Name  string
	Hours []stats.Hour
	Err   string
}

// PeerStats asks every peer for its hourly statistics of [from, to), in
// parallel. A peer that is down or refuses is reported with Err.
func (n *Node) PeerStats(ctx context.Context, from, to int64) []PeerHours {
	n.mu.Lock()
	type target struct {
		id, name, addr string
		ok             bool
	}
	var ts []target
	for _, p := range n.peers {
		name := p.status.Name
		if name == "" {
			name = p.addr
		}
		ts = append(ts, target{id: p.nodeID, name: name, addr: p.addr, ok: p.alive(n.deadAfter()) && p.compat.ok})
	}
	n.mu.Unlock()
	out := make([]PeerHours, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		out[i] = PeerHours{ID: t.id, Name: t.name}
		if !t.ok {
			out[i].Err = "nœud injoignable"
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			q := url.Values{"from": {strconv.FormatInt(from, 10)}, "to": {strconv.FormatInt(to, 10)}}
			var hours []stats.Hour
			if _, err := n.doLong(cctx, http.MethodGet, t.addr+"/cluster/v1/stats?"+q.Encode(), nil, &hours); err != nil {
				out[i].Err = fmt.Sprintf("statistiques non lues : %v", err)
				if strings.Contains(err.Error(), "HTTP 404") {
					// A peer not updated yet (rolling update).
					out[i].Err = "version sans statistiques de cluster : mettez ce nœud à jour"
				}
				return
			}
			out[i].Hours = hours
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
