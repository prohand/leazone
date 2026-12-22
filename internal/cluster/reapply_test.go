package cluster

import (
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/version"
)

// Lost changes are only sent to a primary that filters them as this node
// does: never to one of another version, or of a version not known yet.
func TestReapplyOnlyOnAPrimaryOfTheSameVersion(t *testing.T) {
	self := proto.NodeStatus{Version: version.Version, Protocol: version.ClusterProtocol, Schema: store.LatestSchema()}
	older, newer := self, self
	older.Schema--
	newer.Version = "0.2.0"
	for name, c := range map[string]struct {
		compat compatibility
		want   bool
	}{"same": {compare(self, self), true}, "other schema": {compare(self, older), false}, "other version": {compare(self, newer), false},
		"unknown": {compatibility{ok: true}, false}} {
		n := &Node{role: proto.RoleSecondary, peers: map[string]*peer{"https://p": {addr: "https://p", lastOK: time.Now(),
			compat: c.compat, status: proto.NodeStatus{Role: proto.RolePrimary}}}}
		st := DefaultSettings()
		n.settings.Store(&st)
		if addr, err := n.reapplyAddr(); (err == nil) != c.want || c.want && addr != "https://p" {
			t.Errorf("%s: %q %v", name, addr, err)
		}
	}
}
