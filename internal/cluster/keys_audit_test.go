package cluster

import (
	"context"
	"testing"
)

// The primary stops between the commit of the other node and its own.
func TestKeyChangeEndAudited(t *testing.T) {
	var ended []string
	hook := func(l *keyLab) {
		for id, n := range l.nodes {
			n.d.Audit = func(_ context.Context, action, _ string, _ map[string]any) {
				ended = append(ended, id+" "+action)
			}
		}
	}
	l := newKeyLab(t)
	hook(l)
	l.lose = func(n int) string {
		if n == 5 {
			return "answer"
		}
		return ""
	}
	if err := l.nodes["a"].ChangeKey(context.Background(), false, false); err != nil {
		t.Fatal(err)
	}
	_ = l.nodes["a"].keyRound(context.Background())
	l.down["a"] = true
	l.handOver("b")
	l.beat()
	_ = l.nodes["b"].keyRound(context.Background())
	l.start("a")
	hook(l)
	l.run()
	t.Log("settled:", l.settled(), "audited:", ended)
	if len(ended) == 0 {
		t.Fatal("the key was changed and its end is nowhere in the audit")
	}
}
