package api

import (
	"context"
	"testing"
	"time"
)

func TestGate(t *testing.T) {
	ctx := context.Background()
	g := newGate(2)
	a, err := g.enter(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := g.enter(ctx, "u1")
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := g.enter(short, "u1"); err == nil {
		t.Fatal("a third request runs at the same time")
	}
	other, err := g.enter(ctx, "u2") // another user is not held
	if err != nil {
		t.Fatal(err)
	}
	a()
	a() // twice: gives back one slot only
	c, err := g.enter(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	short2, cancel2 := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel2()
	if _, err := g.enter(short2, "u1"); err == nil {
		t.Fatal("leaving twice gave two slots")
	}
	b()
	c()
	other()
	if len(g.keys) != 0 {
		t.Fatalf("%d keys left", len(g.keys))
	}
}
