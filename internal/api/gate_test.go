package api

import (
	"context"
	"errors"
	"net/http"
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

// The answers that hold a whole list wait for their turn.
func TestWholeListsWait(t *testing.T) {
	h := newHarness(t, nil)
	c := adminClient(t, h) // a second factor, needed by the token
	u, err := h.auth.GetUserByName(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if c.token, _, err = h.auth.CreateToken(context.Background(), u.ID, "ro", "read", nil); err != nil {
		t.Fatal(err)
	}
	var leave []func()
	for range listGate.n {
		l, err := listGate.enter(context.Background(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		leave = append(leave, l)
	}
	// The refusal is only given at the end of the wait: here when the client
	// gives up. On a busy machine, it may still receive it.
	errRefused := errors.New("refused after the wait")
	ask := func(path string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+testHost+"/api/v1"+path, nil)
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, err := c.hc.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests && ctx.Err() != nil {
				return errRefused
			}
		}
		return err
	}
	if err := ask("/dhcp/scopes"); err != nil {
		t.Fatalf("short list: %v", err)
	}
	for _, path := range []string{"/dns/zones/x/records", "/dns/zones/x/export", "/dns/secondary-zones/x/records", "/dhcp/leases", "/dhcp/reservations",
		"/dhcp/devices", "/dhcp/devices/x", "/devices", "/devices/x", "/dhcp/v6/leases", "/dhcp/v6/reservations"} {
		if err := ask(path); !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, errRefused) {
			t.Errorf("%s did not wait: %v", path, err)
		}
	}
	for _, l := range leave {
		l()
	}
	c.expect("GET", "/api/v1/devices", nil, 200, "")
}
