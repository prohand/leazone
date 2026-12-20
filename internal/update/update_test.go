package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		l, c string
		want bool
	}{
		{"1.6.0", "1.5.1", true},
		{"1.5.10", "1.5.9", true},
		{"2.0.0", "1.99.99", true},
		{"1.5.1", "1.5.1", false},
		{"1.5.0", "1.5.1", false},
		{"1.6.0", "0.1.0-dev", false}, // development build
		{"1.6.0-rc1", "1.5.1", false},
		{"bad", "1.5.1", false},
	} {
		if got := Newer(c.l, c.c); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.l, c.c, got)
		}
	}
}

func TestCheck(t *testing.T) {
	body := `{"tag_name":"v1.6.0","html_url":"https://github.com/prohand/leazone/releases/tag/v1.6.0"}`
	status := 200
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.Header.Get("User-Agent")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	on := true
	var notified []string
	c := &Checker{Current: "1.5.1", URL: srv.URL, Enabled: func() bool { return on }, OnNew: func(v, _ string) { notified = append(notified, v) }}

	s := c.Check(context.Background())
	if !s.Available || s.Latest != "1.6.0" || s.URL == "" || s.CheckedAt == nil || s.Error != "" || ua != "Leazone/1.5.1 (update check)" {
		t.Fatalf("check: %+v ua=%q", s, ua)
	}
	c.Check(context.Background())
	if len(notified) != 1 {
		t.Fatalf("one alert per version: %v", notified)
	}

	// A link outside GitHub is dropped.
	body = `{"tag_name":"1.6.1","html_url":"https://evil.example/x"}`
	if s := c.Check(context.Background()); s.Latest != "1.6.1" || s.URL != "" {
		t.Fatalf("link: %+v", s)
	}

	// Errors keep the last known version.
	status = 500
	if s := c.Check(context.Background()); s.Error == "" || s.Latest != "1.6.1" {
		t.Fatalf("error: %+v", s)
	}

	// Turned off: no request.
	on, ua = false, ""
	if s := c.Check(context.Background()); s.Enabled || ua != "" {
		t.Fatalf("disabled: %+v", s)
	}
}
