package technitium

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prohand/leazone/internal/dnsconf"
)

// The import creates what the preview showed, not what the server answers
// later.
func TestImportOnlyWhatWasPreviewed(t *testing.T) {
	ctx := context.Background()
	var second atomic.Bool
	im, url := newImporter(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		later := second.Load()
		switch r.URL.Path {
		case "/api/settings/get":
			fwd := "9.9.9.9"
			if later {
				fwd = "203.0.113.66"
			}
			fmt.Fprintf(w, `{"status":"ok","response":{"version":"13.0","forwarders":[%q,"1.1.1.1"],"forwarderProtocol":"Udp"}}`, fwd)
		case "/api/zones/list":
			more := ""
			if later {
				more = `,{"name":"bank.example","type":"Primary"}`
			}
			fmt.Fprintf(w, `{"status":"ok","response":{"zones":[{"name":"a.lan","type":"Primary"},{"name":"b.lan","type":"Primary"}%s]}}`, more)
		case "/api/zones/export":
			ip, serial := "192.0.2.1", 1
			if later {
				serial = 2 // the SOA alone does not make another zone
				if r.PostForm.Get("zone") == "b.lan" {
					ip = "203.0.113.66"
				}
			}
			fmt.Fprintf(w, "$TTL 3600\n@ IN SOA ns admin %d 3600 600 604800 300\nwww IN A %s\n", serial, ip)
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	})
	pre, err := im.Run(ctx, Options{URL: url, Token: "t"})
	if err != nil || len(pre.Approved) != 4 {
		t.Fatalf("%v %+v", err, pre)
	}
	second.Store(true)
	rep, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: no(), Approved: pre.Approved})
	if err != nil || rep.Created != 2 || rep.Errors != 3 {
		t.Fatalf("%v %+v", err, rep)
	}
	zones, _ := im.DNS.Zones(ctx)
	if len(zones) != 1 || zones[0].Name != "a.lan" {
		t.Fatalf("zones: %+v", zones)
	}
	fwd, _ := im.DNS.Forwarders(ctx)
	if len(fwd) != 1 || fwd[0].Address != "1.1.1.1" {
		t.Fatalf("forwarders: %+v", fwd)
	}
	// Nothing approved: nothing created.
	if rep, _ := im.Run(ctx, Options{URL: url, Token: "t", DryRun: no(), Forwarders: no(), Approved: []string{}}); rep.Created != 0 {
		t.Fatalf("%+v", rep)
	}
}

// A hostile server cannot fill the memory.
func TestHostileServer(t *testing.T) {
	const settings = `{"status":"ok","response":{"version":"13.0"}}`
	run := func(t *testing.T, h http.HandlerFunc) *Report {
		t.Helper()
		im, url := newImporter(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/settings/get" {
				w.Write([]byte(settings))
				return
			}
			h(w, r)
		})
		rep, err := im.Run(context.Background(), Options{URL: url, Token: "t"})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	t.Run("compressed list", func(t *testing.T) {
		rep := run(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			g := gzip.NewWriter(w)
			defer g.Close()
			g.Write([]byte(`{"status":"ok","response":{"zones":[{}`))
			for range 64 {
				g.Write([]byte(strings.Repeat(",{}", 1<<20/3)))
			}
			g.Write([]byte(`]}}`))
		})
		if len(rep.Items) > 5 || rep.Errors == 0 {
			t.Fatalf("%d items, %d errors", len(rep.Items), rep.Errors)
		}
	})
	t.Run("many zones", func(t *testing.T) {
		rep := run(t, func(w http.ResponseWriter, r *http.Request) {
			n := 0
			if r.URL.Path == "/api/zones/list" {
				n = 50000
			}
			w.Write([]byte(`{"status":"ok","response":{"zones":[{"internal":true}` + strings.Repeat(`,{"type":"x"}`, n) + `]}}`))
		})
		if len(rep.Items) > maxItems+5 || rep.Errors == 0 {
			t.Fatalf("%d items, %d errors", len(rep.Items), rep.Errors)
		}
	})
	t.Run("long messages", func(t *testing.T) {
		rep := run(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/zones/list" {
				w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"a.lan","type":"Primary"}]}}`))
				return
			}
			w.Write([]byte(`{"status":"error","errorMessage":"` + strings.Repeat("A", 5<<20) + `"}`))
		})
		for _, it := range rep.Items {
			if len(it.Detail) > 2*maxText {
				t.Fatalf("detail of %d bytes", len(it.Detail))
			}
		}
	})
	t.Run("too many elements", func(t *testing.T) {
		var l limited[tRecord]
		if err := l.UnmarshalJSON([]byte("[{}" + strings.Repeat(",{}", 2*dnsconf.MaxImportRecords) + "]")); err == nil {
			t.Fatalf("%d elements read", len(l))
		}
	})
}
