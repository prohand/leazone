package technitium

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

func newImporter(t *testing.T, h http.HandlerFunc) (*Importer, string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "leazone.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return &Importer{DNS: dnsconf.New(db), DHCP: dhcpconf.New(db), Client: ts.Client()}, ts.URL
}

// fakeAPI answers the calls of a zone import; export is the body of
// /api/zones/export (Technitium reports its errors with HTTP 200 and JSON).
func fakeAPI(export string, more map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/settings/get":
			w.Write([]byte(`{"status":"ok","response":{"version":"13.0"}}`))
		case "/api/zones/list":
			w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"example.org","type":"Primary"}]}}`))
		case "/api/zones/export":
			w.Write([]byte(export))
		default:
			if b, ok := more[r.URL.Path]; ok {
				w.Write([]byte(b))
				return
			}
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	}
}

func no() *bool  { b := false; return &b }
func yes() *bool { b := true; return &b }

// A JSON error with HTTP 200 on the export, or an unreadable export, is an
// error: no "create" in the preview, no empty zone created.
func TestZoneExportErrorCreatesNothing(t *testing.T) {
	for name, export := range map[string]string{
		"json error": `{"status":"error","errorMessage":"Zone was not found"}`,
		"unreadable": "this is not a zone file\n",
	} {
		t.Run(name, func(t *testing.T) {
			im, url := newImporter(t, fakeAPI(export, nil))
			for _, dry := range []*bool{yes(), no()} {
				rep, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: dry, Forwarders: no(), DHCP: no()})
				if err != nil {
					t.Fatal(err)
				}
				if len(rep.Items) != 1 || rep.Items[0].Action != "error" {
					t.Fatalf("dry=%v report: %+v", *dry, rep.Items)
				}
			}
			if _, err := im.DNS.ZoneByName(context.Background(), "example.org"); err == nil {
				t.Fatal("empty zone left behind")
			}
		})
	}
}

func TestZoneExportImported(t *testing.T) {
	im, url := newImporter(t, fakeAPI("$ORIGIN example.org.\n$TTL 3600\nwww IN A 192.0.2.1\n", nil))
	rep, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: no(), Forwarders: no(), DHCP: no()})
	if err != nil || len(rep.Items) != 1 || rep.Items[0].Action != "create" {
		t.Fatalf("%v %+v", err, rep)
	}
	z, err := im.DNS.ZoneByName(context.Background(), "example.org")
	if err != nil || z.RecordCount != 1 {
		t.Fatalf("zone: %+v %v", z, err)
	}
}

// Records of a type Leazone does not know are reported, in the preview too.
func TestUnknownRecordsReported(t *testing.T) {
	export := "$ORIGIN example.org.\n@ 3600 IN SOA ns1 admin 1 900 300 604800 900\nwww 3600 IN A 10.0.0.1\n" +
		"app 3600 IN APP \"Split Horizon\" \"SplitHorizon.SimpleAddress\"\nal 3600 IN ALIAS www\n"
	for _, dry := range []*bool{yes(), no()} {
		im, url := newImporter(t, fakeAPI(export, nil))
		rep, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: dry, Forwarders: no(), DHCP: no()})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, it := range rep.Items {
			found = found || it.Kind == "zone" && it.Action == "create" && strings.Contains(it.Detail, "2 non pris en charge")
		}
		if !found {
			t.Fatalf("dry run %v: %+v", *dry, rep.Items)
		}
	}
}
