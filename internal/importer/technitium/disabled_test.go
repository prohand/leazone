package technitium

import (
	"context"
	"net/http"
	"testing"
)

// Disabled zones and records of Technitium do not become active in Leazone:
// a disabled primary zone and disabled records are left out (with a report
// line), disabled forwarders are imported disabled.
func TestDisabledObjects(t *testing.T) {
	export := "$ORIGIN example.org.\n$TTL 3600\nwww IN A 192.0.2.1\nold IN A 192.0.2.2\n@ IN MX 10 mail.example.org.\n"
	im, url := newImporter(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.URL.Path {
		case "/api/settings/get":
			w.Write([]byte(`{"status":"ok","response":{"version":"13.0"}}`))
		case "/api/zones/list":
			w.Write([]byte(`{"status":"ok","response":{"zones":[
				{"name":"example.org","type":"Primary"},
				{"name":"off.example","type":"Primary","disabled":true},
				{"name":"corp.lan","type":"Forwarder"},
				{"name":"lab.lan","type":"Forwarder","disabled":true}]}}`))
		case "/api/zones/export":
			if r.PostForm.Get("zone") != "example.org" {
				t.Errorf("export of %s", r.PostForm.Get("zone"))
			}
			w.Write([]byte(export))
		case "/api/zones/records/get":
			switch r.PostForm.Get("zone") {
			case "example.org":
				w.Write([]byte(`{"status":"ok","response":{"records":[
					{"name":"www.example.org","type":"A","disabled":false,"rData":{"ipAddress":"192.0.2.1"}},
					{"name":"old.example.org","type":"A","disabled":true,"rData":{"ipAddress":"192.0.2.2"}},
					{"name":"example.org","type":"MX","disabled":true,"rData":{"preference":10,"exchange":"mail.example.org"}}]}}`))
			case "corp.lan":
				w.Write([]byte(`{"status":"ok","response":{"records":[
					{"name":"corp.lan","type":"FWD","disabled":false,"rData":{"protocol":"Udp","forwarder":"10.0.0.1"}},
					{"name":"corp.lan","type":"FWD","disabled":true,"rData":{"protocol":"Udp","forwarder":"10.0.0.2"}}]}}`))
			case "lab.lan":
				w.Write([]byte(`{"status":"ok","response":{"records":[
					{"name":"lab.lan","type":"FWD","disabled":false,"rData":{"protocol":"Udp","forwarder":"10.0.0.3"}}]}}`))
			}
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	})
	ctx := context.Background()
	rep, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: no(), DHCP: no()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := im.DNS.ZoneByName(ctx, "off.example"); err == nil {
		t.Fatal("disabled zone imported")
	}
	z, err := im.DNS.ZoneByName(ctx, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	recs, _ := im.DNS.Records(ctx, z.ID)
	if len(recs) != 1 || recs[0].Name != "www" {
		for _, r := range recs {
			t.Logf("%+v", r)
		}
		t.Fatalf("records: %d, report %+v", len(recs), rep.Items)
	}
	fw, _ := im.DNS.Forwarders(ctx)
	want := map[string]bool{"10.0.0.1": true, "10.0.0.2": false, "10.0.0.3": false}
	for _, f := range fw {
		if e, ok := want[f.Address]; !ok || e != f.Enabled {
			t.Errorf("forwarder %s enabled=%v", f.Address, f.Enabled)
		}
		delete(want, f.Address)
	}
	if len(want) != 0 {
		t.Fatalf("missing forwarders %v", want)
	}
}

// A disabled TXT record with a quote, a backslash or a control character is
// recognized in the zone export (presentation format) from the raw text the
// API gives.
func TestDisabledTXTEscaped(t *testing.T) {
	export := "$ORIGIN example.org.\n$TTL 3600\n" +
		`a IN TXT "say \"hi\" c:\\dir\009tab"` + "\n" +
		`b IN TXT "keep \"me\"" "v=1"` + "\n"
	im, url := newImporter(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.URL.Path {
		case "/api/settings/get":
			w.Write([]byte(`{"status":"ok","response":{"version":"13.0"}}`))
		case "/api/zones/list":
			w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"example.org","type":"Primary"}]}}`))
		case "/api/zones/export":
			w.Write([]byte(export))
		case "/api/zones/records/get":
			w.Write([]byte(`{"status":"ok","response":{"records":[
				{"name":"a.example.org","type":"TXT","disabled":true,"rData":{"text":"say \"hi\" c:\\dir\ttab"}},
				{"name":"b.example.org","type":"TXT","disabled":false,"rData":{"text":"keep \"me\"v=1"}}]}}`))
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	})
	ctx := context.Background()
	if _, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: no(), DHCP: no(), Forwarders: no()}); err != nil {
		t.Fatal(err)
	}
	z, err := im.DNS.ZoneByName(ctx, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	recs, _ := im.DNS.Records(ctx, z.ID)
	if len(recs) != 1 || recs[0].Name != "b" {
		for _, r := range recs {
			t.Logf("%+v", r)
		}
		t.Fatalf("records: %d", len(recs))
	}
	if want := `"keep \"me\"" "v=1"`; recs[0].Value != want { // its strings are kept
		t.Fatalf("value %s, want %s", recs[0].Value, want)
	}
}
