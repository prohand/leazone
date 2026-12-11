package technitium

import (
	"context"
	"net/http"
	"testing"
)

// CAA, HTTPS and SVCB records of a Technitium zone are imported; a disabled
// one is left out.
func TestNewTypesImported(t *testing.T) {
	export := "$ORIGIN example.org.\n$TTL 3600\n" +
		"@ IN CAA 0 issue \"letsencrypt.org\"\n" +
		"@ IN CAA 0 issuewild \";\"\n" +
		"www IN HTTPS 1 . alpn=\"h2,h3\" port=\"443\"\n" +
		"_dns IN SVCB 1 www.example.org. alpn=\"h2\"\n"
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
				{"name":"example.org","type":"CAA","disabled":true,"rData":{"flags":0,"tag":"issuewild","value":";"}},
				{"name":"www.example.org","type":"HTTPS","disabled":false,"rData":{"svcPriority":1,"svcTargetName":"","svcParams":{"alpn":"h2,h3"}}}]}}`))
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	})
	ctx := context.Background()
	rep, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: no(), DHCP: no(), Forwarders: no()})
	if err != nil {
		t.Fatal(err)
	}
	z, err := im.DNS.ZoneByName(ctx, "example.org")
	if err != nil {
		t.Fatalf("zone: %v %+v", err, rep.Items)
	}
	recs, _ := im.DNS.Records(ctx, z.ID)
	got := map[string]int{}
	for _, r := range recs {
		got[r.Type]++
		if r.Type == "CAA" && r.Data.Tag != "issue" {
			t.Errorf("disabled CAA imported: %+v", r.Data)
		}
		if r.Type == "HTTPS" && (r.Data.Params != "alpn=h2,h3 port=443" || r.Data.Target != ".") {
			t.Errorf("HTTPS: %+v", r.Data)
		}
	}
	if got["CAA"] != 1 || got["HTTPS"] != 1 || got["SVCB"] != 1 {
		t.Fatalf("records: %v, report %+v", got, rep.Items)
	}
}
