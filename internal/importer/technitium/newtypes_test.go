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

// TLSA, SSHFP, NAPTR, URI and DNAME are imported. A disabled one stays out,
// also when its value cannot be read: it must not start to answer.
func TestMoreTypesImported(t *testing.T) {
	const h1, h2 = "00112233445566778899AABBCCDDEEFF00112233", "ff112233445566778899AABBCCDDEEFF00112233"
	export := "$ORIGIN example.org.\n$TTL 3600\n" +
		"srv IN SSHFP 1 1 " + h1 + "\nsrv IN SSHFP 1 1 " + h2 + "\n" +
		"_443._tcp IN TLSA 3 1 0 0a0b\n_444._tcp IN TLSA 3 1 0 0a0b\n" +
		"tel IN NAPTR 10 20 \"u\" \"E2U+sip\" \"!^.*$!sip:a@b!\" .\ntel IN NAPTR 10 30 \"\" \"\" \"\" suite\n" +
		"_http._tcp IN URI 10 1 \"https://example.org/\"\n_http._tcp IN URI 20 1 \"https://example.net/\"\n" +
		"old IN DNAME new\nold2 IN DNAME new\n"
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
				{"name":"srv.example.org","type":"SSHFP","disabled":true,"rData":{"algorithm":"RSA","fingerprintType":"SHA1","fingerprint":"` + h2 + `"}},
				{"name":"_444._tcp.example.org","type":"TLSA","disabled":true,"rData":{"unknown":"x"}},
				{"name":"tel.example.org","type":"NAPTR","disabled":true,"rData":{"order":10,"preference":30,"flags":"","services":"","regexp":"","replacement":"suite.example.org"}},
				{"name":"_http._tcp.example.org","type":"URI","disabled":true,"rData":{"priority":20,"weight":1,"uri":"https://example.net/"}},
				{"name":"old2.example.org","type":"DNAME","disabled":true,"rData":{"dname":"new.example.org"}}]}}`))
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
	got := map[string]string{}
	for _, r := range recs {
		got[r.Name+" "+r.Type] += r.Value + ";"
	}
	want := map[string]string{"srv SSHFP": "1 1 " + h1 + ";", "_443._tcp TLSA": "3 1 0 0a0b;",
		"tel NAPTR": `10 20 "U" "E2U+sip" "!^.*$!sip:a@b!" .;`, "_http._tcp URI": `10 1 "https://example.org/";`, "old DNAME": "new.example.org.;"}
	if len(recs) != len(want) {
		t.Errorf("records: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
}
