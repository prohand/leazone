package technitium

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const scopeJSON = `{"status":"ok","response":{"name":"lan","startingAddress":"192.168.5.100","endingAddress":"192.168.5.200",
	"subnetMask":"255.255.255.0","leaseTimeDays":1,"routerAddress":"192.168.5.1",
	"domainSearchList":["lan.example","example"],
	"staticRoutes":[{"destination":"10.0.0.0","subnetMask":"255.0.0.0","router":"192.168.5.254"}],
	"serverAddress":"192.168.5.10","bootFileName":"pxelinux.0","tftpServerAddresses":["192.168.5.10"],
	"vendorInfo":[{"identifier":"PXEClient","information":"06:01:08"}],"allowOnlyReservedLeases":true,
	"reservedLeases":[
		{"hardwareAddress":"00-11-22-33-44-55","address":"192.168.5.20"},
		{"hardwareAddress":"00-11-22-33-44-66","address":"10.9.9.9"},
		{"hardwareAddress":"zz","address":"192.168.5.21"},
		{"hardwareAddress":"00-11-22-33-44-77","address":"192.168.5.20"}]}}`

func scopeAPI(logouts *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/login":
			w.Write([]byte(`{"status":"ok","token":"session"}`))
		case "/api/user/logout":
			logouts.Add(1)
			w.Write([]byte(`{"status":"ok"}`))
		case "/api/settings/get":
			w.Write([]byte(`{"status":"ok","response":{"version":"13.0"}}`))
		case "/api/dhcp/scopes/list":
			w.Write([]byte(`{"status":"ok","response":{"scopes":[{"name":"lan","enabled":true}]}}`))
		case "/api/dhcp/scopes/get":
			w.Write([]byte(scopeJSON))
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	}
}

// Scope settings Leazone has as options are imported, the others are named
// in the report; reservations are checked in the preview; the session
// opened by the login is closed.
func TestScopeExtras(t *testing.T) {
	var logouts atomic.Int32
	im, url := newImporter(t, scopeAPI(&logouts))
	ctx := context.Background()
	rep, err := im.Run(ctx, Options{URL: url, Username: "admin", Password: "pw", DryRun: yes(), Zones: no(), Forwarders: no()})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, it := range rep.Items {
		actions = append(actions, it.Kind+":"+it.Name+":"+it.Action)
		if it.Kind == "scope" && (!strings.Contains(it.Detail, "constructeur") || !strings.Contains(it.Detail, "clients réservés seulement")) {
			t.Errorf("scope detail without the settings left out: %s", it.Detail)
		}
	}
	want := "scope:lan:create reservation:192.168.5.20:create reservation:10.9.9.9:error reservation:192.168.5.21:error reservation:192.168.5.20:error"
	if strings.Join(actions, " ") != want {
		t.Fatalf("preview: %v", actions)
	}
	if logouts.Load() != 1 {
		t.Fatalf("logout calls: %d", logouts.Load())
	}
	if _, err := im.Run(ctx, Options{URL: url, Username: "admin", Password: "pw", DryRun: no(), Zones: no(), Forwarders: no()}); err != nil {
		t.Fatal(err)
	}
	scopes, _ := im.DHCP.Scopes(ctx)
	if len(scopes) != 1 {
		t.Fatalf("scopes: %d", len(scopes))
	}
	// PXE boot server and file, and "known clients only", are kept as such.
	if sc := scopes[0]; sc.NextServer != "192.168.5.10" || sc.BootFile != "pxelinux.0" || !sc.KnownOnly {
		t.Errorf("boot = %q %q, known only = %v", sc.NextServer, sc.BootFile, sc.KnownOnly)
	}
	got := map[int]string{}
	for _, o := range scopes[0].Options {
		got[o.Code] = o.Value
	}
	for code, v := range map[int]string{
		119: "03:6c:61:6e:07:65:78:61:6d:70:6c:65:00:07:65:78:61:6d:70:6c:65:00",
		121: "08:0a:c0:a8:05:fe", 66: "192.168.5.10", 67: "pxelinux.0", 150: "192.168.5.10",
	} {
		if !strings.EqualFold(got[code], v) {
			t.Errorf("option %d = %q, want %q", code, got[code], v)
		}
	}
}
