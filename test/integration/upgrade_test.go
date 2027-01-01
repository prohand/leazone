//go:build integration

package integration

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/pquerna/otp/totp"
)

// upgradeFrom is the published image the cluster starts from. 1.13.1 is the
// last version that makes Ed25519 cluster keys: it stays here on purpose, a
// more recent one would no longer test the move to P-384. Nodes more than one
// minor version apart do not work together: the tested image is numbered 1.14
// (testVersion), whatever the next release is.
const upgradeFrom = "ghcr.io/prohand/leazone:1.13.1@sha256:a86feffb0a646bb4c4dfb9af66e0c97651f043498c3e38b123bb3513de4433aa"

const (
	upNet  = "lzup"
	upVIP  = "10.89.0.50"
	upZone = "maison.lan"
)

var upIP = map[string]string{"lzup1": "10.89.0.11", "lzup2": "10.89.0.12", "lzupw": "10.89.0.13"}

// upEnv is a cluster made from the web interface, as a user does: its key is
// in the database, and can then be changed (a key given by a file cannot).
type upEnv struct {
	t     *testing.T
	dir   string
	pool  *x509.CertPool
	token string
}

type upView struct {
	Role    string
	Nodes   []struct{ Online bool }
	Gaps    []struct{ Kind, Detail string }
	Witness struct{ Reachable bool }
	Key     struct {
		Phase          string
		P384           bool
		WitnessFileOld bool
	}
}

func (e *upEnv) cleanup() {
	for c := range upIP {
		exec.Command("docker", "rm", "-f", c).Run()
		exec.Command("docker", "volume", "rm", "-f", c+"-data").Run()
	}
	exec.Command("docker", "network", "rm", upNet).Run()
}

// start runs a node, or replaces it with another image on the same data.
func (e *upEnv) start(name, image string) {
	e.t.Helper()
	// A clean stop, as "docker compose up -d" does.
	exec.Command("docker", "stop", "-t", "10", name).Run()
	exec.Command("docker", "rm", "-f", name).Run()
	args := []string{"run", "-d", "--name", name, "--network", upNet, "--ip", upIP[name], "--user", "1000:1000", "--read-only",
		"--tmpfs", "/tmp:mode=1777", "--tmpfs", "/logs:mode=1777", "--security-opt", "no-new-privileges:true",
		"--cap-drop", "ALL", "-v", name + "-data:/data"}
	if name == "lzupw" {
		args = append(args, "-e", "LEAZONE_CLUSTER_LISTEN=:7443", "-e", "LEAZONE_WITNESS_KEY_FILE=/run/witness_key",
			"-v", e.dir+"/witness_key:/run/witness_key:ro", image, "witness")
	} else {
		args = append(args, "--cap-add", "NET_BIND_SERVICE", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
			"-v", e.dir+"/tls:/data/tls:ro")
		if name == "lzup1" { // the second node has no account: it joins
			args = append(args, "-e", "LEAZONE_ADMIN_PASSWORD_FILE=/run/admin_password", "-v", e.dir+"/admin_password:/run/admin_password:ro")
		}
		args = append(args, image)
	}
	run(e.t, "docker", args...)
}

func (e *upEnv) client(name string) *api {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pool}, Proxy: nil}
	return &api{t: e.t, base: "https://" + upIP[name] + ":8443", hc: &http.Client{Jar: jar, Transport: tr, Timeout: 20 * time.Second}}
}

// tok calls the API of a node with the admin API token (0: no answer).
func (e *upEnv) tok(name, method, path string, body, out any) int {
	e.t.Helper()
	a := e.client(name)
	a.hc.Timeout = 5 * time.Second
	return a.doToken(method, path, body, out, e.token)
}

func (e *upEnv) view(name string) (v upView) {
	e.t.Helper()
	if e.tok(name, "GET", "/api/v1/cluster", nil, &v) != 200 {
		return upView{}
	}
	return v
}

func (e *upEnv) wait(what string, d time.Duration, ok func() bool) {
	e.t.Helper()
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		if ok() {
			return
		}
	}
	e.t.Fatalf("after %s, still waiting for: %s\nnode 1: %+v\nnode 2: %+v", d, what, e.view("lzup1"), e.view("lzup2"))
}

// waitCluster waits for a healthy cluster with this primary. During an update,
// the difference of version is the only gap.
func (e *upEnv) waitCluster(primary string, updating bool) {
	e.t.Helper()
	secondary := map[string]string{"lzup1": "lzup2", "lzup2": "lzup1"}[primary]
	e.wait("a healthy cluster, primary "+primary, 90*time.Second, func() bool {
		p, s := e.view(primary), e.view(secondary)
		gapsOK := len(p.Gaps) == 0 && len(s.Gaps) == 0
		if updating {
			gapsOK = len(p.Gaps) == 1 && p.Gaps[0].Kind == "version" && len(s.Gaps) == 1 && s.Gaps[0].Kind == "version"
		}
		online := 0
		for _, n := range p.Nodes {
			if n.Online {
				online++
			}
		}
		return p.Role == "primary" && s.Role == "secondary" && online == 2 && p.Witness.Reachable && gapsOK
	})
}

// signers returns "algorithm/key tag" of each signature of the record of the
// test, asked to server (nil: no answer, or not the right one).
func signers(server string) []string {
	c := &dns.Client{Timeout: 2 * time.Second}
	q := new(dns.Msg)
	q.SetQuestion("nas."+upZone+".", dns.TypeA)
	q.SetEdns0(1232, true)
	r, _, err := c.Exchange(q, net.JoinHostPort(server, "53"))
	if err != nil {
		return nil
	}
	var out []string
	found := false
	for _, rr := range r.Answer {
		switch rr := rr.(type) {
		case *dns.A:
			found = rr.A.String() == "10.89.0.20"
		case *dns.RRSIG:
			out = append(out, fmt.Sprintf("%d/%d", rr.Algorithm, rr.KeyTag))
		}
	}
	if !found {
		return nil
	}
	slices.Sort(out)
	return out
}

var setupCodeRe = regexp.MustCompile(`\b[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b`)

// A cluster of the last version with Ed25519 keys is updated node by node,
// then moved to P-384. The names, the signatures and the leases stay the same.
func TestUpgrade(t *testing.T) {
	from := os.Getenv("LEAZONE_UPGRADE_FROM")
	if from == "" {
		from = upgradeFrom
	}
	to := image(t)
	run(t, "docker", "pull", "-q", from)

	e := &upEnv{t: t, dir: t.TempDir()}
	os.Chmod(e.dir, 0o755)
	e.cleanup()
	t.Cleanup(func() {
		if t.Failed() {
			for c := range upIP {
				out, _ := exec.Command("docker", "logs", "--tail", "40", c).CombinedOutput()
				t.Logf("--- %s ---\n%s", c, out)
			}
		}
		if os.Getenv("KEEP") == "" {
			e.cleanup()
		}
	})
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(e.dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Mkdir(filepath.Join(e.dir, "tls"), 0o755)
	cert, key, pool := certFor(t, upIP["lzup1"], upIP["lzup2"])
	e.pool = pool
	write("tls/cert.pem", cert)
	write("tls/key.pem", key)
	write("admin_password", []byte("integration admin password\n"))
	run(t, "docker", "network", "create", "--subnet", "10.89.0.0/24", "--ip-range", "10.89.0.0/26", upNet)

	// The cluster, made with the published version.
	ready := func(name string) {
		t.Helper()
		e.wait(name+" ready", 60*time.Second, func() bool {
			return exec.Command("docker", "exec", name, "/leazone", "healthcheck").Run() == nil
		})
	}
	e.start("lzup1", from)
	e.start("lzup2", from)
	ready("lzup1")
	a1 := e.client("lzup1")
	a1.loginAdmin()
	used := time.Now().Unix() / 30 // period of the TOTP code of the login: it works once
	var cred struct{ JoinCode, WitnessKey string }
	if s := a1.do("POST", "/api/v1/cluster/setup", map[string]string{"nodeName": "lzup1", "address": upIP["lzup1"], "peer": upIP["lzup2"],
		"witness": upIP["lzupw"], "vip": upVIP}, &cred); s != 200 {
		t.Fatalf("create the cluster: %d", s)
	}
	write("witness_key", []byte(cred.WitnessKey+"\n"))
	e.start("lzupw", from)
	var tk struct{ Token string }
	if s := a1.do("POST", "/api/v1/me/tokens", map[string]string{"name": "upgrade-test", "scope": "write"}, &tk); s != 201 {
		t.Fatalf("token: %d", s)
	}
	e.token = tk.Token
	run(t, "docker", "restart", "-t", "10", "lzup1")

	ready("lzup2")
	logs, _ := exec.Command("docker", "logs", "lzup2").CombinedOutput()
	if s := e.client("lzup2").do("POST", "/api/v1/setup/join", map[string]string{"code": setupCodeRe.FindString(string(logs)),
		"joinCode": cred.JoinCode, "nodeName": "lzup2"}, nil); s != 200 {
		t.Fatalf("join: %d", s)
	}
	e.waitCluster("lzup1", false)

	// What must survive: a signed zone, a record, a lease.
	must := func(want int, method, path string, body, out any) {
		t.Helper()
		var raw json.RawMessage
		if s := e.tok("lzup1", method, path, body, &raw); s != want {
			t.Fatalf("%s %s: %d, want %d\n%s", method, path, s, want, raw)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
		}
	}
	if s := a1.do("PUT", "/api/v1/cluster/settings", map[string]any{"heartbeatMs": 500, "failCount": 3, "leaseMs": 4000,
		"failbackMode": "auto", "failbackDelaySec": 5, "dhcpMode": "load-balancing"}, nil); s != 200 {
		t.Fatalf("cluster settings: %d", s)
	}
	if s := a1.do("PUT", "/api/v1/settings/modules", map[string]bool{"dnssec": true}, nil); s != 200 {
		t.Fatalf("modules: %d", s)
	}
	var zone struct{ ID string }
	must(201, "POST", "/api/v1/dns/zones", map[string]any{"name": upZone}, &zone)
	must(201, "POST", "/api/v1/dns/zones/"+zone.ID+"/records", map[string]any{"name": "nas", "type": "A", "data": map[string]string{"ip": "10.89.0.20"}}, nil)
	must(200, "POST", "/api/v1/dnssec/zones/"+zone.ID+"/enable", map[string]any{"algorithm": 13}, nil)
	must(200, "POST", "/api/v1/dnssec/zones/"+zone.ID+"/ds-published", nil, nil)
	must(201, "POST", "/api/v1/dhcp/scopes", map[string]any{"name": "lan", "network": "10.89.0.0/24", "rangeStart": "10.89.0.100",
		"rangeEnd": "10.89.0.150", "interface": "eth0", "ddnsDomain": upZone, "dnsServers": []string{upVIP}}, nil)
	must(200, "PATCH", "/api/v1/interfaces/eth0", map[string]any{"dnsEnabled": true, "dhcpEnabled": true}, nil)
	var sigs []string
	e.wait("a signed answer on the virtual IP", 20*time.Second, func() bool { sigs = signers(upVIP); return len(sigs) == 1 })
	lease := udhcpc(t, upNet, 1)
	same := func(step string) {
		t.Helper()
		e.wait(step+": the same signed answer on the virtual IP", 20*time.Second, func() bool { return slices.Equal(signers(upVIP), sigs) })
		if ip := udhcpc(t, upNet, 1); ip != lease {
			t.Fatalf("%s: the client had %s, it now gets %s", step, lease, ip)
		}
	}
	t.Logf("✔ cluster of %s: signature %s, lease %s", from, sigs[0], lease)

	// Node 2, then node 1: each time the other one serves.
	e.start("lzup2", to)
	e.waitCluster("lzup1", true)
	must(409, "POST", "/api/v1/dns/zones", map[string]any{"name": "pendant.lan"}, nil)
	same("node 2 updated")
	t.Log("✔ node 2 updated: it follows the older primary, the configuration is read-only")

	run(t, "docker", "stop", "-t", "10", "lzup1")
	e.wait("node 2 primary, with the older witness", 40*time.Second, func() bool { return e.view("lzup2").Role == "primary" })
	same("node 1 stopped")
	e.start("lzup1", to)
	e.waitCluster("lzup1", false)
	same("node 1 updated")
	must(201, "POST", "/api/v1/dns/zones", map[string]any{"name": "apres.lan"}, nil)
	t.Log("✔ node 1 updated: node 2 served meanwhile, then gave the role back")

	// The key: refused before the witness is updated, accepted after.
	e.wait("a new TOTP code", 35*time.Second, func() bool { return time.Now().Unix()/30 > used })
	code, _ := totp.GenerateCode(a1.totpSecret, time.Now())
	if s := a1.do("POST", "/api/v1/auth/step-up/totp", map[string]string{"code": code}, nil); s != 200 {
		t.Fatalf("step-up: %d", s)
	}
	change := func() (int, string) {
		var p struct{ Detail string }
		return a1.do("POST", "/api/v1/cluster/key", map[string]bool{}, &p), p.Detail
	}
	if s, detail := change(); s != 409 || !strings.Contains(detail, "témoin") {
		t.Fatalf("key change with an older witness: %d %q", s, detail)
	}
	e.start("lzupw", to)
	e.waitCluster("lzup1", false)
	e.wait("the key change accepted", 30*time.Second, func() bool { s, _ := change(); return s == 200 })
	e.wait("the new key on both nodes", 30*time.Second, func() bool {
		k1, k2 := e.view("lzup1").Key, e.view("lzup2").Key
		return k1.P384 && k2.P384 && k1.Phase == "" && k2.Phase == ""
	})
	t.Log("✔ cluster key: refused with the older witness, then changed to P-384")

	// The witness starts again with the key its administrator copies.
	if s := a1.do("GET", "/api/v1/cluster/credentials", nil, &cred); s != 200 || !strings.HasPrefix(cred.WitnessKey, "lzw2-") {
		t.Fatalf("credentials: %d", s)
	}
	write("witness_key", []byte(cred.WitnessKey+"\n"))
	e.start("lzupw", to)
	e.wait("the witness with its new key file", 30*time.Second, func() bool {
		v := e.view("lzup1")
		return v.Witness.Reachable && !v.Key.WitnessFileOld
	})
	e.waitCluster("lzup1", false)

	// With the new key, the other node can still take over.
	run(t, "docker", "stop", "-t", "10", "lzup1")
	e.wait("node 2 primary, with the new key", 40*time.Second, func() bool { return e.view("lzup2").Role == "primary" })
	same("new key, node 1 stopped")
	run(t, "docker", "start", "lzup1")
	e.waitCluster("lzup1", false)
	t.Log("✔ new key: node 2 takes over, then node 1 comes back")

	// The zone signed by the older version moves to P-384: both signatures.
	must(200, "POST", "/api/v1/dnssec/zones/"+zone.ID+"/algorithm", map[string]any{"algorithm": 14}, nil)
	for _, n := range []string{"lzup1", "lzup2"} {
		e.wait("both signatures on "+n, 20*time.Second, func() bool {
			s := signers(upIP[n])
			return len(s) == 2 && s[0] == sigs[0] && strings.HasPrefix(s[1], "14/")
		})
	}
	t.Log("✔ the zone is signed with both algorithms on the two nodes")
}
