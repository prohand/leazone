package dnssrv

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// watch notes the questions each server gets, "name TYPE".
func watch(it *iterator) map[string][]string {
	seen := map[string][]string{}
	next := it.exchange
	it.exchange = func(ctx context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
		a := to.Addr().String()
		seen[a] = append(seen[a], m.Question[0].Name+" "+dns.TypeToString[m.Question[0].Qtype])
		return next(ctx, m, to)
	}
	return seen
}

// Each server only sees the part of the name it needs.
func TestQnameMinimised(t *testing.T) {
	it, _, srv := testInternet(t)
	srv["example"].zones["example.com."] = append(srv["example"].zones["example.com."],
		mustRR(t, "a.host.lab.example.com. 60 IN MX 1 www.example.com."), mustRR(t, "b.host.lab.example.com. 60 IN A 198.51.100.9"),
		mustRR(t, "host.lab.example.com. 60 IN TXT x"), mustRR(t, "lab.example.com. 60 IN CNAME www.example.com."))
	seen := watch(it)
	if r := iterAsk(t, it, "A.host.lab.example.com.", dns.TypeMX); answers(r) != "a.host.lab.example.com. MX 1" {
		t.Fatalf("answer: %v", r)
	}
	for server, want := range map[string][]string{
		"192.0.2.1": {"com. A"},
		"192.0.2.2": {"example.com. A"},
		"192.0.2.3": {"lab.example.com. A", "host.lab.example.com. A", "a.host.lab.example.com. MX"},
	} {
		if !slices.Equal(seen[server], want) {
			t.Errorf("%s asked for %q, want %q", server, seen[server], want)
		}
	}
	// What was learnt serves the next name.
	seen["192.0.2.3"] = nil
	iterAsk(t, it, "b.host.lab.example.com.", dns.TypeA)
	if want := []string{"b.host.lab.example.com. A"}; !slices.Equal(seen["192.0.2.3"], want) {
		t.Errorf("second name: %q, want %q", seen["192.0.2.3"], want)
	}
	it.forget("example.com.")
	if len(it.inner) != 0 {
		t.Errorf("kept after a flush: %v", it.inner)
	}
	// A domain that does not exist: the host in it is told to nobody.
	for _, name := range []string{"nas.maison.lan.", "nas.unknown.com."} {
		r := iterAsk(t, it, name, dns.TypeA)
		if r.Rcode != dns.RcodeNameError || len(r.Ns) != 1 || r.Question[0].Name != name {
			t.Errorf("%s: %v", name, r)
		}
	}
	for server, list := range seen {
		if strings.Contains(strings.Join(list, " "), "nas.") {
			t.Errorf("%s got a host name: %q", server, list)
		}
	}
}

// Servers that answer a part of a name badly still give the whole one.
func TestQnameMinimisedBadServers(t *testing.T) {
	const name = "www.lab.example.com."
	for what, fault := range map[string]func(r *dns.Msg) error{
		"empty name denied": func(r *dns.Msg) error { return nil }, // by fakeAuth
		"refused":           func(r *dns.Msg) error { r.Rcode, r.Ns = dns.RcodeRefused, nil; return nil },
		"server failure":    func(r *dns.Msg) error { r.Rcode, r.Ns = dns.RcodeServerFailure, nil; return nil },
		"no answer":         func(r *dns.Msg) error { return errors.New("i/o timeout") },
	} {
		it, _, srv := testInternet(t)
		srv["example"].zones["example.com."] = append(srv["example"].zones["example.com."], mustRR(t, name+" 60 IN A 198.51.100.9"))
		next := it.exchange
		it.exchange = func(ctx context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
			r, err := next(ctx, m, to)
			if err == nil && m.Question[0].Name == "lab.example.com." {
				err = fault(r)
			}
			return r, err
		}
		if r := iterAsk(t, it, name, dns.TypeA); answers(r) != name+" A 198.51.100.9" {
			t.Errorf("%s: %v", what, r)
		}
	}
}

// A long name costs a bounded number of queries.
func TestQnameMinimisedBounded(t *testing.T) {
	it, _, srv := testInternet(t)
	srv["example"].tamper = func(r *dns.Msg) { r.Rcode = dns.RcodeSuccess }
	seen := watch(it)
	for _, labels := range []int{12, 34, 60, 120} {
		it.flush()
		clear(seen)
		name := strings.Repeat("0.", labels-2) + "example.com."
		if r := iterAsk(t, it, name, dns.TypePTR); r.Rcode != dns.RcodeSuccess {
			t.Fatalf("%d labels: %v", labels, r)
		}
		list := seen["192.0.2.3"]
		if len(list) > maxShort-1 || list[len(list)-1] != name+" PTR" || len(seen["192.0.2.1"])+len(seen["192.0.2.2"]) != 2 {
			t.Errorf("%d labels: %d queries: %q", labels, len(list), list)
		}
	}
}

// The proofs received for a part of a name are good for the whole one.
func TestQnameMinimisedValidated(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		ksk, _ := dnssec.Generate("maison.lan", dnssec.KSK, dns.ED25519)
		zsk, _ := dnssec.Generate("maison.lan", dnssec.ZSK, dns.ED25519)
		ksk.State, zsk.State = dnssec.StateActive, dnssec.StateActive
		auth := New(quiet, 0)
		auth.SetDNSSEC(DNSSECConfig{Keys: map[string][]*dnssec.Key{"z1": {ksk, zsk}}, NSECMode: map[string]string{"z1": mode}})
		z, recs := testZones()
		recs["z1"] = append(recs["z1"], &dnsconf.Record{Name: "a.b.deep", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.80"}})
		auth.Load(z, recs, nil, dnsconf.DefaultSettings())

		val := New(quiet, 0)
		val.iter.roots = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
		val.iter.exchange = func(_ context.Context, m *dns.Msg, to netip.AddrPort) (*dns.Msg, error) {
			if to.Addr().String() == "192.0.2.2" {
				r, _ := auth.handle(context.Background(), m.Copy(), netip.MustParseAddr("8.8.8.8"))
				return r, nil
			}
			r := new(dns.Msg)
			r.SetReply(m)
			switch m.Question[0].Name {
			case "maison.lan.":
				r.Ns, r.Extra = []dns.RR{mustRR(t, "maison.lan. 600 IN NS ns.maison.lan.")}, []dns.RR{mustRR(t, "ns.maison.lan. 600 IN A 192.0.2.2")}
			case "lan.":
				r.Authoritative, r.Ns = true, []dns.RR{mustRR(t, ". 600 IN SOA . . 1 2 3 4 5")}
			default:
				t.Errorf("the root was asked for %s", m.Question[0].Name)
			}
			return r, nil
		}
		val.SetTrustAnchors([]*dns.DS{ksk.DNSKEY.ToDS(dns.SHA256)})
		val.SetDNSSEC(DNSSECConfig{Validate: true})
		st := dnsconf.DefaultSettings()
		st.Recursive = true
		val.Load(nil, nil, nil, st)
		for name, want := range map[string]int{"a.b.deep": dns.RcodeSuccess, "b.deep": dns.RcodeSuccess, "x.b.deep": dns.RcodeNameError,
			"w.x.y.z": dns.RcodeNameError, "x.y.www": dns.RcodeNameError, "x.y.dev": dns.RcodeSuccess} {
			if m := askDO(val, name+".maison.lan", dns.TypeA); m.Rcode != want || !m.AuthenticatedData {
				t.Errorf("%s %s: %v", mode, name, m)
			}
		}
	}
}

// A name without domain is not sent to the root servers, unless a forwarder
// serves it or it is asked for as a top-level domain.
func TestSingleLabelNamesNotLeaked(t *testing.T) {
	it, _, _ := testInternet(t)
	seen := watch(it)
	e := New(quiet, 0)
	e.iter = it
	st := dnsconf.DefaultSettings()
	st.Recursive = true
	z, recs := testZones()
	z[0].Name = "nas"
	corp := fwd("c", "corp", "udp", "127.0.0.1", startUDPTCP(t, &upstreamHandler{ip: "10.9.9.9"}))
	e.Load(z, recs, []*dnsconf.Forwarder{corp}, st)
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeMX, dns.TypeHTTPS, dns.TypeANY} {
		if m := ask(t, e, "Laptop-of-Bob", qt, "192.168.1.2"); m.Rcode != dns.RcodeNameError || !hasRR(m.Ns, dns.TypeSOA) {
			t.Errorf("%s: %v", dns.TypeToString[qt], m)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("sent out: %v", seen)
	}
	if m := ask(t, e, "corp", dns.TypeA, "192.168.1.2"); len(m.Answer) != 1 {
		t.Errorf("name of a forwarder: %v", m)
	}
	if m := ask(t, e, "www.nas", dns.TypeA, "192.168.1.2"); len(m.Answer) != 1 {
		t.Errorf("local zone of one label: %v", m)
	}
	if m := ask(t, e, "com", dns.TypeSOA, "192.168.1.2"); len(m.Answer) != 1 {
		t.Errorf("top-level domain: %v", m)
	}
}
