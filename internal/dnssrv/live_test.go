package dnssrv

import (
	"net/netip"
	"os"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// The resolution from the real root servers, with DNSSEC validation. It needs
// a direct access to port 53 of the Internet: only run by the CI, with
// LEAZONE_LIVE_DNS=1.
func TestLiveResolution(t *testing.T) {
	if os.Getenv("LEAZONE_LIVE_DNS") == "" {
		t.Skip("LEAZONE_LIVE_DNS not set")
	}
	e := New(quiet, 0)
	e.SetDNSSEC(DNSSECConfig{Validate: true}) // before Load, which reads it
	e.Load(nil, nil, nil, dnsconf.Settings{Recursive: true, RecursionNetworks: []string{"127.0.0.0/8"}, CacheSize: 10000})
	if e.validator.Load() == nil {
		t.Fatal("answers are not validated")
	}
	local := netip.MustParseAddr("127.0.0.1")
	type want struct {
		name  string
		qtype uint16
		rcode string
	}
	var list []want
	// Large sites behind CDNs (long CNAME chains), many TLDs, signed and
	// unsigned zones, deep names.
	for _, n := range []string{"www.google.com", "www.microsoft.com", "www.apple.com", "www.amazon.com", "www.netflix.com", "outlook.office365.com",
		"www.github.com", "ghcr.io", "registry-1.docker.io", "www.cloudflare.com", "www.wikipedia.org", "www.debian.org", "deb.debian.org",
		"archive.ubuntu.com", "www.kernel.org", "www.isc.org", "www.nic.fr", "www.afnic.fr", "www.free.fr", "www.orange.fr", "www.ovh.com",
		"www.impots.gouv.fr", "www.service-public.fr", "www.laposte.fr", "www.lemonde.fr", "www.bbc.co.uk", "www.gov.uk", "www.spiegel.de",
		"www.heise.de", "www.nic.cz", "www.sidn.nl", "www.iis.se", "www.internetsociety.org", "www.ietf.org", "www.icann.org", "www.akamai.com",
		"s3.eu-west-3.amazonaws.com", "acme-v02.api.letsencrypt.org", "play.googleapis.com", "www.facebook.com", "www.whatsapp.com",
		"www.instagram.com", "www.youtube.com", "www.twitch.tv", "store.steampowered.com", "www.spotify.com", "www.tiktok.com",
		"time.windows.com", "www.nasa.gov", "www.ripe.net"} {
		list = append(list, want{n, dns.TypeA, "NOERROR"})
	}
	ptr6, _ := dns.ReverseAddr("2606:4700:4700::1111")
	list = append(list, want{"www.google.com", dns.TypeAAAA, "NOERROR"}, want{"gmail.com", dns.TypeMX, "NOERROR"},
		want{"fr", dns.TypeNS, "NOERROR"}, want{"org", dns.TypeDS, "NOERROR"}, want{"cloudflare.com", dns.TypeDNSKEY, "NOERROR"},
		want{"1.1.1.1.in-addr.arpa", dns.TypePTR, "NOERROR"}, want{"8.8.8.8.in-addr.arpa", dns.TypePTR, "NOERROR"},
		want{ptr6, dns.TypePTR, "NOERROR"},
		want{"nonexistent-leazone-test.com", dns.TypeA, "NXDOMAIN"}, want{"a.b.nonexistent-leazone-test.fr", dns.TypeA, "NXDOMAIN"},
		want{"nas", dns.TypeA, "NXDOMAIN"}, want{"www.dnssec-failed.org", dns.TypeA, "SERVFAIL"})

	failed := make([]string, len(list))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i, w := range list {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			var r LookupResult
			for range 3 { // a server may be slow for once
				if r = e.Lookup(t.Context(), w.name, w.qtype, local); r.Rcode == w.rcode && (w.rcode != "NOERROR" || len(r.Answers) > 0) {
					return
				}
			}
			failed[i] = r.Rcode
		})
	}
	wg.Wait()
	bad := 0
	for i, r := range failed {
		if r != "" {
			bad++
			if list[i].rcode != "NOERROR" { // a wrong refusal is a nuisance, a wrong answer a flaw
				t.Errorf("%s: %s, want %s", list[i].name, r, list[i].rcode)
			}
			t.Logf("%s %s: %s, want %s", list[i].name, dns.TypeToString[list[i].qtype], r, list[i].rcode)
		}
	}
	t.Logf("%d of %d as expected", len(list)-bad, len(list))
	// Sites move and close: some may differ, not many.
	if bad > len(list)/20 {
		t.Fatalf("%d names of %d not resolved as expected", bad, len(list))
	}
}
