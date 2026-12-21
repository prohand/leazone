package blocking

import "strings"

// Safe search forced by DNS, as documented by each provider: the name of the
// search engine becomes an alias (CNAME) of a host that always filters.
//   - Google: support.google.com/websearch/answer/186669
//   - YouTube: "Restricted Mode", support.google.com/a/answer/6214622
//   - Bing: "Blocking explicit content with SafeSearch", support.microsoft.com
//   - DuckDuckGo: duckduckgo.com/duckduckgo-help-pages/features/safe-search

// YouTube restriction levels.
const (
	YouTubeModerate = "moderate"
	YouTubeStrict   = "strict"
)

// SafeSearch tells which engines are forced to their filtered version.
type SafeSearch struct {
	Google     bool   `json:"google"`
	Bing       bool   `json:"bing"`
	DuckDuckGo bool   `json:"duckduckgo"`
	YouTube    string `json:"youtube"` // "" = off, moderate or strict
}

func (s SafeSearch) empty() bool { return s == SafeSearch{} }

type provider uint8

const (
	provGoogle provider = iota
	provBing
	provDuckDuckGo
	provYouTube
)

var providerNames = [...]string{"Google", "Bing", "DuckDuckGo", "YouTube"}

// target returns where the names of p are redirected ("" = left alone).
func (s SafeSearch) target(p provider) string {
	switch {
	case p == provGoogle && s.Google:
		return "forcesafesearch.google.com"
	case p == provBing && s.Bing:
		return "strict.bing.com"
	case p == provDuckDuckGo && s.DuckDuckGo:
		return "safe.duckduckgo.com"
	case p == provYouTube && s.YouTube == YouTubeStrict:
		return "restrict.youtube.com"
	case p == provYouTube && s.YouTube == YouTubeModerate:
		return "restrictmoderate.youtube.com"
	}
	return ""
}

// googleTLDs is the official list of the Google search domains
// (www.google.com/supported_domains).
const googleTLDs = `
com ad ae com.af com.ag al am co.ao com.ar as at com.au az ba com.bd be bf bg com.bh bi bj com.bn com.bo
com.br bs bt co.bw by com.bz ca cd cf cg ch ci co.ck cl cm cn com.co co.cr com.cu cv com.cy cz de dj dk dm
com.do dz com.ec ee com.eg es com.et fi com.fj fm fr ga ge gg com.gh com.gi gl gm gr com.gt gy com.hk hn hr
ht hu co.id ie co.il im co.in iq is it je com.jm jo co.jp co.ke com.kh ki kg co.kr com.kw kz la com.lb li lk
co.ls lt lu lv com.ly co.ma md me mg mk ml com.mm mn com.mt mu mv mw com.mx com.my co.mz com.na com.ng com.ni
ne nl no com.np nr nu co.nz com.om com.pa com.pe com.pg com.ph com.pk pl pn com.pr ps pt com.py com.qa ro ru
rw com.sa com.sb sc se com.sg sh si sk com.sl sn so sm sr st com.sv td tg co.th com.tj tl tm tn to com.tr tt
com.tw co.tz com.ua co.ug co.uk com.uy co.uz com.vc co.ve co.vi com.vn vu ws rs co.za co.zm co.zw cat`

// safeHosts maps the exact names of the search engines (no sub-domains) to
// their provider.
var safeHosts = func() map[string]provider {
	m := map[string]provider{
		"www.bing.com": provBing, "edgeservices.bing.com": provBing, // Edge side bar
		"duckduckgo.com": provDuckDuckGo, "www.duckduckgo.com": provDuckDuckGo, "start.duckduckgo.com": provDuckDuckGo,
		"www.youtube.com": provYouTube, "m.youtube.com": provYouTube, "youtubei.googleapis.com": provYouTube,
		"youtube.googleapis.com": provYouTube, "www.youtube-nocookie.com": provYouTube,
	}
	for _, tld := range strings.Fields(googleTLDs) {
		m["www.google."+tld] = provGoogle
	}
	return m
}()
