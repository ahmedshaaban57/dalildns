package compare

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// rounds builds one observation per round for each vantage.
func siteObs(name string, answers map[string][]string) []probe.Result {
	t0 := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	var out []probe.Result
	for v, as := range answers {
		for i, a := range as {
			r := probe.Result{Schema: 1, Vantage: v, Resolver: v + ":53", QName: name, QType: "A", Round: i + 1,
				ObservedAt: t0.Add(time.Duration(i) * 5 * time.Second), Outcome: probe.OutcomeAnswer, RCode: "NOERROR"}
			r.Answers = []probe.Record{{Name: name, Type: "A", TTL: 60, Data: a}}
			out = append(out, r)
		}
	}
	return out
}

func oneFinding(t *testing.T, rep Report) Finding {
	t.Helper()
	if len(rep.Findings) != 1 {
		t.Fatalf("%d findings", len(rep.Findings))
	}
	return rep.Findings[0]
}

func cdnPolicy(t *testing.T, name string) *policy.Policy {
	p, err := policy.Parse([]byte("cdn:\n  - name: " + name + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The false github.com alert from a laptop: the site rotates its addresses and
// the last round happens to agree.
func TestCDNThatAgreesInTheLastRoundIsNormal(t *testing.T) {
	obs := siteObs("github.com.", map[string][]string{"a": {"140.82.121.3", "140.82.121.4", "140.82.121.3"}, "b": {"140.82.121.3", "140.82.121.3", "140.82.121.3"}})
	if f := oneFinding(t, Run(obs, cdnPolicy(t, "github.com"))); f.Class != ClassCDN || f.Severity != SevOK {
		t.Errorf("%s %s: %s", f.Class, f.Severity, f.Summary)
	}
	if f := oneFinding(t, Run(obs, nil)); f.Class == ClassCDN {
		t.Error("a name nobody declared as a CDN must not be excused")
	}
	obs = siteObs("github.com.", map[string][]string{"a": {"140.82.121.3", "10.0.0.1", "140.82.121.3"}, "b": {"140.82.121.3", "140.82.121.3", "140.82.121.3"}})
	if f := oneFinding(t, Run(obs, cdnPolicy(t, "github.com"))); f.Severity < SevLow {
		t.Errorf("a private address in between was excused: %s", f.Class)
	}
}

func TestSiteChecksDecideDifferences(t *testing.T) {
	obs := siteObs("big.com.", map[string][]string{"a": {"54.1.1.1"}, "b": {"52.9.9.9"}})
	sites := func(a, b probe.SiteCheck) Options {
		return Options{Sites: map[string]map[string]probe.SiteCheck{"big.com.": {"54.1.1.1": a, "52.9.9.9": b}}}
	}
	for _, c := range []struct {
		opt   Options
		cdn   bool
		class Class
		sev   Severity
		fake  string
	}{
		{Options{}, false, ClassUnexpected, SevHigh, ""},
		{sites(probe.SiteOK, probe.SiteOK), false, ClassCDN, SevOK, ""},
		{sites(probe.SiteOK, probe.SiteUnknown), false, ClassUnexpected, SevMedium, ""},
		{sites(probe.SiteOK, probe.SiteBad), false, ClassUnexpected, SevHigh, "b"},
		{sites(probe.SiteOK, probe.SiteBad), true, ClassUnexpected, SevHigh, "b"},
	} {
		pol := policy.Empty()
		if c.cdn {
			pol = cdnPolicy(t, "big.com")
		}
		f := oneFinding(t, RunWith(obs, pol, c.opt))
		if f.Class != c.class || f.Severity != c.sev || strings.Join(f.NotTheSite, ",") != c.fake {
			t.Errorf("%+v: got %s %s %v", c, f.Class, f.Severity, f.NotTheSite)
		}
	}
	// A private address is still serious after a check.
	obs = siteObs("big.com.", map[string][]string{"a": {"54.1.1.1"}, "b": {"10.1.1.1"}})
	if f := oneFinding(t, RunWith(obs, nil, sites(probe.SiteOK, ""))); f.Severity != SevHigh {
		t.Errorf("private: %s", f.Severity)
	}
}

func TestBlockedName(t *testing.T) {
	obs := siteObs("ads.example.net.", map[string][]string{"a": {"54.1.1.1"}, "b": {"0.0.0.0"}})
	f := oneFinding(t, Run(obs, nil))
	if f.Class != ClassBlocked || f.Severity != SevLow || !strings.HasPrefix(f.Summary, "b blocks") {
		t.Errorf("%s %s %s", f.Class, f.Severity, f.Summary)
	}
	if f = oneFinding(t, Run(obs, cdnPolicy(t, "ads.example.net"))); f.Severity != SevMedium {
		t.Errorf("a well-known site: %s", f.Severity)
	}
}

func TestBlockedNameIsNotStale(t *testing.T) {
	blocked := func(v, ttl string) probe.Result { return obs(v, 0, A, "0.0.0.0/"+ttl) }
	for name, c := range map[string]struct {
		a, b probe.Result
		want Class
	}{
		"both block, one with TTL 0":         {blocked("a", "0"), blocked("b", "10"), ClassMatch},
		"one blocks by saying it is missing": {blocked("a", "0"), obs("b", 0, probe.OutcomeNXDomain), ClassBlocked},
		"missing next to a private address":  {obs("a", 0, A, "10.0.0.1/60"), obs("b", 0, probe.OutcomeNXDomain), ClassOutcome},
	} {
		rep := Run([]probe.Result{c.a, c.b}, policy.Empty())
		if len(rep.Findings) != 1 || rep.Findings[0].Class != c.want {
			t.Errorf("%s: want %s, got %+v", name, c.want, rep.Findings)
		}
	}
}

// www.baidu.com publishes an alias with TTL 30, which is also the stale TTL of
// Unbound and BIND. What the other records do tells the two apart (F23).
func TestShortAliasIsNotStale(t *testing.T) {
	chain := func(v string, at int, ttls ...uint32) probe.Result {
		return probe.Result{Schema: 1, Vantage: v, Resolver: v + ":53", QName: "www.big.com.", QType: "A", ObservedAt: t0.Add(time.Duration(at) * time.Second),
			Outcome: A, RCode: "NOERROR", Answers: []probe.Record{
				{Name: "www.big.com.", Type: "CNAME", TTL: ttls[0], Data: "www.alias.com."}, {Name: "www.alias.com.", Type: "A", TTL: ttls[1], Data: "54.1.1.1"}}}
	}
	for name, c := range map[string]struct {
		first, second [2]uint32
		stale         bool
	}{
		"fetched again":                {[2]uint32{12, 282}, [2]uint32{30, 300}, false},
		"two caches, both fresh":       {[2]uint32{30, 300}, [2]uint32{30, 300}, false},
		"only the alias has expired":   {[2]uint32{3, 300}, [2]uint32{30, 285}, true},
		"every record has expired":     {[2]uint32{3, 5}, [2]uint32{30, 30}, true},
		"dnsmasq gives all one TTL, 0": {[2]uint32{3, 3}, [2]uint32{0, 0}, true},
	} {
		var rs []probe.Result
		for _, v := range []string{"a", "b"} {
			rs = append(rs, chain(v, 0, c.first[:]...), chain(v, 15, c.second[:]...))
		}
		if f := only(t, Run(rs, nil)); (f.Class == ClassServingStale) != c.stale {
			t.Errorf("%s: %s: %s", name, f.Class, f.Summary)
		}
	}
}

func TestUnconfirmedDifferenceIsLow(t *testing.T) {
	differ := siteObs("big.com.", map[string][]string{"a": {"54.1.1.1"}, "b": {"52.9.9.9"}})
	private := siteObs("big.com.", map[string][]string{"a": {"54.1.1.1"}, "b": {"10.0.0.1"}})
	flapping := siteObs("big.com.", map[string][]string{"a": {"54.1.1.1", "54.1.1.2", "54.1.1.1"}, "b": {"54.1.1.1", "54.1.1.1", "54.1.1.1"}})
	for name, c := range map[string]struct {
		obs  []probe.Result
		site map[string]probe.SiteCheck // nil: not checked
		sev  Severity
		want bool
	}{
		"nothing settled":             {differ, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteUnknown}, SevLow, true},
		"nothing settled, flapping":   {flapping, map[string]probe.SiteCheck{}, SevLow, true},
		"one address proved itself":   {differ, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteOK}, SevMedium, false},
		"one address is not the site": {differ, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteOK, "52.9.9.9": probe.SiteBad}, SevHigh, false},
		"one did not reply in time":   {differ, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteOK, "52.9.9.9": probe.SiteNoReply}, SevLow, true},
		"flapping, one no reply":      {flapping, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteOK, "54.1.1.2": probe.SiteNoReply}, SevLow, true},
		"one refused to prove itself": {differ, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteOK, "52.9.9.9": probe.SiteUnknown}, SevMedium, false},
		"no reply and not the site":   {differ, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteNoReply, "52.9.9.9": probe.SiteBad}, SevHigh, false},
		"nobody replied in time":      {differ, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteNoReply, "52.9.9.9": probe.SiteNoReply}, SevLow, true},
		"private and no reply":        {private, map[string]probe.SiteCheck{"54.1.1.1": probe.SiteOK, "10.0.0.1": probe.SiteNoReply}, SevHigh, false},
		"a private address":           {private, map[string]probe.SiteCheck{}, SevHigh, false},
		"command line, no check":      {differ, nil, SevHigh, false},
	} {
		var opt Options
		if c.site != nil {
			opt.Sites = map[string]map[string]probe.SiteCheck{"big.com.": c.site}
		}
		if f := only(t, RunWith(c.obs, nil, opt)); f.Severity != c.sev || f.Unconfirmed != c.want {
			t.Errorf("%s: %s %s unconfirmed=%t", name, f.Class, f.Severity, f.Unconfirmed)
		}
	}
}

// brave.com on a laptop: the site's own server gives TTLs between 2 and 60, and
// 1.1.1.1 has many caches, so its TTLs never prove an expired copy. The same
// answers from any other server do, also when a public one has the same data.
func TestPublicServiceTTLsAreNoProofOfStale(t *testing.T) {
	for _, c := range []struct {
		server        string
		first, second uint32
		stale         bool
	}{
		{"1.1.1.1:53", 0, 0, false},
		{"https://1.1.1.1/dns-query", 0, 0, false},
		{"https://cloudflare-dns.com/dns-query", 0, 0, false},
		{"8.8.8.8:53", 2, 0, false},
		{"8.8.8.8:53", 2, 30, false},
		{"[2001:4860:4860::8888]:53", 1, 1, false},
		{"192.168.1.1:53", 0, 0, true},
		{"192.168.1.1:53", 2, 0, true},
		{"192.168.1.1:53", 2, 30, true},
		{"https://dns.example/dns-query", 0, 0, true},
	} {
		var rs []probe.Result
		for i, ttl := range []uint32{c.first, c.second} {
			at := time.Duration(i) * 7 * time.Second
			r := obs("a", at, A, fmt.Sprintf("54.1.1.1/%d", ttl))
			r.Resolver = c.server
			other := obs("b", at, A, fmt.Sprintf("54.1.1.1/%d", 52-i*7))
			other.Resolver = "9.9.9.9:53"
			rs = append(rs, r, other)
		}
		if f := only(t, Run(rs, nil)); (f.Class == ClassServingStale) != c.stale {
			t.Errorf("%s TTL %d then %d: %s: %s", c.server, c.first, c.second, f.Class, f.Summary)
		}
	}
}
