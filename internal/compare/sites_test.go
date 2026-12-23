package compare

import (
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
