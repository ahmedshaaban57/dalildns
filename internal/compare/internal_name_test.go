package compare

import (
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func seen(v string, round int, out probe.Outcome, addrs ...string) probe.Result {
	r := probe.Result{Vantage: v, Resolver: v, QName: "app.corp.example.", QType: "A", Outcome: out, Round: round,
		ObservedAt: time.Date(2026, 12, 24, 8, 0, round*5, 0, time.UTC)}
	for _, a := range addrs {
		r.Answers = append(r.Answers, probe.Record{Name: r.QName, Type: "A", Data: a, TTL: 60})
	}
	return r
}

func TestInternalName(t *testing.T) {
	const ans, nx = probe.OutcomeAnswer, probe.OutcomeNXDomain
	inside := seen("vpn", 1, ans, "10.20.0.80")
	out := map[string]bool{"public": true}
	site := func(c probe.SiteCheck) map[string]map[string]probe.SiteCheck {
		return map[string]map[string]probe.SiteCheck{"app.corp.example.": {"10.20.0.80": c}}
	}
	rewrite := probe.Result{Vantage: "vpn", QName: "dnsrel-nx-1.com.", QType: "A", Mode: probe.ModeNXProbe, Outcome: ans, ObservedAt: inside.ObservedAt,
		Answers: []probe.Record{{Type: "A", Data: "10.20.0.80"}}}
	for _, c := range []struct {
		name  string
		obs   []probe.Result
		opt   Options
		class Class
		sev   Severity
	}{
		{"only inside", []probe.Result{inside, seen("public", 1, nx)}, Options{Outside: out}, ClassInternal, SevOK},
		{"public address too, proved", []probe.Result{inside, seen("public", 1, ans, "93.184.215.14")}, Options{Outside: out, Sites: site(probe.SiteOK)}, ClassInternal, SevOK},
		{"public address too, not proved", []probe.Result{inside, seen("public", 1, ans, "93.184.215.14")}, Options{Outside: out, Sites: site(probe.SiteUnknown)}, ClassInternal, SevMedium},
		{"inside address is another site", []probe.Result{inside, seen("public", 1, ans, "93.184.215.14")}, Options{Outside: out, Sites: site(probe.SiteBad)}, ClassUnexpected, SevHigh},
		{"other server is not outside", []probe.Result{inside, seen("public", 1, nx)}, Options{Outside: map[string]bool{"x": true}}, ClassOutcome, SevMedium},
		{"off without Outside", []probe.Result{inside, seen("public", 1, nx)}, Options{}, ClassOutcome, SevMedium},
		{"the inside does not know it", []probe.Result{seen("vpn", 1, nx), seen("public", 1, ans, "93.184.215.14")}, Options{Outside: out}, ClassOutcome, SevMedium},
		{"server that rewrites missing names", []probe.Result{inside, seen("public", 1, nx), rewrite}, Options{Outside: out}, ClassOutcome, SevMedium},
		{"inside address changes", []probe.Result{seen("vpn", 1, ans, "10.20.0.99"), seen("public", 1, nx), seen("vpn", 2, ans, "10.20.0.80"), seen("public", 2, nx)}, Options{Outside: out}, ClassOutcome, SevMedium},
	} {
		var got *Finding
		rep := RunWith(c.obs, nil, c.opt)
		for i := range rep.Findings {
			if rep.Findings[i].VantageB != "" {
				got = &rep.Findings[i]
			}
		}
		if got == nil || got.Class != c.class || got.Severity != c.sev {
			t.Errorf("%s: got %+v, want %s %s", c.name, got, c.class, c.sev)
		}
	}
	// A well-known public site never has an address of the network's own.
	pol, err := policy.Parse([]byte("cdn:\n  - name: app.corp.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f := RunWith([]probe.Result{inside, seen("public", 1, ans, "93.184.215.14")}, pol, Options{Outside: out}).Findings[0]; f.Class != ClassUnexpected || f.Severity != SevHigh {
		t.Errorf("well-known site: %s %s", f.Class, f.Severity)
	}
}

// dnsmasq sends its own local records with TTL 0, like an expired copy.
func TestInternalNameWithTTLZeroIsNotStale(t *testing.T) {
	var obs []probe.Result
	for round := 1; round <= 2; round++ {
		for _, v := range []string{"vpn", "redirected"} {
			o := seen(v, round, probe.OutcomeAnswer, "10.20.0.80")
			o.Answers[0].TTL = 0
			obs = append(obs, o)
		}
		obs = append(obs, seen("public", round, probe.OutcomeNXDomain))
	}
	rep := RunWith(obs, nil, Options{Outside: map[string]bool{"public": true}})
	for _, f := range rep.Findings {
		if f.Severity != SevOK {
			t.Errorf("%s: %s %s", f.Vantages(), f.Class, f.Severity)
		}
	}
	if rep.Counts[ClassServingStale] != 0 || rep.Counts[ClassMatch] != 1 || rep.Counts[ClassInternal] != 2 {
		t.Errorf("counts %v", rep.Counts)
	}
}

func TestLostReaskIsNotIntermittent(t *testing.T) {
	obs := []probe.Result{seen("a", 1, probe.OutcomeAnswer, "10.0.0.1"), seen("b", 1, probe.OutcomeAnswer, "10.0.0.2")}
	for i := 1; i <= 3; i++ {
		x, y := seen("a", 1, probe.OutcomeAnswer, "10.0.0.1"), seen("b", 1, probe.OutcomeAnswer, "10.0.0.2")
		if i == 2 {
			x = seen("a", 1, probe.OutcomeError)
		}
		x.Mode, y.Mode, x.Recheck, y.Recheck = probe.ModeRecheck, probe.ModeRecheck, i, i
		obs = append(obs, x, y)
	}
	if f := RunWith(obs, nil, Options{}).Findings[0]; f.Class != ClassUnexpected {
		t.Errorf("got %s: %v", f.Class, f.Interpretation)
	}
}
