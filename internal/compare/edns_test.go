package compare

import (
	"bytes"
	"strings"
	"testing"

	"dnsrel/internal/probe"
)

func fellBack(v string, name string, at int) probe.Result {
	o := obs(v, 0, A, "10.0.0.1/60")
	o.QName = name
	o.EDNSFallback, o.Tries, o.TimeoutMS = true, 2, 2000
	return o
}

func TestEDNSDroppedIsAPerVantageFindingAndPairwiseStaysClean(t *testing.T) {
	rep := Run([]probe.Result{
		fellBack("router", "h.corp.example.", 0), obs("office", 0, A, "10.0.0.1/60"),
	}, nil)
	var pair, single []Finding
	for _, f := range rep.Findings {
		if f.VantageB == "" {
			single = append(single, f)
		} else {
			pair = append(pair, f)
		}
	}
	if len(pair) != 1 || pair[0].Class != ClassMatch {
		t.Fatalf("the fallback answer must compare as a normal answer: %+v", pair)
	}
	if len(single) != 1 || single[0].Class != ClassEDNSDropped || single[0].Severity != SevLow || single[0].VantageA != "router" {
		t.Fatalf("%+v", single)
	}
	for _, want := range []string{"router only answered when dnsrel left out EDNS", "An old router or firewall on the path drops these queries; modern apps may time out."} {
		if !strings.Contains(single[0].Summary, want) {
			t.Errorf("summary %q lacks %q", single[0].Summary, want)
		}
	}
	if !strings.Contains(strings.Join(single[0].Interpretation, " "), "1 of 1 queries") {
		t.Errorf("%v", single[0].Interpretation)
	}
	if rep.Counts[ClassEDNSDropped] != 1 || len(rep.ByLocation) != 1 || rep.ByLocation[0].Names[0] != "any name" {
		t.Errorf("counts %v by-location %+v", rep.Counts, rep.ByLocation)
	}
}

func TestEDNSDroppedOncePerVantageAcrossNames(t *testing.T) {
	a, b := fellBack("router", "a.corp.example.", 0), fellBack("router", "b.corp.example.", 1)
	dead := obs("router", 2, A, "10.0.0.1/60")
	dead.Outcome, dead.Answers = probe.OutcomeTimeout, nil
	rep := Run([]probe.Result{a, b, dead, obs("office", 0, A, "10.0.0.1/60")}, nil)
	if rep.Counts[ClassEDNSDropped] != 1 {
		t.Fatalf("%v", rep.Counts)
	}
	for _, f := range rep.Findings {
		if f.Class == ClassEDNSDropped && (len(f.Evidence) != 2 || !strings.Contains(strings.Join(f.Interpretation, " "), "2 of 3 queries")) {
			t.Errorf("%+v", f)
		}
	}
	// No fallback anywhere: no finding.
	rep = Run([]probe.Result{obs("router", 0, A, "10.0.0.1/60"), obs("office", 0, A, "10.0.0.1/60")}, nil)
	if rep.Counts[ClassEDNSDropped] != 0 {
		t.Fatal("unexpected EDNS_DROPPED")
	}
}

func TestEDNSDroppedRendering(t *testing.T) {
	rep := Run([]probe.Result{fellBack("router", "h.corp.example.", 0), obs("office", 0, A, "10.0.0.1/60")}, nil)
	var txt, md, html, js bytes.Buffer
	WriteText(&txt, rep)
	WriteMarkdown(&md, rep)
	WriteHTML(&html, rep)
	WriteJSON(&js, rep)
	for name, s := range map[string]string{"text": txt.String(), "markdown": md.String(), "html": html.String()} {
		if !strings.Contains(s, "EDNS_DROPPED") || strings.Contains(s, "router vs )") || strings.Contains(s, "(router vs") && strings.Contains(s, "vs )") {
			t.Errorf("%s: %s", name, s)
		}
	}
	if !strings.Contains(txt.String(), "plain DNS answered") || !strings.Contains(js.String(), `"edns_fallback": true`) {
		t.Error("evidence or json lacks the fallback")
	}
	if g := strings.Join(ReadingGuide(rep), " "); !strings.Contains(g, "EDNS_DROPPED (LOW)") {
		t.Error("guide")
	}
}

// One EDNS reply from a server proves that nothing drops such questions on the
// way to it, whether it came when asked again or for another name.
func TestLostPacketsAreNoEDNSFinding(t *testing.T) {
	again := fellBack("router", "a.corp.example.", 0)
	again.EDNSAnswered = true
	other := obs("router", 2, A, "10.0.0.1/60")
	other.RCode = "NOERROR"
	encrypted := other
	encrypted.Resolver = "tls://192.0.2.1"
	silent := other
	silent.RCode, silent.Outcome = "", probe.OutcomeTimeout
	office := obs("office", 0, A, "10.0.0.1/60")
	office.RCode = "NOERROR"
	lost := fellBack("router", "b.corp.example.", 1)
	second := fellBack("vpn", "b.corp.example.", 1) // its path does drop them
	for name, c := range map[string]struct {
		obs  []probe.Result
		want int
	}{
		"asked again":            {[]probe.Result{again, office}, 0},
		"one of two asked again": {[]probe.Result{again, lost, office}, 0},
		"another name answered":  {[]probe.Result{lost, other, office}, 0},
		"only another server":    {[]probe.Result{lost, office}, 1},
		"a silence is no reply":  {[]probe.Result{lost, silent, office}, 1},
		"two servers, one lossy": {[]probe.Result{again, second, office}, 1},
		"encrypted says nothing": {[]probe.Result{lost, encrypted, office}, 1},
	} {
		if rep := Run(c.obs, nil); rep.Counts[ClassEDNSDropped] != c.want {
			t.Errorf("%s: %v", name, rep.Counts)
		}
	}
	if s := evidenceOutcome(again); !strings.Contains(s, "packets were lost)") {
		t.Error(s)
	}
}
