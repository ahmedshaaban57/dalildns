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
	rep := Run([]probe.Result{a, b, obs("router", 2, A, "10.0.0.1/60"), obs("office", 0, A, "10.0.0.1/60")}, nil)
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
