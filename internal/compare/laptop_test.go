package compare

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// The testdata/laptop-*.jsonl files were recorded on a real Windows laptop
// on 21 Dec 2026 (provider addresses and private names removed).
func laptop(t *testing.T, file string) Report {
	t.Helper()
	obs, err := probe.ReadFiles("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return Run(obs, nil)
}

// The router sent www.wikipedia.org with its CNAME once and without it from
// its cache; that was reported as HIGH "different addresses".
func TestLaptopRouterDropsCNAME(t *testing.T) {
	rep := laptop(t, "laptop-router-drops-cname.jsonl")
	n := 0
	for _, f := range rep.Findings {
		if f.QName != "www.wikipedia.org." {
			continue
		}
		n++
		if f.Class != ClassMatch {
			t.Errorf("%s: %s, want MATCH: %s", f.Vantages(), f.Class, f.Summary)
		}
		if f.VantageB == "router" && !strings.Contains(strings.Join(f.Interpretation, " "), "alias") {
			t.Errorf("%s: the missing alias is not explained: %q", f.Vantages(), f.Interpretation)
		}
	}
	if n != 3 {
		t.Fatalf("want 3 wikipedia findings, got %d", n)
	}
	// The router's real fault must still be reported.
	f := findByClass(rep, ClassMissingNoAnswer, "router")
	if f == nil || !strings.Contains(f.Summary, "wait for the full timeout") {
		t.Errorf("router's silence for missing names is lost: %+v", f)
	}
}

func chain(v string, o probe.Outcome, recs ...probe.Record) probe.Result {
	return probe.Result{Vantage: v, QName: "www.example.", QType: "A", Outcome: o, ObservedAt: t0, Answers: recs}
}

func TestCNAMEPairs(t *testing.T) {
	rec := func(name, typ, data string) probe.Record {
		return probe.Record{Name: name, Type: typ, TTL: 60, Data: data}
	}
	alias := rec("www.example.", "CNAME", "cdn.example.")
	a1, a2 := rec("cdn.example.", "A", "192.0.2.1"), rec("cdn.example.", "A", "192.0.2.2")
	f1, f2 := rec("www.example.", "A", "192.0.2.1"), rec("www.example.", "A", "192.0.2.2")
	cases := []struct {
		name string
		a, b probe.Result
		want PairKind
	}{
		{"alias left out", chain("a", A, alias, a1), chain("b", A, f1), PairSame},
		{"alias left out, other order", chain("a", A, alias, a1, a2), chain("b", A, f2, f1), PairOrderOnly},
		{"alias left out, other address", chain("a", A, alias, a1), chain("b", A, f2), PairDiffData},
		{"alias left out, one address missing", chain("a", A, alias, a1, a2), chain("b", A, f1), PairDiffData},
		{"other alias, same address", chain("a", A, alias, a1), chain("b", A, rec("www.example.", "CNAME", "x.example."), rec("x.example.", "A", "192.0.2.1")), PairSame},
		{"alias without data, other target", chain("a", A, alias), chain("b", A, rec("www.example.", "CNAME", "x.example.")), PairDiffData},
		{"address of an unrelated name", chain("a", A, f1), chain("b", A, rec("evil.example.", "A", "192.0.2.1")), PairDiffData},
		{"nodata with and without alias", chain("a", probe.OutcomeNoData, alias), chain("b", probe.OutcomeNoData), PairSame},
		{"nxdomain with and without alias", chain("a", probe.OutcomeNXDomain, alias), chain("b", probe.OutcomeNXDomain), PairSame},
		{"loop", chain("a", A, alias, rec("cdn.example.", "CNAME", "www.example."), f1), chain("b", A, f1), PairDiffData},
		{"order with the alias last is still seen", chain("a", A, alias, a1), chain("b", A, a1, alias), PairOrderOnly},
	}
	for _, c := range cases {
		if got := comparePair(c.a, c.b); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
		if got := comparePair(c.b, c.a); got != c.want {
			t.Errorf("%s (swapped): got %s, want %s", c.name, got, c.want)
		}
	}
}

// Tailscale's DNS server answered SERVFAIL within 3 ms; the report said apps
// wait for the full timeout.
func TestLaptopErrorReplyIsNotATimeout(t *testing.T) {
	rep := laptop(t, "laptop-vpndns-servfail.jsonl")
	f := findByClass(rep, ClassMissingNoAnswer, "vpndns")
	if f == nil {
		t.Fatal("no finding for vpndns")
	}
	text := f.Summary + " " + strings.Join(f.Interpretation, " ")
	if strings.Contains(text, "full timeout") || strings.Contains(text, "stalls") || !strings.Contains(text, "replies with an error") {
		t.Errorf("vpndns: %s", text)
	}
	if f := findByClass(rep, ClassMissingNoAnswer, "router"); f == nil || !strings.Contains(f.Summary, "wait for the full timeout") {
		t.Errorf("router did time out: %+v", f)
	}
	mixed := Run([]probe.Result{real("r", 1, A), nxObs("r", 1, probe.OutcomeTimeout, ""), nxObs("r", 2, probe.OutcomeServFail, "")}, nil)
	if f := findByClass(mixed, ClassMissingNoAnswer, "r"); f == nil || !strings.Contains(f.Summary, "when no reply comes, and see a DNS failure") {
		t.Errorf("mixed: %+v", f)
	}
}

func guide(r Report) string { return strings.Join(ReadingGuide(r), "\n") }

// Two runs further apart than the window, as when a VPN is switched.
func TestRunsFarApart(t *testing.T) {
	off := []probe.Result{obs("off", 0, A, "10.0.0.1/60"), obs("off", 5*time.Second, A, "10.0.0.1/60")}
	same := []probe.Result{obs("on", 8*time.Minute, A, "10.0.0.1/60"), obs("on", 8*time.Minute+5*time.Second, A, "10.0.0.1/60")}
	other := []probe.Result{obs("on", 8*time.Minute, A, "10.0.0.9/60"), obs("on", 8*time.Minute+5*time.Second, A, "10.0.0.9/60")}
	both := func(b []probe.Result) []probe.Result { return append(append([]probe.Result{}, off...), b...) }

	// Side-by-side mode compares nothing, and must say so in every format.
	rep := Run(both(same), nil)
	if len(rep.Findings) != 0 || len(rep.NotCompared) != 1 {
		t.Fatalf("findings %v, not compared %v", rep.Findings, rep.NotCompared)
	}
	var txt, md, html bytes.Buffer
	WriteText(&txt, rep)
	WriteMarkdown(&md, rep)
	WriteHTML(&html, rep)
	for name, s := range map[string]string{"text": txt.String(), "markdown": md.String(), "html": html.String()} {
		if strings.Contains(s, "Nothing needs attention") || !strings.Contains(s, "NOTHING WAS COMPARED") {
			t.Errorf("%s reads as healthy:\n%s", name, s)
		}
	}

	rep = RunWith(both(same), nil, Options{SeparateRuns: true})
	if f := only(t, rep); f.Class != ClassMatch || rep.RunsApartSeconds != 480 {
		t.Errorf("same: %s, apart %v", f.Class, rep.RunsApartSeconds)
	}
	if g := guide(rep); !strings.Contains(g, "up to 8m0s apart") || !strings.Contains(g, "Nothing needs attention") {
		t.Errorf("same: guide %s", g)
	}
	rep = RunWith(both(other), nil, Options{SeparateRuns: true})
	if f := only(t, rep); f.Class != ClassUnexpected || !strings.Contains(strings.Join(f.Interpretation, " "), "not asked at the same time") {
		t.Errorf("other: %+v", f)
	}
}

// One name compared and one skipped is not "nothing needs attention" either.
func TestPartlyCompared(t *testing.T) {
	x := obs("a", 0, A, "10.0.0.1/60")
	x.QName = "only-a.corp.example."
	rep := Run([]probe.Result{obs("a", 0, A, "10.0.0.1/60"), obs("b", 0, A, "10.0.0.1/60"), x}, policy.Empty())
	if g := guide(rep); strings.Contains(g, "Nothing needs attention") || !strings.Contains(g, "NOT EVERYTHING WAS COMPARED") {
		t.Error(g)
	}
}
