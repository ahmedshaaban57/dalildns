package gui

import (
	"strings"
	"testing"
	"time"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

func ob(v, name string, out probe.Outcome, addrs ...string) probe.Result {
	r := probe.Result{Vantage: v, QName: name, QType: "A", Outcome: out, ObservedAt: time.Now()}
	for _, a := range addrs {
		r.Answers = append(r.Answers, probe.Record{Type: "A", Data: a, TTL: 60})
	}
	return r
}

func fnd(c compare.Class, sev compare.Severity, name, a, b string, ev ...probe.Result) compare.Finding {
	return compare.Finding{QName: name, QType: "A", VantageA: a, VantageB: b, Class: c, Severity: sev, Evidence: ev}
}

var two = []Server{{Label: "Your router (192.168.1.1)", Addr: "192.168.1.1:53", Kind: "router"}, {Label: "Cloudflare (1.1.1.1)", Addr: "1.1.1.1:53", Kind: "cloudflare"}}

func TestSummarize(t *testing.T) {
	R, C, G := two[0].Label, two[1].Label, "Google (8.8.8.8)"
	vant := []compare.VantageInfo{{Name: R, Count: 4}, {Name: C, Count: 4}}
	cases := []struct {
		name     string
		rep      compare.Report
		color    string
		headline string
		n        int
		contains []string
	}{
		{"green", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassMatch, compare.SevOK, "a.com.", R, C), fnd(compare.ClassOrderOnly, compare.SevInfo, "b.com.", R, C)}},
			"green", "Your DNS is fine", 0, nil},
		{"missing name", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassMissingNoAnswer, compare.SevMedium, "dnsrel-nx-*.com.", R, "")}},
			"yellow", "1 problem: " + R + " doesn't answer names that don't exist", 1, nil},
		{"rewriting is red", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassNXRewriting, compare.SevHigh, "dnsrel-nx-*.com.", C, "")}},
			"red", "1 problem: " + C + " sends you to an address for names that don't exist (it rewrites mistakes, often to an ads page)", 1, nil},
		{"low is yellow", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassEDNSDropped, compare.SevLow, "*", R, "")}},
			"yellow", "", 1, nil},
		{"grouped by server, not name", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassUnexpected, compare.SevHigh, "a.corp.", R, C, ob(R, "a.corp.", probe.OutcomeAnswer, "10.0.0.1")),
			fnd(compare.ClassUnexpected, compare.SevHigh, "b.corp.", R, C, ob(R, "b.corp.", probe.OutcomeAnswer, "10.0.0.1")),
			fnd(compare.ClassUnexpected, compare.SevHigh, "c.corp.", R, C, ob(R, "c.corp.", probe.OutcomeAnswer, "10.0.0.1"))}},
			"red", "1 problem: " + R + " and " + C + " give different addresses for 3 names (a.corp, b.corp, c.corp)", 1, nil},
		{"two problems", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassMissingNoAnswer, compare.SevMedium, "dnsrel-nx-*.com.", R, ""),
			fnd(compare.ClassOutcome, compare.SevMedium, "x.com.", R, C)}},
			"yellow", "2 problems found", 2, nil},
		{"timeout for one name", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", R, C, ob(R, "x.com.", probe.OutcomeTimeout), ob(C, "x.com.", probe.OutcomeAnswer, "1.2.3.4"))}},
			"yellow", "1 problem: " + R + " did not answer x.com", 1, nil},
		{"silent server", compare.Report{Vantages: []compare.VantageInfo{{Name: R, Count: 4, Timeouts: 4}, {Name: C, Count: 4}}, Findings: []compare.Finding{
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", R, C, ob(R, "x.com.", probe.OutcomeTimeout), ob(C, "x.com.", probe.OutcomeAnswer, "1.2.3.4"))}},
			"yellow", "1 problem: " + R + " did not answer at all", 1, nil},
		{"error reply for one name", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", R, C, ob(R, "x.com.", probe.OutcomeServFail), ob(C, "x.com.", probe.OutcomeAnswer, "1.2.3.4"))}},
			"yellow", "1 problem: " + R + " replied with an error for x.com", 1, nil},
		{"nobody can answer a name", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", R, C, ob(R, "x.com.", probe.OutcomeRefused), ob(C, "x.com.", probe.OutcomeServFail))}},
			"yellow", "1 problem: The servers could not answer x.com", 1, nil},
		{"refused connection is no answer at all", compare.Report{Vantages: []compare.VantageInfo{{Name: R, Count: 4, NoReply: 4}, {Name: C, Count: 4}}, Findings: []compare.Finding{
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", R, C, ob(R, "x.com.", probe.OutcomeError), ob(C, "x.com.", probe.OutcomeAnswer, "1.2.3.4"))}},
			"yellow", "1 problem: " + R + " did not answer at all", 1, nil},
		{"two fail and one answers", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", R, C, ob(R, "x.com.", probe.OutcomeTimeout), ob(C, "x.com.", probe.OutcomeTimeout)),
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", R, G, ob(R, "x.com.", probe.OutcomeTimeout), ob(G, "x.com.", probe.OutcomeAnswer, "1.2.3.4")),
			fnd(compare.ClassInconclusive, compare.SevMedium, "x.com.", C, G, ob(C, "x.com.", probe.OutcomeTimeout), ob(G, "x.com.", probe.OutcomeAnswer, "1.2.3.4"))}},
			"yellow", "2 problems found", 2, nil},
		{"odd one out is said once", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassUnexpected, compare.SevHigh, "x.com.", R, C),
			fnd(compare.ClassUnexpected, compare.SevHigh, "x.com.", G, R),
			fnd(compare.ClassMatch, compare.SevOK, "x.com.", C, G)}},
			"red", "1 problem: " + R + " gives a different address for x.com than the other 2 servers", 1, nil},
		{"three different answers have no odd one", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassUnexpected, compare.SevHigh, "x.com.", R, C),
			fnd(compare.ClassUnexpected, compare.SevHigh, "x.com.", G, R),
			fnd(compare.ClassUnexpected, compare.SevHigh, "x.com.", C, G)}},
			"red", "3 problems found", 3, nil},
		{"cdn note between public resolvers", compare.Report{Vantages: vant, Findings: []compare.Finding{
			fnd(compare.ClassUnexpected, compare.SevHigh, "big.com.", C, "Google (8.8.8.8)", ob(C, "big.com.", probe.OutcomeAnswer, "93.184.216.34"), ob("Google (8.8.8.8)", "big.com.", probe.OutcomeAnswer, "93.184.216.35"))}},
			"red", "", 1, []string{"often normal (CDN)"}},
	}
	servers := append([]Server{}, two...)
	servers = append(servers, Server{Label: "Google (8.8.8.8)", Addr: "8.8.8.8:53"})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Summarize(c.rep, servers)
			if v.Color != c.color || len(v.Problems) != c.n {
				t.Fatalf("got %s with %d problems: %+v", v.Color, len(v.Problems), v)
			}
			if c.headline != "" && v.Headline != c.headline {
				t.Errorf("headline %q, want %q", v.Headline, c.headline)
			}
			for _, w := range c.contains {
				if !strings.Contains(v.Problems[0].Advice, w) {
					t.Errorf("advice %q lacks %q", v.Problems[0].Advice, w)
				}
			}
		})
	}
	// Private addresses on a router are not CDN: no CDN note.
	v := Summarize(compare.Report{Vantages: vant, Findings: []compare.Finding{
		fnd(compare.ClassUnexpected, compare.SevHigh, "big.com.", R, C, ob(R, "big.com.", probe.OutcomeAnswer, "192.168.0.9"))}}, servers)
	if strings.Contains(v.Problems[0].Advice, "CDN") {
		t.Errorf("CDN note for a private address: %q", v.Problems[0].Advice)
	}
}

func TestGlossaryCoversEveryClass(t *testing.T) {
	all := []compare.Class{compare.ClassUnexpected, compare.ClassPolicyViolation, compare.ClassOutcome, compare.ClassInconclusive,
		compare.ClassStaleCache, compare.ClassTransient, compare.ClassServingStale, compare.ClassOptimisticCache, compare.ClassDeclared,
		compare.ClassCDN, compare.ClassOrderOnly, compare.ClassMatch, compare.ClassIntermittent, compare.ClassNXRewriting,
		compare.ClassMissingNoAnswer, compare.ClassDNSSECFailure, compare.ClassCNAMEOrderRisk, compare.ClassEDNSDropped, compare.ClassBlocked, compare.ClassInternal}
	g := Glossary()
	for _, c := range all {
		if e, ok := g[c]; !ok || e.Meaning == "" || e.WhatToDo == "" {
			t.Errorf("class %s has no glossary entry", c)
		}
	}
	if len(g) != len(all) {
		t.Errorf("glossary has %d entries, test lists %d classes", len(g), len(all))
	}
}

// Every class with severity LOW or worse must produce a readable problem.
func TestEveryProblemClassHasText(t *testing.T) {
	for c, e := range glossaryBoth() {
		for _, s := range []string{e.Title, e.TitleAR, e.Meaning, e.MeaningAR, e.WhatToDo, e.WhatToDoAR} {
			if s == "" {
				t.Errorf("%s: a glossary text is missing: %+v", c, e)
			}
		}
		g := &group{class: c, a: "A", b: "B", names: []string{"x.com"}, sev: compare.SevLow, nameSet: map[string]bool{}}
		text, advice := describe(g, nil)
		if text == "" || advice == "" || strings.Contains(text, "_") {
			t.Errorf("%s: text %q advice %q", c, text, advice)
		}
		if ar, adviceAR := describeAR(g, "A", "B", false); ar == "" || adviceAR == "" || strings.Contains(ar, "_") {
			t.Errorf("%s: Arabic text %q advice %q", c, ar, adviceAR)
		}
	}
}

func TestArabicVerdict(t *testing.T) {
	R, C := two[0].Label, two[1].Label
	v := Summarize(compare.Report{Findings: []compare.Finding{fnd(compare.ClassOutcome, compare.SevMedium, "x.com.", R, C)}}, two)
	want := "مشكلة واحدة: الراوتر بتاعك (\u2068192.168.1.1\u2069) و\u2068Cloudflare (1.1.1.1)\u2069 مش متفقين إذا كان \u2068x.com\u2069 موجود ولا لأ"
	if v.HeadlineAR != want {
		t.Errorf("got  %q\nwant %q", v.HeadlineAR, want)
	}
	if ok := Summarize(compare.Report{Findings: []compare.Finding{fnd(compare.ClassMatch, compare.SevOK, "x.com.", R, C)}}, two); ok.HeadlineAR != "الـ DNS عندك سليم" {
		t.Errorf("green: %q", ok.HeadlineAR)
	}
	for n, want := range map[int]string{2: "لقينا مشكلتين", 3: "لقينا 3 مشاكل", 11: "لقينا 11 مشكلة"} {
		if got := headlineAR(make([]Problem, n)); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}

// The finding is about a pair, but only the server in Causes gave the old answer.
func TestOldAnswerNamesTheRightServer(t *testing.T) {
	R, C := two[0].Label, two[1].Label
	f := fnd(compare.ClassServingStale, compare.SevMedium, "a.com.", C, R)
	f.Causes = []compare.Cause{{Vantage: R}}
	v := Summarize(compare.Report{Vantages: []compare.VantageInfo{{Name: R, Count: 4}, {Name: C, Count: 4}}, Findings: []compare.Finding{f}}, two)
	wantVerdict(t, v, "yellow", 1, R+" keeps giving an old address for a.com")
	if len(v.Problems[0].Servers) != 1 || v.Problems[0].Servers[0] != R {
		t.Errorf("servers %v", v.Problems[0].Servers)
	}
}

// A server that reuses a saved answer is no problem while that answer is right.
func TestSavedAnswerThatIsRightIsANote(t *testing.T) {
	R, C := two[0].Label, two[1].Label
	res := func(v string, sec int64, addrs ...string) probe.Result {
		r := probe.Result{Vantage: v, QName: "a.com.", QType: "A", Outcome: probe.OutcomeAnswer, ObservedAt: time.Unix(sec, 0)}
		for _, a := range addrs {
			r.Answers = append(r.Answers, probe.Record{Name: "a.com.", Type: "A", Data: a})
		}
		return r
	}
	for name, c := range map[string]struct {
		last  string
		color string
		notes int
	}{"same": {"1.1.1.1", "green", 1}, "moved": {"3.3.3.3", "yellow", 0}} {
		f := fnd(compare.ClassServingStale, compare.SevLow, "a.com.", C, R)
		f.Causes = []compare.Cause{{Vantage: R}}
		f.Evidence = []probe.Result{res(R, 1, "1.1.1.1", "2.2.2.2"), res(C, 1, "2.2.2.2", "1.1.1.1"), res(R, 9, "1.1.1.1", "2.2.2.2"), res(C, 9, "2.2.2.2", c.last)}
		v := Summarize(compare.Report{Vantages: []compare.VantageInfo{{Name: R, Count: 4}, {Name: C, Count: 4}}, Findings: []compare.Finding{f}}, two)
		if v.Color != c.color || len(v.Notes) != c.notes {
			t.Errorf("%s: %+v", name, v)
		}
		if c.notes == 1 && (!strings.Contains(v.Notes[0].Text, "reuses a saved answer") || !strings.Contains(v.Notes[0].TextAR, "محفوظ")) {
			t.Errorf("%s: %+v", name, v.Notes[0])
		}
	}
}
