package compare

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/probe"
)

// nxObs is a missing-name observation; name varies per round like the real
// random names.
func nxObs(v string, round int, outcome probe.Outcome, addr string) probe.Result {
	r := probe.Result{Schema: 1, ObservedAt: t0.Add(time.Duration(round) * time.Second), Vantage: v, Resolver: v + "-resolver",
		QName: "dnsrel-nx-00000000000" + string(rune('0'+round)) + ".corp.example.", QType: "A", Outcome: outcome,
		Mode: probe.ModeNXProbe, Round: round, Answers: []probe.Record{}}
	if addr != "" {
		r.Answers = append(r.Answers, probe.Record{Name: r.QName, Type: "A", TTL: 60, Data: addr})
	}
	return r
}

func real(v string, round int, outcome probe.Outcome) probe.Result {
	o := obs(v, time.Duration(round)*time.Second, outcome)
	if outcome == A {
		o = obs(v, time.Duration(round)*time.Second, A, "10.0.0.1/60")
	}
	o.Round = round
	return o
}

func findByClass(rep Report, c Class, v string) *Finding {
	for i := range rep.Findings {
		if rep.Findings[i].Class == c && rep.Findings[i].VantageA == v {
			return &rep.Findings[i]
		}
	}
	return nil
}

func lateObs(v string, round int) probe.Result {
	o := nxObs(v, round, probe.OutcomeTimeout, "")
	o.LateOutcome, o.LateMS = probe.OutcomeNXDomain, 3000
	return o
}

func TestMissingNameVerdicts(t *testing.T) {
	cases := []struct {
		name   string
		nx     []probe.Result
		normal []probe.Result
		want   Class // "" = no finding
		status string
		text   string
	}{
		{"rewriting", []probe.Result{nxObs("r", 1, A, "203.0.113.9"), nxObs("r", 2, probe.OutcomeNXDomain, "")},
			[]probe.Result{real("r", 1, A)}, ClassNXRewriting, "REWRITES", "returned 203.0.113.9 for a name that does not exist"},
		{"all silent", []probe.Result{nxObs("r", 1, probe.OutcomeTimeout, ""), nxObs("r", 2, probe.OutcomeTimeout, "")},
			[]probe.Result{real("r", 1, A)}, ClassMissingNoAnswer, "NO ANSWER", "does not answer names that don't exist"},
		{"servfail counts as failure", []probe.Result{nxObs("r", 1, probe.OutcomeServFail, "")},
			[]probe.Result{real("r", 1, A)}, ClassMissingNoAnswer, "ERROR REPLY", "SERVFAIL x1"},
		{"mixed, majority failed", []probe.Result{nxObs("r", 1, probe.OutcomeTimeout, ""), nxObs("r", 2, probe.OutcomeTimeout, ""), nxObs("r", 3, probe.OutcomeNXDomain, "")},
			[]probe.Result{real("r", 1, A)}, ClassMissingNoAnswer, "2 of 3", "2 of 3"},
		{"mixed, minority failed", []probe.Result{nxObs("r", 1, probe.OutcomeTimeout, ""), nxObs("r", 2, probe.OutcomeNXDomain, ""), nxObs("r", 3, probe.OutcomeNXDomain, "")},
			[]probe.Result{real("r", 1, A)}, "", "OK (2 of 3", ""},
		{"half failed is not more than half", []probe.Result{nxObs("r", 1, probe.OutcomeTimeout, ""), nxObs("r", 2, probe.OutcomeNXDomain, "")},
			[]probe.Result{real("r", 1, A)}, "", "OK", ""},
		{"correct nxdomain", []probe.Result{nxObs("r", 1, probe.OutcomeNXDomain, ""), nxObs("r", 2, probe.OutcomeNoData, "")},
			[]probe.Result{real("r", 1, A)}, "", "OK (2 of 2", ""},
		{"resolver down for everything is not judged", []probe.Result{nxObs("r", 1, probe.OutcomeTimeout, "")},
			[]probe.Result{real("r", 1, probe.OutcomeTimeout)}, "", "not judged", ""},
		{"slow with missing names, asked nothing else", []probe.Result{lateObs("r", 1)},
			[]probe.Result{real("r", 1, probe.OutcomeTimeout)}, ClassMissingNoAnswer, "SLOW", "r needs about 3.0 seconds to say that a name does not exist"},
		{"refused is not judged", []probe.Result{nxObs("r", 1, probe.OutcomeRefused, "")},
			[]probe.Result{real("r", 1, A)}, "", "not judged", ""},
	}
	for _, c := range cases {
		rep := Run(append(append([]probe.Result{}, c.normal...), c.nx...), nil)
		var got *Finding
		for i := range rep.Findings {
			if rep.Findings[i].VantageA == "r" && rep.Findings[i].VantageB == "" {
				got = &rep.Findings[i]
			}
		}
		if c.want == "" {
			if got != nil {
				t.Errorf("%s: unexpected finding %s", c.name, got.Class)
			}
		} else if got == nil || got.Class != c.want {
			t.Errorf("%s: want %s, got %+v", c.name, c.want, got)
			continue
		} else if !strings.Contains(got.Summary, c.text) {
			t.Errorf("%s: summary %q lacks %q", c.name, got.Summary, c.text)
		}
		if len(rep.Vantages) != 1 || !strings.Contains(rep.Vantages[0].MissingName, c.status) {
			t.Errorf("%s: vantage status %+v lacks %q", c.name, rep.Vantages, c.status)
		}
	}
}

// A slow server did answer in the end, so its text must not also say that it
// never replied.
func TestSlowMissingNameTextDoesNotSayNoReply(t *testing.T) {
	slow := nxObs("r", 1, probe.OutcomeTimeout, "")
	slow.Error = "no reply after 2 tries of 2s each over UDP"
	slow.LateOutcome, slow.LateMS = probe.OutcomeNXDomain, 3004
	fs, status := missingNames([]probe.Result{slow}, map[string][]probe.Result{"r": {real("r", 1, A)}})
	if len(fs) != 1 {
		t.Fatalf("want one finding, got %+v", fs)
	}
	text := fs[0].Summary + " " + status["r"] + " " + strings.Join(append(fs[0].Interpretation, fs[0].NextSteps...), " ")
	for _, want := range []string{"needs about 3.0 seconds", "1 of 1 tests the answer came only after a longer wait", "SLOW"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in: %s", want, text)
		}
	}
	for _, bad := range []string{"no reply", "failed"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q contradicts a slow answer: %s", bad, text)
		}
	}
}

// dnsmasq answers the repeated question together with the first one, 3 s after
// it. A quick reply to the second try only means that a packet was lost.
func TestSlowNotFoundDuringLaterTry(t *testing.T) {
	for _, c := range []struct {
		latencyMS float64
		edns      bool
		slow      bool
	}{{3003, false, true}, {2012, false, false}, {4900, true, false}} {
		o := nxObs("r", 1, probe.OutcomeNXDomain, "")
		o.Tries, o.TimeoutMS, o.LatencyMS, o.EDNSFallback = 2, 2000, c.latencyMS, c.edns
		fs, status := missingNames([]probe.Result{o}, map[string][]probe.Result{"r": {real("r", 1, A)}})
		if slow := len(fs) == 1 && strings.HasPrefix(status["r"], "SLOW") && MissingNameDelay(fs[0]) == c.latencyMS; slow != c.slow {
			t.Errorf("%+v: got %q %+v", c, status["r"], fs)
		}
	}
}

func TestMissingNameSeverityAndStableIdentity(t *testing.T) {
	if severityOf(ClassNXRewriting) != SevHigh || severityOf(ClassMissingNoAnswer) != SevMedium {
		t.Fatal("severities")
	}
	rep := Run([]probe.Result{real("r", 1, A), nxObs("r", 1, A, "203.0.113.9"), nxObs("r", 2, A, "203.0.113.9")}, nil)
	f := findByClass(rep, ClassNXRewriting, "r")
	if f == nil || f.QName != "dnsrel-nx-*.corp.example." || len(f.Evidence) != 2 || f.VantageB != "" {
		t.Fatalf("%+v", f)
	}
	if rep.Counts[ClassNXRewriting] != 1 || len(rep.ByLocation) != 1 || rep.ByLocation[0].Vantage != "r" {
		t.Fatalf("counts %v by-location %+v", rep.Counts, rep.ByLocation)
	}
}

// nxprobe observations never create pairwise findings, even when two
// vantages gave different answers to the same random name.
func TestMissingNameObservationsAreNeverComparedPairwise(t *testing.T) {
	rep := Run([]probe.Result{
		real("a", 1, A), real("b", 1, A),
		nxObs("a", 1, probe.OutcomeNXDomain, ""), nxObs("b", 1, A, "203.0.113.9"),
	}, nil)
	for _, f := range rep.Findings {
		if f.VantageB != "" && (strings.HasPrefix(f.QName, probe.NXPrefix) || f.Class != ClassMatch) {
			t.Errorf("pairwise finding from nxprobe data: %+v", f)
		}
	}
	if len(rep.Findings) != 2 { // MATCH for the real name, NXDOMAIN_REWRITING for b
		t.Fatalf("%d findings: %+v", len(rep.Findings), rep.Counts)
	}
	for _, v := range rep.Vantages {
		if v.Count != 1 {
			t.Errorf("%s: nxprobe counted as ordinary observation (%d)", v.Name, v.Count)
		}
	}
	if len(rep.Warnings) != 0 {
		t.Errorf("warnings: %v", rep.Warnings)
	}
}

// Every renderer prints a single-vantage finding as "router", not "router vs ".
func TestSingleVantageFindingRendering(t *testing.T) {
	rep := Run([]probe.Result{real("router", 1, A), nxObs("router", 1, A, "203.0.113.9")}, nil)
	var txt, md, html bytes.Buffer
	WriteText(&txt, rep)
	WriteMarkdown(&md, rep)
	WriteHTML(&html, rep)
	var js bytes.Buffer
	WriteJSON(&js, rep)
	for name, s := range map[string]string{"text": txt.String(), "markdown": md.String(), "html": html.String()} {
		if strings.Contains(s, "router vs") || strings.Contains(s, " vs )") {
			t.Errorf("%s prints a dangling 'vs'", name)
		}
		for _, want := range []string{"NXDOMAIN_REWRITING", "203.0.113.9"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	if !strings.Contains(txt.String(), "missing-name check: REWRITES") {
		t.Errorf("text vantage line lacks the check result:\n%s", txt.String())
	}
	if !strings.Contains(js.String(), `"class": "NXDOMAIN_REWRITING"`) || !strings.Contains(js.String(), "missing_name_check") {
		t.Error("json lacks class or check")
	}
	if g := strings.Join(ReadingGuide(rep), " "); !strings.Contains(g, "NXDOMAIN_REWRITING (HIGH)") {
		t.Errorf("reading guide: %s", g)
	}
}
