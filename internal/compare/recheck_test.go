package compare

import (
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func roundObs(v string, round int, at time.Duration, addr string) probe.Result {
	o := obs(v, at, A, addr+"/60")
	o.Round = round
	return o
}

func reask(v string, round, i int, at time.Duration, addr string) probe.Result {
	o := roundObs(v, round, at, addr)
	o.Mode = probe.ModeRecheck
	o.Recheck = i
	return o
}

// One round where office and vpn disagree, followed by three re-asks with
// the given vpn answers (office always 10.0.0.1).
func withReasks(vpn ...string) []probe.Result {
	rs := []probe.Result{roundObs("office", 1, 0, "10.0.0.1"), roundObs("vpn", 1, 0, "10.0.0.9")}
	for i, a := range vpn {
		at := time.Duration(i+1) * 200 * time.Millisecond
		rs = append(rs, reask("office", 1, i+1, at, "10.0.0.1"), reask("vpn", 1, i+1, at, a))
	}
	return rs
}

func TestRecheckReproducedKeepsClass(t *testing.T) {
	f := only(t, Run(withReasks("10.0.0.9", "10.0.0.9", "10.0.0.9"), policy.Empty()))
	if f.Class != ClassUnexpected || !strings.Contains(strings.Join(f.Interpretation, " "), "reproduced 3/3") {
		t.Fatalf("class %s, interpretation %v", f.Class, f.Interpretation)
	}
}

func TestRecheckIntermittent(t *testing.T) {
	rep := Run(withReasks("10.0.0.1", "10.0.0.9", "10.0.0.1"), policy.Empty())
	f := only(t, rep)
	all := strings.Join(f.Interpretation, " ")
	if f.Class != ClassIntermittent || f.Severity != SevMedium || !strings.Contains(all, "reproduced 1/3") ||
		!strings.Contains(all, "vpn: 10.0.0.1 ×2; 10.0.0.9 ×2") {
		t.Fatalf("class %s/%s, interpretation %s", f.Class, f.Severity, all)
	}
	if rep.Counts[ClassIntermittent] != 1 || rep.Counts[ClassUnexpected] != 0 {
		t.Errorf("counts %v", rep.Counts)
	}
	// Re-asks are evidence for reproducibility only; they are not paired
	// as rounds.
	if len(f.Pairs) != 1 {
		t.Errorf("pairs %d, want 1", len(f.Pairs))
	}
}

func TestRecheckNotReproducedIsTransient(t *testing.T) {
	f := only(t, Run(withReasks("10.0.0.1", "10.0.0.1", "10.0.0.1"), policy.Empty()))
	if f.Class != ClassTransient || !strings.Contains(f.Summary, "Not reproduced") {
		t.Fatalf("class %s summary %q", f.Class, f.Summary)
	}
}

// Without re-asks the class is decided from the rounds alone, as before.
func TestNoRechecksNoChange(t *testing.T) {
	f := only(t, Run(withReasks(), policy.Empty()))
	if f.Class != ClassUnexpected || strings.Contains(strings.Join(f.Interpretation, " "), "Re-asked") {
		t.Fatalf("class %s", f.Class)
	}
}

func TestDisagree(t *testing.T) {
	same := []probe.Result{roundObs("a", 1, 0, "10.0.0.1"), roundObs("b", 1, 0, "10.0.0.1")}
	diff := []probe.Result{roundObs("a", 1, 0, "10.0.0.1"), roundObs("b", 1, 0, "10.0.0.2")}
	to := []probe.Result{roundObs("a", 1, 0, "10.0.0.1"), obs("b", 0, probe.OutcomeTimeout)}
	if Disagree(same) || !Disagree(diff) || !Disagree(to) {
		t.Fatalf("Disagree: same=%v diff=%v timeout=%v", Disagree(same), Disagree(diff), Disagree(to))
	}
}

// Silence is not another answer: lost packets (weak Wi-Fi) must not be told as
// "disagreed". Found by checking two servers over a path that loses 30%.
func TestLostRepliesAreNoDisagreement(t *testing.T) {
	const same, other = "10.0.0.1", "10.0.0.9"
	for name, c := range map[string]struct {
		first string // vpn's answer in round 1; the last round is silent
		re    []string
		class Class
		sev   Severity
		text  string
	}{
		"all re-asks answered":    {same, []string{same, same, same}, ClassMatch, SevOK, "that packet was lost"},
		"one re-ask lost as well": {same, []string{same, "lost", same}, ClassInconclusive, SevLow, "1 of 3 immediate re-asks went unanswered"},
		"all lost":                {same, []string{"lost", "lost", "lost"}, ClassInconclusive, SevMedium, "No usable answer from vpn"},
		"another answer came":     {same, []string{same, other, same}, ClassTransient, SevLow, "Not reproduced"},
		"different before":        {other, []string{same, same, same}, ClassTransient, SevLow, "Not reproduced"},
		"an error in between":     {same, []string{same, "error", same}, ClassIntermittent, SevMedium, "Intermittent"},
	} {
		rs := []probe.Result{roundObs("office", 1, 0, same), roundObs("vpn", 1, 0, c.first), roundObs("office", 2, 5*time.Second, same)}
		fail := func(o probe.Result, how string) probe.Result {
			o.Outcome, o.Answers, o.RCode = probe.OutcomeTimeout, nil, ""
			if how == "error" {
				o.Outcome, o.RCode = probe.OutcomeServFail, "SERVFAIL"
			}
			return o
		}
		rs = append(rs, fail(roundObs("vpn", 2, 5*time.Second, same), "lost"))
		for i, a := range c.re {
			at := 5*time.Second + time.Duration(i+1)*200*time.Millisecond
			v := reask("vpn", 2, i+1, at, same)
			switch a {
			case "lost", "error":
				v = fail(v, a)
			default:
				v = reask("vpn", 2, i+1, at, a)
			}
			rs = append(rs, reask("office", 2, i+1, at, same), v)
		}
		rep := Run(rs, policy.Empty())
		f := only(t, rep)
		if f.Class != c.class || f.Severity != c.sev || !strings.Contains(f.Summary, c.text) || rep.Counts[c.class] != 1 {
			t.Errorf("%s: %s %s %q counts %v", name, f.Class, f.Severity, f.Summary, rep.Counts)
		}
		if f.Class == ClassMatch && (len(f.NextSteps) > 0 || len(f.Causes) > 0) {
			t.Errorf("%s: a match needs no steps: %+v", name, f)
		}
	}
	// A server that replied with an error is not a lost packet.
	rs := []probe.Result{roundObs("office", 1, 0, same), roundObs("vpn", 1, 0, same)}
	rs[1].Outcome, rs[1].Answers, rs[1].RCode = probe.OutcomeRefused, nil, "REFUSED"
	for i := 1; i <= 3; i++ {
		at := time.Duration(i) * 200 * time.Millisecond
		rs = append(rs, reask("office", 1, i, at, same), reask("vpn", 1, i, at, same))
	}
	if f := only(t, Run(rs, policy.Empty())); f.Class != ClassTransient {
		t.Errorf("error reply: %s", f.Class)
	}
}

// The first question is lost and every re-ask disagrees: that is a difference,
// not "agreed after all". Found by the slow-router tests of the page.
func TestLostQuestionDoesNotHideADifference(t *testing.T) {
	for name, c := range map[string]struct {
		re   []string
		want Class
	}{
		"every re-ask differs": {[]string{"10.0.0.9", "10.0.0.9", "10.0.0.9"}, ClassUnexpected},
		"one was lost too":     {[]string{"10.0.0.9", "", "10.0.0.9"}, ClassUnexpected},
		"most agree":           {[]string{"10.0.0.9", "10.0.0.1", "10.0.0.1"}, ClassTransient},
		"half agree":           {[]string{"10.0.0.9", "10.0.0.1"}, ClassTransient},
	} {
		rs := withReasks(c.re...)
		for i := range rs {
			if rs[i].Vantage == "vpn" && (rs[i].Recheck == 0 || c.re[rs[i].Recheck-1] == "") {
				rs[i].Outcome, rs[i].Answers, rs[i].RCode = probe.OutcomeTimeout, nil, ""
			}
		}
		rep := Run(rs, policy.Empty())
		f := only(t, rep)
		if f.Class != c.want || rep.Counts[c.want] != 1 || len(f.Evidence) != 2 {
			t.Errorf("%s: %s %q counts %v evidence %d", name, f.Class, f.Summary, rep.Counts, len(f.Evidence))
		}
	}
}

// A re-ask that got no reply is left out of the count; the others still decide.
func TestLostReaskDoesNotHideADifference(t *testing.T) {
	rs := withReasks("10.0.0.9", "10.0.0.9", "10.0.0.9")
	for i := range rs {
		if rs[i].Vantage == "vpn" && rs[i].Recheck == 1 {
			rs[i].Outcome, rs[i].Answers = probe.OutcomeTimeout, nil
		}
	}
	f := only(t, Run(rs, policy.Empty()))
	if f.Class != ClassUnexpected || !strings.Contains(strings.Join(f.Interpretation, " "), "reproduced 2/2") {
		t.Fatalf("class %s, interpretation %v", f.Class, f.Interpretation)
	}
}
