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
