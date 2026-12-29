package compare

import (
	"testing"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// A late reply that agrees is slowness (LOW); one that contradicts, or none,
// keeps the finding as it was.
func TestLateReplies(t *testing.T) {
	nx, no, ok := probe.OutcomeNXDomain, probe.OutcomeNoData, A
	for name, c := range map[string]struct {
		other, late probe.Outcome
		sev         Severity
		ms          float64
	}{
		"slow not found, others too":  {nx, nx, SevLow, 3000},
		"not found and no address":    {no, nx, SevLow, 3000},
		"slow real answer":            {ok, ok, SevLow, 3000},
		"late not found, others know": {ok, nx, SevMedium, 0},
		"late answer, others do not":  {nx, ok, SevMedium, 0},
		"late error":                  {ok, probe.OutcomeServFail, SevMedium, 0},
		"no late reply":               {ok, "", SevMedium, 0},
	} {
		good, bad := real("pub", 1, c.other), real("router", 1, probe.OutcomeTimeout)
		bad.RCode = ""
		if c.late != "" {
			bad.LateOutcome, bad.LateMS = c.late, 3000
		}
		rep := Run([]probe.Result{good, bad}, policy.Empty())
		f := only(t, rep)
		if f.Class != ClassInconclusive || f.Severity != c.sev || f.LateMS != c.ms {
			t.Errorf("%s: %s %s late %v, want %s %v", name, f.Class, f.Severity, f.LateMS, c.sev, c.ms)
		}
		for _, v := range rep.Vantages {
			if want := v.Name == "router" && c.late != ""; (v.AnsweredLater > 0) != want {
				t.Errorf("%s: %s answered later %d", name, v.Name, v.AnsweredLater)
			}
		}
	}
}

// One late "not found" proves that the server answers; a test without a reply
// next to it was a lost question (Windows retest, 2026-12-29).
func TestOneLateNotFoundIsEnough(t *testing.T) {
	lost := nxObs("r", 1, probe.OutcomeTimeout, "")
	failed := nxObs("r", 1, probe.OutcomeServFail, "")
	typo := real("r", 1, probe.OutcomeTimeout)
	typo.LateOutcome, typo.LateMS = probe.OutcomeNXDomain, 3000
	known := real("r", 1, A)
	for name, c := range map[string]struct {
		nx, normal []probe.Result
		slow       bool
	}{
		"second test late":       {[]probe.Result{lost, lateObs("r", 2)}, []probe.Result{known}, true},
		"a mistyped name late":   {[]probe.Result{lost, lost}, []probe.Result{known, typo}, true},
		"nothing late":           {[]probe.Result{lost, lost}, []probe.Result{known}, false},
		"an error came back too": {[]probe.Result{failed, lateObs("r", 2)}, []probe.Result{known}, false},
	} {
		fs, _ := missingNames(c.nx, map[string][]probe.Result{"r": c.normal})
		if len(fs) != 1 || fs[0].Class != ClassMissingNoAnswer || (MissingNameDelay(fs[0]) > 0) != c.slow {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}
