package compare

import (
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func chainObs(v string, at time.Duration, cnameLast bool) probe.Result {
	cn := probe.Record{Name: "h.corp.example.", Type: "CNAME", TTL: 60, Data: "lb.corp.example."}
	a := probe.Record{Name: "lb.corp.example.", Type: "A", TTL: 60, Data: "10.0.0.8"}
	rs := []probe.Record{cn, a}
	if cnameLast {
		rs = []probe.Record{a, cn}
	}
	return probe.Result{Schema: 1, ObservedAt: t0.Add(at), Vantage: v, Resolver: v + "-resolver",
		QName: "h.corp.example.", QType: "A", Outcome: probe.OutcomeAnswer, RCode: "NOERROR", Answers: rs}
}

// The same records at both vantages, but one vantage puts the CNAME last.
// Normalised comparison says "order only"; dnsrel must raise it, because
// glibc clients at that vantage get no address (REA finding F10).
func TestCNAMEAfterTargetIsRaised(t *testing.T) {
	rep := Run([]probe.Result{
		chainObs("office", 0, false), chainObs("vpn", 0, true),
		chainObs("office", 30*time.Second, false), chainObs("vpn", 30*time.Second, true),
	}, policy.Empty())
	f := only(t, rep)
	if f.Class != ClassCNAMEOrderRisk || f.Severity != SevHigh {
		t.Fatalf("class %s/%s, want CNAME_ORDER_RISK/HIGH", f.Class, f.Severity)
	}
	all := strings.Join(f.Interpretation, " ")
	if !strings.Contains(all, "vpn (vpn-resolver) answered in the order [A lb.corp.example, CNAME h.corp.example]") ||
		!strings.Contains(all, "sees 0 of 1 A records") || strings.Contains(all, "office (office-resolver) answered") {
		t.Errorf("interpretation should name only the vpn order:\n%s", all)
	}
	if rep.Counts[ClassCNAMEOrderRisk] != 1 || rep.Counts[ClassOrderOnly] != 0 || rep.Counts[ClassMatch] != 0 {
		t.Errorf("counts: %v", rep.Counts)
	}
}

func TestCNAMEFirstAtBothIsAMatch(t *testing.T) {
	rep := Run([]probe.Result{chainObs("office", 0, false), chainObs("vpn", 0, false)}, policy.Empty())
	if f := only(t, rep); f.Class != ClassMatch {
		t.Fatalf("class %s, want MATCH", f.Class)
	}
}

// A real difference stays UNEXPECTED_DIFFERENCE; the order risk is a note.
func TestCNAMEOrderNoteKeepsMoreSeriousClass(t *testing.T) {
	b := chainObs("vpn", 0, true)
	b.Answers[0].Data = "10.0.0.9"
	rep := Run([]probe.Result{chainObs("office", 0, false), b}, policy.Empty())
	f := only(t, rep)
	if f.Class != ClassUnexpected || !strings.Contains(strings.Join(f.Interpretation, " "), "CNAME after the records") {
		t.Fatalf("class %s; interpretation %v", f.Class, f.Interpretation)
	}
}
