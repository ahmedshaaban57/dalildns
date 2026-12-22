// Package acceptance holds end-to-end tests: the offline demo (milestone 1)
// and checks that dnsrel's conclusions on the reference lab agree with what
// REA observed independently in the packet capture of the same run.
package acceptance

import (
	"context"
	"strings"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/demo"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

func classes(rep compare.Report) map[string]compare.Finding {
	out := map[string]compare.Finding{}
	for _, f := range rep.Findings {
		out[strings.Split(f.QName, ".")[0]+"/"+f.QType] = f
	}
	return out
}

// Milestone 1 acceptance: the offline demo over real UDP to the simulated
// resolvers distinguishes declared split-horizon, an unexpected difference,
// and an order-only difference, and recognises the stale-cache sequence.
func TestOfflineDemoScenario(t *testing.T) {
	fx, err := sim.LoadFixture("../../fixtures/demo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load("../../fixtures/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	obs, err := demo.Run(context.Background(), fx)
	if err != nil {
		t.Fatal(err)
	}
	normal, reasks := 0, 0
	for _, o := range obs {
		if o.Mode == probe.ModeRecheck {
			reasks++
		} else {
			normal++
		}
	}
	if normal != len(fx.Queries)*len(fx.Resolvers)*fx.Rounds || reasks == 0 {
		t.Fatalf("got %d observations and %d re-asks", normal, reasks)
	}
	got := classes(compare.Run(obs, pol))
	want := map[string]compare.Class{
		"intranet/A":   compare.ClassDeclared,
		"git/A":        compare.ClassUnexpected,
		"api/A":        compare.ClassOrderOnly,
		"wiki/A":       compare.ClassStaleCache,
		"printer/AAAA": compare.ClassOutcome,
		"legacy/A":     compare.ClassInconclusive,
		"mail/A":       compare.ClassMatch,
		"portal/A":     compare.ClassCNAMEOrderRisk,
		"pool/A":       compare.ClassIntermittent,
	}
	for k, w := range want {
		if got[k].Class != w {
			t.Errorf("%s: got %s, want %s\n%v", k, got[k].Class, w, got[k].Interpretation)
		}
		if len(got[k].Evidence) == 0 {
			t.Errorf("%s: finding has no evidence", k)
		}
	}
	// The unexpected difference survives a re-fetch, so it must be pinned on
	// configuration, not caching.
	if !strings.Contains(strings.Join(got["git/A"].Interpretation, " "), "survives re-fetching") {
		t.Errorf("git: expected the re-fetch argument: %v", got["git/A"].Interpretation)
	}
}
