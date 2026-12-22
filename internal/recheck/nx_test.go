package recheck

import (
	"context"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

func startSim(t *testing.T, def sim.ResolverDef) probe.Prober {
	t.Helper()
	clock := sim.NewFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC))
	r, err := sim.NewResolver(def, "corp.example.", clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return probe.Prober{Vantage: def.Vantage, Resolver: r.Addr(), Timeout: 300 * time.Millisecond, Clock: clock}
}

func TestRoundNXUsesOneNameForAllVantagesAndTagsMode(t *testing.T) {
	recs := []sim.RecordDef{{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.0.0.1"}}
	ps := []probe.Prober{
		startSim(t, sim.ResolverDef{Vantage: "a", Records: recs}),
		startSim(t, sim.ResolverDef{Vantage: "b", Records: recs, NXRewrite: "203.0.113.9"}),
	}
	obs := RoundNX(context.Background(), ps, []sim.Query{{Name: "git.corp.example", Type: "A"}}, 4, 0, 0, "corp.example")
	var nx []probe.Result
	for _, o := range obs {
		if o.Mode == probe.ModeNXProbe {
			nx = append(nx, o)
		}
	}
	if len(obs) != 4 || len(nx) != 2 {
		t.Fatalf("want 4 observations of which 2 nxprobe, got %d/%d", len(obs), len(nx))
	}
	if nx[0].QName != nx[1].QName || !strings.HasPrefix(nx[0].QName, probe.NXPrefix) || nx[0].Round != 4 {
		t.Fatalf("same random name and round expected: %+v %+v", nx[0], nx[1])
	}
	byV := map[string]probe.Result{nx[0].Vantage: nx[0], nx[1].Vantage: nx[1]}
	if byV["a"].Outcome != probe.OutcomeNXDomain || byV["b"].Outcome != probe.OutcomeAnswer {
		t.Fatalf("a=%s b=%s", byV["a"].Outcome, byV["b"].Outcome)
	}
}

func TestRoundNXOffWhenZoneEmpty(t *testing.T) {
	p := startSim(t, sim.ResolverDef{Vantage: "a", Records: []sim.RecordDef{{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.0.0.1"}}})
	obs := RoundNX(context.Background(), []probe.Prober{p}, []sim.Query{{Name: "git.corp.example", Type: "A"}}, 1, 0, 0, "")
	if len(obs) != 1 || obs[0].Mode != "" {
		t.Fatalf("%+v", obs)
	}
}
