package serve

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

// The live monitor runs the missing-name check each round, reports the
// finding for one vantage, and keeps the random names out of the per-name
// probe metrics (they would be a new series every round).
func TestServeMissingNameCheck(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	clock := sim.NewFakeClock(t0)
	recs := []sim.RecordDef{{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.0.0.1"}}
	good := startSim(t, sim.ResolverDef{Vantage: "good", Records: recs}, clock)
	isp := startSim(t, sim.ResolverDef{Vantage: "isp", Records: recs, NXRewrite: "203.0.113.9"}, clock)
	m := &Monitor{
		Probers: []probe.Prober{
			{Vantage: "good", Resolver: good, Clock: clock, Timeout: time.Second},
			{Vantage: "isp", Resolver: isp, Clock: clock, Timeout: time.Second},
		},
		Queries: []sim.Query{{Name: "git.corp.example", Type: "A"}},
		Policy:  policy.Empty(), Window: time.Minute, Now: clock.Now, NXZone: "corp.example",
	}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()
	for i := 0; i < 2; i++ {
		clock.Set(t0.Add(time.Duration(i*30) * time.Second))
		m.Round(context.Background())
	}
	_, metrics := get(t, srv.URL+"/metrics")
	for _, want := range []string{
		`dnsrel_findings{class="NXDOMAIN_REWRITING"} 1`,
		`class="NXDOMAIN_REWRITING",severity="HIGH"} 4`,
		`vantage_a="isp",vantage_b=""`,
		`dnsrel_worst_severity 4`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, grep(metrics, "dnsrel_find"))
		}
	}
	if strings.Contains(strings.ReplaceAll(metrics, `qname="dnsrel-nx-*.corp.example."`, ""), "dnsrel-nx-") {
		t.Errorf("random names leaked into metrics:\n%s", grep(metrics, "dnsrel-nx-"))
	}
	_, page := get(t, srv.URL+"/")
	if !strings.Contains(page, "NXDOMAIN_REWRITING") || strings.Contains(page, "isp vs <") || strings.Contains(page, "isp vs </td>") {
		t.Errorf("page: %s", grep(page, "NXDOMAIN"))
	}
}
