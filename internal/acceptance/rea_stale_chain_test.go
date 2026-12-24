package acceptance

import (
	"encoding/json"
	"os"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// REA finding F23: when only the alias of an answer has expired, Unbound and
// BIND mark that record alone (lab/stale-chain-lab.sh).
func TestREA_F23_StaleTTLIsPerRecord(t *testing.T) {
	var rea struct {
		Calls []struct {
			IsError bool `json:"is_error"`
		} `json:"calls"`
		Findings struct {
			Chain struct {
				PerServer map[string]map[string][]struct {
					Up   bool           `json:"upstream_up"`
					TTLs map[string]int `json:"ttls"`
				} `json:"per_server"`
			} `json:"stale_chain"`
		} `json:"findings"`
	}
	b, err := os.ReadFile("../../docs/evidence/rea-stale-chain/stale-chain-findings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rea); err != nil {
		t.Fatal(err)
	}
	if len(rea.Calls) != 5 {
		t.Fatalf("%d REA calls", len(rea.Calls))
	}
	for _, c := range rea.Calls {
		if c.IsError {
			t.Fatal("a REA call failed")
		}
	}
	for server, want := range map[string]struct{ alias, low, high int }{
		"dnsmasq": {0, 0, 0}, "adguard": {30, 30, 30}, "unbound": {30, 200, 299}, "bind": {30, 200, 299},
	} {
		n := 0
		for _, e := range rea.Findings.Chain.PerServer[server]["short-alias.corp.example"] {
			if e.Up {
				continue
			}
			n++
			if e.TTLs["CNAME"] != want.alias || e.TTLs["A"] < want.low || e.TTLs["A"] > want.high {
				t.Errorf("%s: %v", server, e.TTLs)
			}
		}
		if n != 3 {
			t.Errorf("%s: %d answers after the upstream stopped", server, n)
		}
	}

	// All four really serve expired answers, so every pair must say so.
	obs, err := probe.ReadFiles("../../docs/evidence/stale-chain-run/observations.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	rep := compare.Run(obs, policy.Empty())
	if len(rep.Findings) != 12 {
		t.Fatalf("%d findings, want 6 pairs for 2 names", len(rep.Findings))
	}
	for _, f := range rep.Findings {
		if f.Class != compare.ClassServingStale {
			t.Errorf("%s %s vs %s: %s", f.QName, f.VantageA, f.VantageB, f.Class)
		}
	}
}
