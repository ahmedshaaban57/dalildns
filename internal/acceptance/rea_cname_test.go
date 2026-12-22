package acceptance

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

type cnameREA struct {
	Findings struct {
		Order struct {
			PerResolver map[string]map[string]struct {
				Orders [][]string `json:"orders"`
			} `json:"per_resolver"`
		} `json:"answer_order"`
		Matrix struct {
			PerClient map[string]map[string]struct {
				Exit   int      `json:"exit_code"`
				Output []string `json:"output"`
			} `json:"per_client"`
		} `json:"client_matrix"`
		Glibc struct {
			PerResolver map[string]struct {
				Exit   int      `json:"exit_code"`
				Output []string `json:"output"`
			} `json:"per_resolver"`
		} `json:"glibc_getaddrinfo"`
	} `json:"findings"`
	Calls []struct {
		Tool    string `json:"tool"`
		IsError bool   `json:"is_error"`
	} `json:"calls"`
}

func loadCNAMEREA(t *testing.T) cnameREA {
	t.Helper()
	var r cnameREA
	b, err := os.ReadFile("../../docs/evidence/rea-cname/cname-findings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	tools := map[string]int{}
	for _, c := range r.Calls {
		if c.IsError {
			t.Fatalf("REA call failed: %+v", c)
		}
		tools[c.Tool]++
	}
	// 3 clients (glibc, musl, Go) x 4 resolvers, plus the capture.
	if tools["capture_process_scenario"] != 12 || tools["inspect_packet_capture"] != 1 {
		t.Fatalf("expected 12 capture_process_scenario + 1 inspect_packet_capture REA calls, got %v", tools)
	}
	return r
}

// F10 (REA, inspect_packet_capture): behind an upstream that puts CNAMEs
// last, CoreDNS 1.15.0 forward+cache passes that order to its clients;
// Unbound 1.19.2 rebuilds the answer with the CNAME chain first.
// F11 (REA, capture_process_scenario): glibc 2.39 getaddrinfo fails with
// EAI_NODATA (-5) on the CNAME-last answers and returns both addresses on
// the CNAME-first ones.
// Agreement: dnsrel's per-vantage CNAMEOrderRisk equals "glibc failed" for
// every resolver, and the comparison raises exactly the pairs that involve
// a failing resolver.
func TestREA_F10_F11_CNAMEOrderBreaksGlibc(t *testing.T) {
	rea := loadCNAMEREA(t)
	cnameFirst := func(order []string) bool { return strings.HasPrefix(order[0], "5 ") }
	wantFirst := map[string]bool{"ordered": true, "reordering": false, "coredns": false, "unbound": true}
	for res, first := range wantFirst {
		for _, q := range []string{"app.corp.example", "chain.corp.example"} {
			orders := rea.Findings.Order.PerResolver[res][q].Orders
			if len(orders) == 0 {
				t.Fatalf("REA saw no %s answers from %s", q, res)
			}
			for _, o := range orders {
				if cnameFirst(o) != first {
					t.Errorf("REA F10: %s %s order %v, want CNAME first=%v", res, q, o, first)
				}
			}
		}
	}
	for res, first := range wantFirst {
		g := rea.Findings.Glibc.PerResolver[res]
		out := strings.Join(g.Output, "\n")
		if first && (g.Exit != 0 || !strings.Contains(out, "2 address(es)")) {
			t.Errorf("REA F11: glibc via %s should get 2 addresses: exit %d %q", res, g.Exit, out)
		}
		if !first && (g.Exit != 2 || !strings.Contains(out, "error -5")) {
			t.Errorf("REA F11: glibc via %s should fail with -5: exit %d %q", res, g.Exit, out)
		}
	}

	// dnsrel on its own observations from the same run.
	obs, err := probe.ReadFiles("../../docs/evidence/cname-run/observations.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	latest := map[string]probe.Result{}
	for _, o := range obs {
		if probe.CanonicalName(o.QName) == "app.corp.example." {
			latest[o.Vantage] = o
		}
	}
	for res := range wantFirst {
		o, ok := latest[res]
		if !ok {
			t.Fatalf("no dnsrel observation from %s", res)
		}
		glibcFailed := rea.Findings.Glibc.PerResolver[res].Exit != 0
		if got := probe.CNAMEOrderRisk(o.QName, o.QType, o.Answers); got != glibcFailed {
			t.Errorf("%s: dnsrel CNAMEOrderRisk=%v but real glibc failed=%v", res, got, glibcFailed)
		}
		if len(probe.Addresses(o.Answers)) != 2 {
			t.Errorf("%s: dnsrel itself should still see both addresses: %v", res, o.Answers)
		}
	}

	rep := compare.Run(obs, policy.Empty())
	for _, f := range rep.Findings {
		bad := !wantFirst[f.VantageA] || !wantFirst[f.VantageB]
		switch probe.CanonicalName(f.QName) {
		case "app.corp.example.", "chain.corp.example.":
			if bad != (f.Class == compare.ClassCNAMEOrderRisk) {
				t.Errorf("%s %s vs %s: class %s", f.QName, f.VantageA, f.VantageB, f.Class)
			}
		case "direct.corp.example.":
			if f.Class != compare.ClassMatch {
				t.Errorf("direct %s vs %s: class %s, want MATCH", f.VantageA, f.VantageB, f.Class)
			}
		}
	}
}

// The same scenario through the pinned upstreams (run, not REA): blackbox
// reports success with all records everywhere, and respdiff with answer
// comparison (no flag noise) finds no disagreement between the CNAME-first
// reference and CoreDNS, where glibc fails. Both compare answers as sets.
func TestCNAMEOrderInvisibleToUpstreams(t *testing.T) {
	bb := blackbox(t, "../../docs/evidence/cname-run/blackbox.txt")
	for _, k := range []string{"coredns app.corp.example", "reordering app.corp.example", "coredns chain.corp.example"} {
		if bb[k]["probe_success"] != 1 || bb[k]["probe_dns_answer_rrs"] < 3 {
			t.Errorf("blackbox %s: %v (expected success; upstream behaviour changed?)", k, bb[k])
		}
	}
	b, err := os.ReadFile("../../docs/evidence/cname-run/respdiff-coredns.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "target disagrees               0") {
		t.Errorf("respdiff should report no disagreement for coredns:\n%s", b)
	}
}

// F13 (REA, capture_process_scenario x 12): the same lookup through the
// same 4 resolvers with three client implementations. Only glibc 2.39 fails
// on CNAME-last answers; musl 1.2.4 (static) and Go's pure-Go resolver get
// both addresses everywhere. dnsrel's finding text states that scope.
func TestREA_F13_ClientMatrix(t *testing.T) {
	rea := loadCNAMEREA(t)
	m := rea.Findings.Matrix.PerClient
	bad := map[string]bool{"reordering": true, "coredns": true}
	for _, client := range []string{"glibc", "musl", "go"} {
		rs := m[client]
		if len(rs) != 4 {
			t.Fatalf("%s: %d resolvers in REA matrix", client, len(rs))
		}
		for res, r := range rs {
			wantFail := client == "glibc" && bad[res]
			out := strings.Join(r.Output, "\n")
			if wantFail != (r.Exit != 0) || (!wantFail && !strings.Contains(out, "2 address(es)")) {
				t.Errorf("REA F13: %s via %s: exit %d %q", client, res, r.Exit, out)
			}
		}
	}
	obs, err := probe.ReadFiles("../../docs/evidence/cname-run/observations.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range compare.Run(obs, policy.Empty()).Findings {
		if f.Class == compare.ClassCNAMEOrderRisk {
			all := strings.Join(f.Interpretation, " ")
			if !strings.Contains(all, "musl 1.2.4 (Alpine) and Go's built-in resolver still returned the addresses") {
				t.Fatalf("finding should scope the impact to glibc clients: %s", all)
			}
			return
		}
	}
	t.Fatal("no CNAME_ORDER_RISK finding in the lab run")
}
