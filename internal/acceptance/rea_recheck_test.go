package acceptance

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// F12 (REA): the same stable (git), intermittent (pool) and one-off (blip)
// disagreements through respdiff 1ebb5cc0 and dnsrel (lab/recheck-lab.sh).
//
//   - capture_process_scenario on diffrepro + diffsum: respdiff counts pool
//     and blip together as "not 100% reproducible" (2) and lists only git.
//   - inspect_packet_capture: what the VPN resolver answered to each tool,
//     in order. respdiff re-asked once; dnsrel re-asked three times.
//
// Agreement: dnsrel's reproduction count per name equals the count derived
// from REA's wire view, and the classes separate the three cases that
// respdiff's summary merges or hides.
func TestREA_F12_RecheckSeparatesIntermittentFromOneOff(t *testing.T) {
	var rea struct {
		Findings struct {
			Respdiff struct {
				Stats map[string]int `json:"statistics"`
				Names []string       `json:"names_listed_in_details"`
				Exit  int            `json:"diffsum_exit"`
			} `json:"respdiff_after_diffrepro"`
			Wire struct {
				PerTool map[string]map[string]map[string][]string `json:"per_tool"`
			} `json:"answers_per_tool"`
		} `json:"findings"`
		Calls []struct {
			Tool    string `json:"tool"`
			IsError bool   `json:"is_error"`
		} `json:"calls"`
	}
	b, err := os.ReadFile("../../docs/evidence/rea-recheck/recheck-findings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rea); err != nil {
		t.Fatal(err)
	}
	tools := map[string]int{}
	for _, c := range rea.Calls {
		if c.IsError {
			t.Fatalf("REA call failed: %+v", c)
		}
		tools[c.Tool]++
	}
	if tools["capture_process_scenario"] != 2 || tools["inspect_packet_capture"] != 1 {
		t.Fatalf("REA calls: %v", tools)
	}

	// respdiff, as REA observed it.
	rd := rea.Findings.Respdiff
	if rd.Exit != 0 || rd.Stats["not 100% reproducible"] != 2 || rd.Stats["target disagrees"] != 1 ||
		len(rd.Names) != 1 || rd.Names[0] != "git.corp.example." {
		t.Fatalf("respdiff after diffrepro: %+v (upstream behaviour changed?)", rd)
	}
	rw := rea.Findings.Wire.PerTool["respdiff"]
	if len(rw["vpn"]["pool.corp.example"]) != 2 || len(rw["vpn"]["blip.corp.example"]) != 2 {
		t.Errorf("respdiff should have asked pool and blip twice (query + one re-ask): %v", rw["vpn"])
	}

	// Reproductions from the wire: dnsrel's first answer pair, then re-asks.
	dw := rea.Findings.Wire.PerTool["dnsrel"]
	wireK := func(name string) (k, n int) {
		off, vpn := dw["office"][name], dw["vpn"][name]
		if len(off) != len(vpn) || len(off) < 2 {
			t.Fatalf("%s: wire answers office %v vpn %v", name, off, vpn)
		}
		for i := 1; i < len(off); i++ {
			n++
			if off[i] != vpn[i] {
				k++
			}
		}
		return
	}
	obs, err := probe.ReadFiles("../../docs/evidence/recheck-run/observations.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]compare.Finding{}
	for _, f := range compare.Run(obs, policy.Empty()).Findings {
		got[f.QName] = f
	}
	cases := []struct {
		name string
		k, n int
		want compare.Class
	}{
		{"git.corp.example", 3, 3, compare.ClassUnexpected},
		{"pool.corp.example", 1, 3, compare.ClassIntermittent},
		{"blip.corp.example", 0, 3, compare.ClassTransient},
	}
	for _, c := range cases {
		k, n := wireK(c.name)
		if k != c.k || n != c.n {
			t.Errorf("%s: REA wire shows %d/%d reproductions, expected %d/%d", c.name, k, n, c.k, c.n)
		}
		f := got[c.name+"."]
		if f.Class != c.want {
			t.Errorf("%s: dnsrel class %s, want %s", c.name, f.Class, c.want)
		}
		found := false
		for _, l := range f.Interpretation {
			if contains(l, "reproduced "+itoa(k)+"/"+itoa(n)) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: dnsrel should report reproduced %d/%d: %v", c.name, k, n, f.Interpretation)
		}
	}
	if got["mail.corp.example."].Class != compare.ClassMatch {
		t.Errorf("mail: %s", got["mail.corp.example."].Class)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
func itoa(i int) string           { return strconv.Itoa(i) }
