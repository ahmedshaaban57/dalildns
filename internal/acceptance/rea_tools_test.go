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

// Same task, three tools (lab/compare-tools.sh, evidence/tools-run): these
// tests check dnsrel against what REA observed about blackbox_exporter
// 0.30.0 and respdiff 1ebb5cc in the same capture.

type toolsFindings struct {
	Findings struct {
		Trunc struct {
			PerTool map[string]map[string]json.RawMessage `json:"per_tool"`
		} `json:"truncation_handling"`
	} `json:"findings"`
}

type nameSummary struct {
	QueriesUDP    int   `json:"queries_udp"`
	QueriesTCP    int   `json:"queries_tcp"`
	EDNSSizes     []int `json:"query_edns_sizes"`
	QueriesNoEDNS int   `json:"queries_without_edns"`
	Responses     []struct {
		TCP     bool `json:"tcp"`
		TC      bool `json:"tc"`
		Answers int  `json:"answers"`
		Port    int  `json:"port"`
	} `json:"responses"`
}

func loadTools(t *testing.T) (toolsFindings, []probe.Result) {
	t.Helper()
	b, err := os.ReadFile("../../docs/evidence/rea-tools/tools-findings.json")
	if err != nil {
		t.Skip(err)
	}
	var f toolsFindings
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	obs, err := probe.ReadFiles("../../docs/evidence/tools-run/dnsrel-observations.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return f, obs
}

func summaryFor(t *testing.T, f toolsFindings, tool, name string) nameSummary {
	var s nameSummary
	if err := json.Unmarshal(f.Findings.Trunc.PerTool[tool][name], &s); err != nil {
		t.Fatalf("%s %s: %v", tool, name, err)
	}
	return s
}

// F7: REA saw blackbox_exporter send UDP without EDNS, get TC answers with 29
// and 0 of 100 records, and never retry over TCP. dnsrel must get all 100
// records over TCP (REA saw that too) and say the UDP answer was truncated.
func TestREA_F7_TruncationHandledUnlikeBlackbox(t *testing.T) {
	f, obs := loadTools(t)
	bb := summaryFor(t, f, "blackbox", "huge.corp.example")
	if bb.QueriesTCP != 0 || bb.QueriesNoEDNS == 0 {
		t.Fatalf("REA blackbox: tcp=%d noedns=%d", bb.QueriesTCP, bb.QueriesNoEDNS)
	}
	for _, r := range bb.Responses {
		if !r.TC || r.Answers >= 100 {
			t.Fatalf("REA blackbox response not truncated/partial: %+v", r)
		}
	}
	dr := summaryFor(t, f, "dnsrel", "huge.corp.example")
	full := 0
	for _, r := range dr.Responses {
		if r.TCP && r.Answers == 100 {
			full++
		}
	}
	if dr.QueriesTCP == 0 || full != dr.QueriesTCP {
		t.Fatalf("REA dnsrel: tcp queries %d, full tcp answers %d", dr.QueriesTCP, full)
	}
	for _, o := range obs {
		if o.QName == "huge.corp.example." {
			if len(o.Answers) != 100 || !o.UDPTruncated {
				t.Fatalf("dnsrel observation: %d answers, truncated=%v", len(o.Answers), o.UDPTruncated)
			}
		}
	}
	rep := compare.Run(obs, toolsPolicy(t))
	if !strings.Contains(strings.Join(classes(rep)["huge/A"].Interpretation, " "), "UDP answer was truncated") {
		t.Errorf("huge: truncation not reported")
	}
}

// F8: REA ran respdiff's diffsum and saw every query (including the real
// difference on git and the declared split on intranet) reported only as a
// "flags" mismatch, because its field weights rank flags above answer data.
// dnsrel must separate them on the same scenario.
func TestREA_F8_FlagNoiseDoesNotHideDifferences(t *testing.T) {
	b, err := os.ReadFile("../../docs/evidence/rea-tools/72-respdiff-diffsum-run.normalized.json")
	if err != nil {
		t.Skip(err)
	}
	var pr struct {
		Frames []struct {
			Lines []string `json:"lines"`
		} `json:"rendered_frames"`
	}
	if err := json.Unmarshal(b, &pr); err != nil {
		t.Fatal(err)
	}
	screen := strings.Join(pr.Frames[len(pr.Frames)-1].Lines, "\n")
	flagsSection := screen[strings.Index(screen, `== Field "flags", mismatch "expected 'QR AA RD' got 'QR RD RA'"`):]
	for _, n := range []string{"git.corp.example.", "intranet.corp.example.", "mail.corp.example."} {
		if !strings.Contains(flagsSection, n) {
			t.Fatalf("REA respdiff: %s not under the flags mismatch:\n%s", n, screen)
		}
	}
	_, obs := loadTools(t)
	got := classes(compare.Run(obs, toolsPolicy(t)))
	want := map[string]compare.Class{"git/A": compare.ClassUnexpected, "intranet/A": compare.ClassDeclared,
		"mail/A": compare.ClassMatch, "printer/AAAA": compare.ClassOutcome}
	for k, w := range want {
		if got[k].Class != w {
			t.Errorf("%s: dnsrel %s, want %s", k, got[k].Class, w)
		}
	}
	if !strings.Contains(strings.Join(got["mail/A"].Interpretation, " "), "Header flags differ") {
		t.Errorf("mail: flag difference should be noted, not classified")
	}
}

func toolsPolicy(t *testing.T) *policy.Policy {
	p, err := policy.Load("../../lab/lab-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return p
}
