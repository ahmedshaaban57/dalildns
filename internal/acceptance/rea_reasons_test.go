package acceptance

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

// REA finding F25: which DNS programs say why they give no address, how they
// answer the IPv6 question for an IPv4-only name, and dnsrel's DNS over TLS
// (lab/reasons-lab.sh, tools/rea_analyze_reasons.py).
type reasonReply struct {
	Addresses []string `json:"addresses"`
	RCode     int      `json:"rcode"`
	EDE       []string `json:"ede"`
	Text      []string `json:"ede_text"`
}

func TestREA_F25_ServerReasons(t *testing.T) {
	var rea struct {
		Calls []struct {
			IsError bool `json:"is_error"`
		} `json:"calls"`
		Findings struct {
			Q1, Q2, Q3 struct {
				Replies map[string]map[string][]reasonReply `json:"distinct_replies"`
			}
			Q4 struct {
				Exchanges []struct {
					ToServer bool     `json:"to_server"`
					Name     []string `json:"qname"`
					A        []string `json:"a"`
				} `json:"bind_exchanges"`
				Plain int `json:"plain_questions_to_the_tls_servers_since_then"`
			} `json:"q4_dns_over_tls"`
		} `json:"findings"`
	}
	raw := map[string]any{}
	b, err := os.ReadFile("../../docs/evidence/rea-reasons/reasons-findings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	f := raw["findings"].(map[string]any)
	f["Q1"], f["Q2"], f["Q3"] = f["q1_blocked_name"], f["q2_dead_source"], f["q3_ipv4_only_name"]
	b, _ = json.Marshal(raw)
	if err := json.Unmarshal(b, &rea); err != nil {
		t.Fatal(err)
	}
	if len(rea.Calls) != 10 {
		t.Fatalf("%d REA calls, want 10", len(rea.Calls))
	}
	for i, c := range rea.Calls {
		if c.IsError {
			t.Errorf("REA call %d failed", i)
		}
	}

	// Only Blocky says that it blocks; the others look like a missing name.
	products := []string{"adguard", "bind", "blocky", "dnsmasq", "unbound"}
	for _, p := range products {
		r := rea.Findings.Q1.Replies[p]["A"]
		if len(r) != 1 || r[0].RCode != 3 || slices.Equal(r[0].EDE, []string{"15"}) != (p == "blocky") {
			t.Errorf("%s, blocked name: %+v", p, r)
		}
		if r := rea.Findings.Q3.Replies[p]["AAAA"]; len(r) != 1 || r[0].RCode != 0 || len(r[0].Addresses) != 0 {
			t.Errorf("%s, IPv6 question: %+v", p, r)
		}
	}
	// Unbound marks a failure with "other error" (0) and no text: not a reason.
	if r := rea.Findings.Q2.Replies["unbound"]["A"]; !slices.ContainsFunc(r, func(r reasonReply) bool {
		return r.RCode == 2 && slices.Equal(r.EDE, []string{"0"}) && len(r.Text) == 0
	}) {
		t.Errorf("unbound, dead source: %+v", r)
	}

	// dnsrel on the same run: blocked where the server says so, and an honest
	// difference where it does not.
	obs, err := probe.ReadFiles("../../docs/evidence/reasons-run/plain-observations.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]compare.Class{}
	for _, f := range compare.Run(obs, nil).Findings {
		if f.QName == "ads.corp.example." && (f.VantageA == "direct" || f.VantageB == "direct") {
			for _, v := range []string{f.VantageA, f.VantageB} {
				got[v] = f.Class
			}
		}
	}
	for _, p := range products {
		want := compare.ClassOutcome
		if p == "blocky" {
			want = compare.ClassBlocked
		}
		if got[p] != want {
			t.Errorf("%s: %s, want %s", p, got[p], want)
		}
	}

	asked, answered := 0, 0
	for _, e := range rea.Findings.Q4.Exchanges {
		if e.ToServer {
			asked++
		} else if slices.Equal(e.A, []string{"151.101.1.140"}) {
			answered++
		}
	}
	if asked != 2 || answered != 1 || rea.Findings.Q4.Plain != 0 {
		t.Errorf("DNS over TLS: %d questions, %d answers, %d in plain DNS", asked, answered, rea.Findings.Q4.Plain)
	}
}
