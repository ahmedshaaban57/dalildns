package acceptance

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// REA findings F20-F22: what dnsmasq, Blocky, AdGuard Home, Unbound and BIND
// send for a blocked name, a slow "not found" and DNS over HTTPS
// (lab/verdicts-lab.sh, tools/rea_analyze_verdicts.py).
type verdictsREA struct {
	Calls []struct {
		Tool    string `json:"tool"`
		IsError bool   `json:"is_error"`
	} `json:"calls"`
	Findings struct {
		Q1 struct {
			Replies map[string]map[string][]struct {
				Addresses []string `json:"addresses"`
				RCode     int      `json:"rcode"`
				TTL       *int     `json:"ttl"`
			} `json:"distinct_replies"`
		} `json:"q1_blocked_name"`
		Q2 struct {
			PerServer map[string]map[string]struct {
				Replies []struct {
					RCode int     `json:"rcode"`
					After float64 `json:"s_after_first_query"`
				} `json:"replies"`
			} `json:"per_server"`
		} `json:"q2_slow_not_found"`
		Q3 struct {
			Exchanges []struct {
				ToServer    bool     `json:"to_server"`
				Method      []string `json:"method"`
				Path        []string `json:"path"`
				ContentType []string `json:"content_type"`
				Status      []string `json:"status"`
				DNSID       []string `json:"dns_id"`
				A           []string `json:"a"`
			} `json:"bind_exchanges"`
		} `json:"q3_doh"`
	} `json:"findings"`
}

func loadVerdicts(t *testing.T) verdictsREA {
	t.Helper()
	var rea verdictsREA
	b, err := os.ReadFile("../../docs/evidence/rea-verdicts/verdicts-findings.json")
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
	if tools["inspect_go_binary"] != 2 || tools["inspect_elf_notes"] != 3 || tools["inspect_packet_capture"] != 4 {
		t.Fatalf("REA calls: %v", tools)
	}
	return rea
}

func verdictsReport(t *testing.T) compare.Report {
	t.Helper()
	obs, err := probe.ReadFiles("../../docs/evidence/verdicts-run/plain-observations.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return compare.Run(obs, policy.Empty())
}

func TestREA_F20_BlockedNameByProduct(t *testing.T) {
	replies := loadVerdicts(t).Findings.Q1.Replies
	for server, ttl := range map[string]int{"dnsmasq": 0, "blocky": 21600, "adguard": 10, "unbound": 3600} {
		for typ, addr := range map[string]string{"A": "0.0.0.0", "AAAA": "::"} {
			r := replies[server][typ]
			if len(r) != 1 || !slices.Equal(r[0].Addresses, []string{addr}) || r[0].TTL == nil || *r[0].TTL != ttl {
				t.Errorf("%s %s: %+v, want %s with TTL %d", server, typ, r, addr, ttl)
			}
		}
	}
	if r := replies["bind"]["A"]; len(r) != 1 || r[0].RCode != 3 {
		t.Errorf("bind: %+v, want NXDOMAIN", r)
	}
	for _, f := range verdictsReport(t).Findings {
		if f.QName != "ads.corp.example." {
			continue
		}
		want := compare.ClassMatch // two servers that block it with the same address
		switch pair := []string{f.VantageA, f.VantageB}; {
		case slices.Contains(pair, "bind") && slices.Contains(pair, "direct"):
			want = compare.ClassOutcome
		case slices.Contains(pair, "bind") || slices.Contains(pair, "direct"):
			want = compare.ClassBlocked
		}
		if f.Class != want {
			t.Errorf("%s %s vs %s: %s, want %s", f.QType, f.VantageA, f.VantageB, f.Class, want)
		}
	}
}

func TestREA_F21_SlowNotFoundByProduct(t *testing.T) {
	per := loadVerdicts(t).Findings.Q2.PerServer
	slow := map[string]bool{}
	for _, f := range verdictsReport(t).Findings {
		if f.Class == compare.ClassMissingNoAnswer && compare.MissingNameDelay(f) > 2900 {
			slow[f.VantageA] = true
		}
	}
	for _, server := range []string{"dnsmasq", "adguard"} {
		for name, e := range per[server] {
			if len(e.Replies) == 0 || e.Replies[0].RCode != 3 || e.Replies[0].After < 2.9 || e.Replies[0].After > 3.5 {
				t.Errorf("%s %s: %+v, want NXDOMAIN after 3 s", server, name, e.Replies)
			}
		}
		if len(per[server]) != 2 || !slow[server] {
			t.Errorf("%s needs 3 s to say 'not found' and is not called slow", server)
		}
	}
}

func TestREA_F22_DoHRequest(t *testing.T) {
	asked, answered := 0, 0
	for _, e := range loadVerdicts(t).Findings.Q3.Exchanges {
		for _, id := range e.DNSID {
			if id != "0x0000" {
				t.Errorf("DNS id %s, want 0 (RFC 8484 section 4.1)", id)
			}
		}
		switch {
		case e.ToServer && len(e.Method) > 0:
			asked++
			if e.Method[0] != "POST" || e.Path[0] != "/dns-query" || e.ContentType[0] != "application/dns-message" {
				t.Errorf("request: %+v", e)
			}
		case !e.ToServer && slices.Equal(e.Status, []string{"200"}) && slices.Equal(e.A, []string{"151.101.1.140"}):
			answered++
		}
	}
	if asked == 0 || answered != 2 {
		t.Errorf("%d requests, %d answers from BIND, want 2 answers", asked, answered)
	}
}
