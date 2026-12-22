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

// REA findings F14-F16: dnsmasq 2.91 and Blocky 0.38.0 behind simulated
// upstreams (lab/forwarders-lab.sh, tools/rea_analyze_forwarders.py).
type forwardersREA struct {
	Calls []struct {
		Tool    string `json:"tool"`
		IsError bool   `json:"is_error"`
	} `json:"calls"`
	Findings struct {
		Identity map[string]map[string]any `json:"identity"`
		Q1       struct {
			PerForwarder map[string]map[string][]struct {
				CNAMEFirst bool `json:"cname_first"`
			} `json:"per_forwarder"`
		} `json:"q1_cname_order"`
		Q2 struct {
			Summary map[string]struct {
				Responses int      `json:"responses"`
				Distinct  []string `json:"distinct"`
				Switches  int      `json:"switches"`
			} `json:"summary"`
		} `json:"q2_disagreeing_upstreams"`
		Q3 struct {
			PerForwarder map[string][]struct {
				After float64  `json:"after_upstream_stopped_s"`
				RCode int      `json:"rcode"`
				TTLs  []uint32 `json:"ttls"`
			} `json:"per_forwarder"`
		} `json:"q3_upstream_down"`
	} `json:"findings"`
}

func loadForwarders(t *testing.T) forwardersREA {
	t.Helper()
	var rea forwardersREA
	b, err := os.ReadFile("../../docs/evidence/rea-forwarders/forwarders-findings.json")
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
	if tools["inspect_go_binary"] != 1 || tools["inspect_elf_notes"] != 1 || tools["inspect_packet_capture"] != 3 {
		t.Fatalf("REA calls: %v", tools)
	}
	if id := rea.Findings.Identity["blocky"]; id["module"] != "v0.38.0" || id["vcs.revision"] != "b8176d2cfef0a3b8db4404c1a98432c66c3b1ba1" || id["vcs.modified"] != "false" {
		t.Fatalf("Blocky identity: %v", id)
	}
	return rea
}

func forwarderReport(t *testing.T, file string) compare.Report {
	t.Helper()
	f, err := os.Open("../../docs/evidence/forwarders-run/" + file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	obs, err := probe.ReadJSONL(f)
	if err != nil {
		t.Fatal(err)
	}
	return compare.Run(obs, policy.Empty())
}

func finding(t *testing.T, rep compare.Report, name, a, b string) compare.Finding {
	t.Helper()
	for _, f := range rep.Findings {
		if f.QName == name && f.VantageA == a && f.VantageB == b {
			return f
		}
	}
	t.Fatalf("no finding for %s %s vs %s", name, a, b)
	return compare.Finding{}
}

// F14: dnsmasq relays the upstream's CNAME-last order on a cache miss and
// sends CNAME-first from its cache; Blocky keeps CNAME-last even from cache.
// dnsrel used to look only at the latest answer, so dnsmasq's broken first
// answer was missed; it now checks every observation and says how many.
func TestREA_F14_CNAMEOrderOnCacheMissOnly(t *testing.T) {
	rea := loadForwarders(t)
	q1 := rea.Findings.Q1.PerForwarder
	firsts := func(fw, name string) []bool {
		var out []bool
		for _, e := range q1[fw][name] {
			out = append(out, e.CNAMEFirst)
		}
		return out
	}
	for _, name := range []string{"app.corp.example", "chain.corp.example"} {
		dm := firsts("dnsmasq", name)
		if len(dm) < 2 || dm[0] {
			t.Fatalf("dnsmasq %s: first answer should be CNAME-last (cache miss): %v", name, dm)
		}
		for _, cf := range dm[1:] {
			if !cf {
				t.Fatalf("dnsmasq %s: cached answers should be CNAME-first: %v", name, dm)
			}
		}
		for _, cf := range firsts("blocky", name) {
			if cf {
				t.Fatalf("blocky %s: expected CNAME-last on every answer: %v", name, firsts("blocky", name))
			}
		}
	}

	rep := forwarderReport(t, "q1-observations.jsonl")
	f := finding(t, rep, "chain.corp.example.", "blocky", "dnsmasq")
	if f.Class != compare.ClassCNAMEOrderRisk {
		t.Fatalf("chain blocky vs dnsmasq: %s", f.Class)
	}
	txt := strings.Join(f.Interpretation, " ")
	if !strings.Contains(txt, "dnsmasq (127.0.0.50:53)") || !strings.Contains(txt, "1 of 3 answers had this order, not the latest one") {
		t.Errorf("dnsmasq's cache-miss answer should be named: %s", txt)
	}
	if !strings.Contains(txt, "blocky (127.0.0.60:53)") {
		t.Errorf("blocky should be named: %s", txt)
	}
}

// F15: with two upstreams that disagree, Blocky (parallel_best) switches
// between them query by query; dnsmasq stayed on one. dnsrel used to call
// Blocky's flapping RESOLVED_STALE_CACHE_LIKELY; it is now
// INTERMITTENT_DIFFERENCE, and dnsmasq's steady wrong answer stays a steady
// difference.
func TestREA_F15_FlappingForwarderIsIntermittent(t *testing.T) {
	rea := loadForwarders(t)
	s := rea.Findings.Q2.Summary
	if s["blocky-pool"].Switches < 2 || len(s["blocky-pool"].Distinct) != 2 {
		t.Fatalf("Blocky pool answers: %+v (upstream behaviour changed?)", s["blocky-pool"])
	}
	if s["dnsmasq-pool"].Switches != 0 || len(s["dnsmasq-pool"].Distinct) != 1 {
		t.Fatalf("dnsmasq pool answers: %+v (upstream behaviour changed?)", s["dnsmasq-pool"])
	}

	rep := forwarderReport(t, "q2-observations.jsonl")
	bl := finding(t, rep, "pool.corp.example.", "blocky", "member-a")
	if bl.Class != compare.ClassIntermittent || !strings.Contains(strings.Join(bl.Interpretation, " "), "Flapping: blocky") {
		t.Errorf("blocky vs member-a: %s %v", bl.Class, bl.Interpretation)
	}
	dm := finding(t, rep, "pool.corp.example.", "dnsmasq", "member-a")
	if dm.Class != compare.ClassUnexpected || strings.Contains(strings.Join(dm.Interpretation, " "), "Flapping") {
		t.Errorf("dnsmasq vs member-a should stay a steady difference: %s %v", dm.Class, dm.Interpretation)
	}
}

// F16: with the upstream gone and the TTL expired, dnsmasq
// --use-stale-cache keeps answering with TTL 0 and Blocky answers SERVFAIL.
// dnsrel's default stale_reply_ttls must contain the TTL dnsmasq uses, so
// that dnsmasq serving stale is recognised as SERVING_STALE.
func TestREA_F16_UpstreamDownStaleTTL(t *testing.T) {
	rea := loadForwarders(t)
	pf := rea.Findings.Q3.PerForwarder
	var dmTTL []uint32
	for _, e := range pf["dnsmasq-stale"] {
		if e.After > 3 {
			if e.RCode != 0 || len(e.TTLs) != 1 {
				t.Fatalf("dnsmasq after upstream stop: %+v", e)
			}
			dmTTL = append(dmTTL, e.TTLs[0])
		}
	}
	for _, e := range pf["blocky-stale"] {
		if e.After > 3 && e.RCode != 2 {
			t.Fatalf("blocky after upstream stop should SERVFAIL: %+v", e)
		}
	}
	if len(dmTTL) == 0 {
		t.Fatal("no dnsmasq answers after the upstream stopped")
	}
	def := map[uint32]bool{}
	for _, v := range policy.Empty().StaleReplyTTLs {
		def[v] = true
	}
	for _, ttl := range dmTTL {
		if !def[ttl] {
			t.Errorf("dnsmasq's stale TTL %d is not in the default stale_reply_ttls %v", ttl, policy.Empty().StaleReplyTTLs)
		}
	}
}
