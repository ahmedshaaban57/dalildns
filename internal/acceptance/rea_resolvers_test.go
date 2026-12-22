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

// REA findings F17-F19: Pi-hole FTL v6.9, AdGuard Home v0.107.80,
// systemd-resolved 255, Knot Resolver 5.7.2 and BIND 9.18 forwarding to
// simulated upstreams (lab/resolvers-lab.sh, tools/rea_analyze_resolvers.py).
type resolversREA struct {
	Calls []struct {
		Tool    string `json:"tool"`
		IsError bool   `json:"is_error"`
	} `json:"calls"`
	Findings struct {
		Identity map[string]map[string]any `json:"identity"`
		Q1       struct {
			PerServer map[string]map[string][]struct {
				CNAMEFirst bool `json:"cname_first"`
			} `json:"per_server"`
		} `json:"q1_cname_order"`
		Q2 struct {
			Summary map[string]map[string]struct {
				Distinct []string `json:"distinct"`
				Switches int      `json:"switches"`
				TTLs     []int    `json:"ttls"`
			} `json:"summary"`
		} `json:"q2_disagreeing_upstreams"`
		Q3 struct {
			PerServer map[string][]struct {
				Phase   string   `json:"phase"`
				RCode   int      `json:"rcode"`
				TTLs    []uint32 `json:"ttls"`
				DelayMS float64  `json:"delay_ms"`
			} `json:"per_server"`
		} `json:"q3_upstream_down"`
	} `json:"findings"`
}

func loadResolvers(t *testing.T) resolversREA {
	t.Helper()
	var rea resolversREA
	b, err := os.ReadFile("../../docs/evidence/rea-resolvers/resolvers-findings.json")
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
	if tools["inspect_go_binary"] != 1 || tools["inspect_elf_notes"] != 4 || tools["inspect_packet_capture"] != 3 {
		t.Fatalf("REA calls: %v", tools)
	}
	ag := rea.Findings.Identity["adguard"]
	if ag["module_path"] != "github.com/AdguardTeam/AdGuardHome" || ag["dnsproxy"] != "v0.83.2" || ag["CGO_ENABLED"] != "0" {
		t.Fatalf("AdGuard Home identity: %v", ag)
	}
	for _, n := range []string{"pihole-FTL", "kresd", "named", "systemd-resolved"} {
		if id, _ := rea.Findings.Identity[n]["build_id"].(string); len(id) != 40 {
			t.Fatalf("%s: no GNU build-id from REA: %v", n, rea.Findings.Identity[n])
		}
	}
	return rea
}

func resolversReport(t *testing.T, file string) compare.Report {
	t.Helper()
	f, err := os.Open("../../docs/evidence/resolvers-run/" + file)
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

func locationIssues(rep compare.Report) map[string]string {
	out := map[string]string{}
	for _, l := range rep.ByLocation {
		out[l.Vantage] += l.Issue + "; "
	}
	return out
}

// F17: AdGuard Home relays a CNAME-last upstream answer on every query,
// Pi-hole FTL (dnsmasq inside) only on the cache miss, and Knot, BIND and
// systemd-resolved rebuild it CNAME-first. With six vantages dnsrel raised
// twelve pairwise CNAME findings for three misbehaving sources; the report
// now groups them by location and names the products that pass the order
// through.
func TestREA_F17_CNAMEOrderByProduct(t *testing.T) {
	rea := loadResolvers(t)
	q1 := rea.Findings.Q1.PerServer
	for _, name := range []string{"app.corp.example", "chain.corp.example"} {
		for _, cf := range q1["adguard"][name] {
			if cf.CNAMEFirst {
				t.Fatalf("adguard %s: expected CNAME-last on every answer", name)
			}
		}
		ph := q1["pihole"][name]
		if len(ph) < 2 || ph[0].CNAMEFirst || !ph[1].CNAMEFirst {
			t.Fatalf("pihole %s: expected CNAME-last on the miss only: %+v", name, ph)
		}
		for _, s := range []string{"knot", "bind", "resolved"} {
			if len(q1[s][name]) == 0 {
				t.Fatalf("%s %s: no answers in the capture", s, name)
			}
			for _, e := range q1[s][name] {
				if !e.CNAMEFirst {
					t.Fatalf("%s %s: expected CNAME-first (rebuilt)", s, name)
				}
			}
		}
	}
	gl, err := os.ReadFile("../../docs/evidence/resolvers-run/glibc.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"### adguard 127.0.0.71 app.corp.example hit\ngetaddrinfo app.corp.example: error -5",
		"### pihole 127.0.0.70 app.corp.example miss\ngetaddrinfo app.corp.example: error -5",
		"### pihole 127.0.0.70 app.corp.example hit\ngetaddrinfo app.corp.example: 10.10.0.80",
		"### knot 127.0.0.72 app.corp.example miss\ngetaddrinfo app.corp.example: 10.10.0.80",
	} {
		if !strings.Contains(string(gl), want) {
			t.Errorf("glibc.txt lacks %q", want)
		}
	}

	rep := resolversReport(t, "q1-observations.jsonl")
	loc := locationIssues(rep)
	for _, v := range []string{"adguard", "pihole", "direct"} {
		if !strings.Contains(loc[v], "CNAME after") {
			t.Errorf("%s should be listed by location for CNAME order: %v", v, loc)
		}
	}
	for _, v := range []string{"knot", "bind", "resolved"} {
		if loc[v] != "" {
			t.Errorf("%s rebuilds the order and must not be blamed: %q", v, loc[v])
		}
	}
	f := finding(t, rep, "chain.corp.example.", "adguard", "knot")
	if f.Class != compare.ClassCNAMEOrderRisk || !strings.Contains(strings.Join(f.NextSteps, " "), "AdGuard Home v0.107.80") {
		t.Errorf("adguard vs knot: %s %v", f.Class, f.NextSteps)
	}
	var txt strings.Builder
	compare.WriteText(&txt, rep)
	if !strings.Contains(txt.String(), "BY LOCATION") {
		t.Error("text report has no BY LOCATION section")
	}
}

// F18: with a healthy upstream, AdGuard Home (cache_optimistic) answers an
// expired entry with TTL 30 and Pi-hole FTL (default dns.cache.optimizer)
// with TTL 0, then refresh in the background. dnsrel said SERVING_STALE and
// "tried to refresh it and could not"; it now re-asks TTL-0 answers and
// reports OPTIMISTIC_CACHE (INFO) when a fresh answer follows.
func TestREA_F18_OptimisticCacheIsNotAnOutage(t *testing.T) {
	rea := loadResolvers(t)
	same := rea.Findings.Q2.Summary["same.corp.example"]
	has := func(xs []int, x int) bool {
		for _, y := range xs {
			if y == x {
				return true
			}
		}
		return false
	}
	if !has(same["adguard"].TTLs, 30) || !has(same["adguard"].TTLs, 1) {
		t.Fatalf("adguard same TTLs %v: expected 30 (expired copy) and 1 (refreshed)", same["adguard"].TTLs)
	}
	if !has(same["pihole"].TTLs, 0) || !has(same["pihole"].TTLs, 1) {
		t.Fatalf("pihole same TTLs %v: expected 0 (expired copy) and 1 (refreshed)", same["pihole"].TTLs)
	}
	before, err := os.ReadFile("../../docs/evidence/resolvers-run/q2-dnsrel-report-before-fix.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(before), "SERVING_STALE            same.corp.example.  A     adguard vs member-a") {
		t.Fatal("before-fix report should show the old SERVING_STALE verdict")
	}

	rep := resolversReport(t, "q2-observations.jsonl")
	for _, v := range []string{"adguard", "pihole"} {
		a, b := v, "member-a"
		if b < a {
			a, b = b, a
		}
		f := finding(t, rep, "same.corp.example.", a, b)
		if f.Class != compare.ClassOptimisticCache || f.Severity != compare.SevInfo {
			t.Errorf("%s vs member-a: %s %v", v, f.Class, f.Interpretation)
		}
		if strings.Contains(strings.Join(f.Interpretation, " "), "could not") {
			t.Errorf("%s: must not claim the refresh failed: %v", v, f.Interpretation)
		}
	}
}

// F19: with the upstream down and serve-stale switched on, each product
// answers differently: Pi-hole TTL 0, AdGuard Home and BIND TTL 30, Knot
// Resolver TTL 1 after waiting 2-4 s, systemd-resolved SERVFAIL (refused)
// or nothing within 6 s (silent). Knot's TTL 1 is not in the default
// stale_reply_ttls (adding it made every TTL-1 source look stale); dnsrel
// now recognises a TTL held below the one the resolver handed out fresh.
func TestREA_F19_UpstreamDownByProduct(t *testing.T) {
	rea := loadResolvers(t)
	pf := rea.Findings.Q3.PerServer
	after := func(s string) (ttls []uint32, rcodes []int, slow int) {
		for _, e := range pf[s] {
			if e.Phase == "before" {
				continue
			}
			ttls = append(ttls, e.TTLs...)
			rcodes = append(rcodes, e.RCode)
			if e.DelayMS > 1000 {
				slow++
			}
		}
		return
	}
	for s, want := range map[string]uint32{"pihole": 0, "adguard": 30, "bind": 30, "knot": 1} {
		ttls, rcodes, _ := after(s)
		if len(ttls) == 0 {
			t.Fatalf("%s: no answers after the upstream stopped", s)
		}
		for i, ttl := range ttls {
			if ttl != want || rcodes[i] != 0 {
				t.Fatalf("%s: stale answers %v rcodes %v, want TTL %d", s, ttls, rcodes, want)
			}
		}
	}
	if _, _, slow := after("knot"); slow == 0 {
		t.Error("knot should answer stale only after waiting for the upstream")
	}
	ttls, rcodes, _ := after("resolved")
	if len(ttls) != 0 || len(rcodes) == 0 {
		t.Fatalf("resolved: expected SERVFAIL only, got ttls %v rcodes %v", ttls, rcodes)
	}
	for _, rc := range rcodes {
		if rc != 2 {
			t.Fatalf("resolved: rcodes %v", rcodes)
		}
	}

	def := map[uint32]bool{}
	for _, v := range policy.Empty().StaleReplyTTLs {
		def[v] = true
	}
	if !def[0] || !def[30] || def[1] {
		t.Fatalf("default stale_reply_ttls %v", policy.Empty().StaleReplyTTLs)
	}
	loc := locationIssues(resolversReport(t, "q3-observations.jsonl"))
	for _, v := range []string{"knot", "pihole", "adguard"} {
		if !strings.Contains(loc[v], "past their expiry") {
			t.Errorf("%s should be named as serving stale: %v", v, loc)
		}
	}
	// TTL-1 sources must not look stale (the reason 1 is not a default).
	q2 := resolversReport(t, "q2-observations.jsonl")
	if f := finding(t, q2, "same.corp.example.", "member-a", "resolved"); f.Class != compare.ClassMatch {
		t.Errorf("member-a vs resolved (TTL 1 from the source): %s", f.Class)
	}
}

// Flapping (F15) seen again: AdGuard Home's default load_balance switches
// between disagreeing upstreams; Pi-hole and systemd-resolved stay on one.
func TestREA_F15b_AdGuardLoadBalanceFlaps(t *testing.T) {
	rea := loadResolvers(t)
	s := rea.Findings.Q2.Summary["pool.corp.example"]
	if s["adguard"].Switches < 2 || len(s["adguard"].Distinct) != 2 {
		t.Fatalf("adguard pool: %+v", s["adguard"])
	}
	for _, v := range []string{"pihole", "resolved"} {
		if s[v].Switches != 0 {
			t.Fatalf("%s pool should stay on one upstream: %+v", v, s[v])
		}
	}
	loc := locationIssues(resolversReport(t, "q2-observations.jsonl"))
	if !strings.Contains(loc["adguard"], "switches between answers") {
		t.Errorf("adguard should be listed as flapping: %v", loc)
	}
}
