package acceptance

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// These tests compare two independent observation channels of the same lab
// run (evidence/lab-run, CoreDNS 1.15.0 + Unbound 1.19.2):
//
//   - dnsrel's own probe output (client side, parsed by miekg/dns), and
//   - REA 7.1.0's analysis of the packet capture of that run (wire side,
//     dissected by TShark through REA), stored in evidence/rea/findings.json.
//
// Each test checks that dnsrel's conclusion agrees with the REA finding that
// motivated the feature.

const labDir = "../../docs/evidence/lab-run/"

type reaFindings struct {
	Findings struct {
		View struct {
			Observed map[string]map[string][]string `json:"observed"`
		} `json:"coredns_view_by_client"`
		Order struct {
			Observed map[string]struct {
				Responses      int      `json:"responses"`
				DistinctOrders []string `json:"distinct_orders"`
				DistinctSets   []string `json:"distinct_sets"`
			} `json:"observed"`
		} `json:"answer_order"`
		Change struct {
			LastOld  reaAnswer `json:"last_old_answer"`
			FirstNew reaAnswer `json:"first_new_answer"`
		} `json:"unbound_change_sequence"`
		StaleTTL struct {
			Observed map[string]struct {
				TTLs []uint32 `json:"ttls"`
			} `json:"observed"`
		} `json:"stale_ttl_upstream_down"`
	} `json:"findings"`
	Calls []struct {
		Label      string `json:"label"`
		Tool       string `json:"tool"`
		EvidenceID string `json:"evidence_id"`
	} `json:"calls"`
}

type reaAnswer struct {
	T   float64  `json:"t"`
	A   []string `json:"a"`
	TTL uint32   `json:"ttl"`
}

func loadREA(t *testing.T) reaFindings {
	t.Helper()
	b, err := os.ReadFile("../../docs/evidence/rea/findings.json")
	if err != nil {
		t.Skipf("no REA findings (run tools/rea_analyze_lab.py): %v", err)
	}
	var f reaFindings
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls {
		if !strings.HasPrefix(c.EvidenceID, "ev_") {
			t.Fatalf("REA call %s has no evidence id", c.Label)
		}
	}
	return f
}

func loadObs(t *testing.T, files ...string) []probe.Result {
	t.Helper()
	var paths []string
	for _, f := range files {
		paths = append(paths, labDir+f)
	}
	obs, err := probe.ReadFiles(paths...)
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

func labPolicy(t *testing.T) *policy.Policy {
	p, err := policy.Load("../../lab/lab-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// F1 (CoreDNS view plugin): REA saw the authoritative server answer by client
// address (127.0.0.1 office view, 127.0.0.2 VPN view). dnsrel records the
// source address and, given a policy for those vantages, must report the
// declared name as DECLARED and the undeclared one as UNEXPECTED, with the
// same addresses REA saw on the wire.
func TestREA_F1_SplitHorizonByClientAddress(t *testing.T) {
	rea := loadREA(t)
	obs := loadObs(t, "authoritative.jsonl")
	for _, o := range obs {
		src := o.Source
		want := rea.Findings.View.Observed[src][strings.TrimSuffix(o.QName, ".")]
		got := probe.Addresses(o.Answers)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s from %s: dnsrel saw %v, REA saw %v", o.QName, src, got, want)
		}
	}
	pol := &policy.Policy{}
	pol.SplitHorizon = []policy.SplitHorizon{{Name: "intranet.corp.example", Type: "A", Reason: "lab",
		Expected: map[string][]string{"auth-office": {"10.10.0.0/24"}, "auth-vpn": {"172.16.0.20"}}}}
	pol = compiled(t, pol)
	got := classes(compare.Run(obs, pol))
	if got["intranet/A"].Class != compare.ClassDeclared || got["git/A"].Class != compare.ClassUnexpected {
		t.Fatalf("intranet=%s git=%s", got["intranet/A"].Class, got["git/A"].Class)
	}
}

// F2 (answer order): REA saw CoreDNS keep one order and Unbound rotate the
// same set. dnsrel must treat this as ORDER_ONLY (not a difference), and count
// the same number of distinct orders per resolver as REA.
func TestREA_F2_OrderRotation(t *testing.T) {
	rea := loadREA(t)
	obs := loadObs(t, "observations.jsonl")
	orders := map[string]map[string]bool{"office": {}, "vpn": {}}
	sets := map[string]bool{}
	for _, o := range obs {
		if o.QName != "api.corp.example." {
			continue
		}
		orders[o.Vantage][strings.Join(probe.RawOrder(o.Answers), ",")] = true
		sets[strings.Join(probe.NormalizeAnswers(o.Answers), ",")] = true
	}
	cd, ub := rea.Findings.Order.Observed["coredns"], rea.Findings.Order.Observed["unbound"]
	if len(orders["office"]) != len(cd.DistinctOrders) || len(orders["vpn"]) != len(ub.DistinctOrders) {
		t.Fatalf("distinct orders: dnsrel office=%d vpn=%d, REA coredns=%d unbound=%d",
			len(orders["office"]), len(orders["vpn"]), len(cd.DistinctOrders), len(ub.DistinctOrders))
	}
	if len(sets) != 1 || len(cd.DistinctSets) != 1 || len(ub.DistinctSets) != 1 {
		t.Fatalf("expected one record set everywhere: dnsrel %d, REA %v %v", len(sets), cd.DistinctSets, ub.DistinctSets)
	}
	f := classes(compare.Run(obs, labPolicy(t)))["api/A"]
	if f.Class != compare.ClassOrderOnly {
		t.Fatalf("api: got %s", f.Class)
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "rotates the order") {
		t.Errorf("api: rotation not reported: %v", f.Interpretation)
	}
}

// F3 (Unbound serve-expired): REA saw Unbound answer the old address with TTL
// 30 after expiry, at the moment it re-queried upstream, then the new
// address. dnsrel must classify the change as a likely stale cache (not a
// configuration difference) and point at the same stale answer.
func TestREA_F3_StaleServeAfterChange(t *testing.T) {
	rea := loadREA(t)
	obs := loadObs(t, "observations.jsonl")
	f := classes(compare.Run(obs, labPolicy(t)))["wiki/A"]
	if f.Class != compare.ClassStaleCache {
		t.Fatalf("wiki: got %s: %v", f.Class, f.Interpretation)
	}
	lo := rea.Findings.Change.LastOld
	var match *probe.Result
	for i, o := range obs {
		if o.Vantage == "vpn" && o.QName == "wiki.corp.example." && abs(float64(o.ObservedAt.UnixNano())/1e9-lo.T) < 1 {
			match = &obs[i]
		}
	}
	if match == nil {
		t.Fatalf("no dnsrel observation within 1s of REA's last old answer at %.3f", lo.T)
	}
	ttl, _ := match.MinTTL()
	if ttl != lo.TTL || strings.Join(probe.Addresses(match.Answers), ",") != strings.Join(lo.A, ",") {
		t.Fatalf("dnsrel saw %v ttl %d, REA saw %v ttl %d", probe.Addresses(match.Answers), ttl, lo.A, lo.TTL)
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "stale serving") {
		t.Errorf("wiki: stale-serving step not explained: %v", f.Interpretation)
	}
}

// F4 (products disagree on the stale TTL): REA saw CoreDNS serve stale with
// TTL 0 and Unbound with TTL 30 once the upstream was down. dnsrel accepts
// both (policy stale_reply_ttls) and must report SERVING_STALE for each name.
func TestREA_F4_StaleTTLDisagreement(t *testing.T) {
	rea := loadREA(t)
	down := loadObs(t, "upstream-down.jsonl")
	ttls := map[string]map[uint32]bool{"office": {}, "vpn": {}}
	for _, o := range down {
		t0, _ := o.MinTTL()
		ttls[o.Vantage][t0] = true
	}
	for v, prod := range map[string]string{"office": "coredns", "vpn": "unbound"} {
		var got []int
		for k := range ttls[v] {
			got = append(got, int(k))
		}
		sort.Ints(got)
		want := rea.Findings.StaleTTL.Observed[prod].TTLs
		if len(got) != len(want) || (len(got) > 0 && uint32(got[0]) != want[0]) {
			t.Fatalf("%s: dnsrel stale TTLs %v, REA %s %v", v, got, prod, want)
		}
	}
	all := append(loadObs(t, "observations.jsonl"), down...)
	got := classes(compare.Run(all, labPolicy(t)))
	if got["mail/A"].Class != compare.ClassServingStale {
		t.Fatalf("mail: got %s: %v", got["mail/A"].Class, got["mail/A"].Interpretation)
	}
	if !strings.Contains(strings.Join(got["wiki/A"].Interpretation, " "), "serving it past expiry") {
		t.Errorf("wiki: latest stale serving not mentioned: %v", got["wiki/A"].Interpretation)
	}
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

type reaSnoop struct {
	Findings struct {
		Snoop struct {
			Responses map[string]map[string][]struct {
				QName   string `json:"qname"`
				RCode   string `json:"rcode"`
				Control bool   `json:"control"`
			} `json:"responses"`
			Forwarded [][]string `json:"control_names_forwarded_upstream"`
		} `json:"snoop_rd0"`
		SOA map[string][]uint32 `json:"soa_serials"`
	} `json:"findings"`
}

func loadREASnoop(t *testing.T) reaSnoop {
	b, err := os.ReadFile("../../docs/evidence/rea/findings.json")
	if err != nil {
		t.Skip(err)
	}
	var r reaSnoop
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// F5 (cache snooping): REA saw CoreDNS forward an RD=0 query for the random
// control name upstream (so RD=0 is not a cache test there), Unbound REFUSE
// RD=0 under "allow", and Unbound answer the control name with SERVFAIL under
// "allow_snoop" (cache-only). dnsrel's snoop verdicts must match.
func TestREA_F5_CacheSnoopVerdicts(t *testing.T) {
	rea := loadREASnoop(t)
	if len(rea.Findings.Snoop.Forwarded) == 0 {
		t.Fatal("REA: expected CoreDNS to forward the control name upstream")
	}
	ctrlRcode := func(prod, client string) string {
		for _, r := range rea.Findings.Snoop.Responses[prod][client] {
			if r.Control {
				return r.RCode
			}
		}
		return ""
	}
	// DNS rcodes: 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED.
	if ctrlRcode("coredns", "127.0.0.1") != "3" || ctrlRcode("unbound", "127.0.0.1") != "5" || ctrlRcode("unbound", "127.0.0.3") != "2" {
		t.Fatalf("REA control rcodes: coredns %q unbound(allow) %q unbound(allow_snoop) %q",
			ctrlRcode("coredns", "127.0.0.1"), ctrlRcode("unbound", "127.0.0.1"), ctrlRcode("unbound", "127.0.0.3"))
	}
	rep := compare.Run(loadObs(t, "observations.jsonl", "snoop.jsonl"), labPolicy(t))
	got := map[string]compare.SnoopVerdict{}
	for _, s := range rep.Snoop {
		got[s.Vantage] = s.Verdict
	}
	want := map[string]compare.SnoopVerdict{"office": compare.SnoopRecurses, "vpn": compare.SnoopRefused, "vpn-snoop": compare.SnoopCacheOnly}
	for v, w := range want {
		if got[v] != w {
			t.Errorf("%s: dnsrel verdict %s, want %s (from REA)", v, got[v], w)
		}
	}
	// The git finding should carry the cache-only snoop result for vpn.
	f := classes(rep)["git/A"]
	if !strings.Contains(strings.Join(f.Interpretation, " "), "the cache held 10.99.0.30") {
		t.Errorf("git: snoop evidence missing: %v", f.Interpretation)
	}
}

// F6 (zone versions): REA saw the office view hand out serial 2026121202 and
// the VPN view 2026120802, through both resolvers. dnsrel reports the same
// serials and marks them as differing.
func TestREA_F6_ZoneSerials(t *testing.T) {
	rea := loadREASnoop(t)
	rep := compare.Run(loadObs(t, "observations.jsonl"), labPolicy(t))
	if len(rep.Zones) != 1 || !rep.Zones[0].Differ {
		t.Fatalf("zones: %+v", rep.Zones)
	}
	z := rep.Zones[0].Serials
	if want := rea.Findings.SOA["coredns(office)"]; len(want) != 1 || z["office"] != want[0] {
		t.Errorf("office serial %d, REA %v", z["office"], want)
	}
	if want := rea.Findings.SOA["unbound(vpn)"]; len(want) != 1 || z["vpn"] != want[0] {
		t.Errorf("vpn serial %d, REA %v", z["vpn"], want)
	}
}
