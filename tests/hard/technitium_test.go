//go:build hard

package hard

import (
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

// Control: Technitium forwarding to the lab authoritative server must MATCH
// the authoritative answers, raise no missing-name finding, and agree with
// dig/kdig.
func TestH1_TechnitiumControl(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords+"api 30 IN A 10.10.0.41\napi 30 IN A 10.10.0.42\n")
	tc := startTechnitium(t, b, 2, auth.Addr, nil)
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"auth=" + auth.Addr, "technitium=" + tc.Addr},
		Names:    []string{"mail.corp.example", "api.corp.example"}, NXZone: "corp.example",
	})
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	if f := rep.find("api.corp.example"); f == nil || (f.Class != "MATCH" && f.Class != "ORDER_ONLY") {
		t.Errorf("api: %v; %s", f, rep.classes())
	}
	for _, f := range rep.Findings {
		if f.Class == "NXDOMAIN_REWRITING" || f.Class == "MISSING_NAME_NO_ANSWER" {
			t.Errorf("control flagged: %s %s", f.Class, f.Summary)
		}
	}
	oracle(t, obs, nil)
}

// Technitium serve-stale (its default) with the upstream gone: it answers
// the expired record with its stale TTL. dnsrel must say SERVING_STALE.
func TestH1_TechnitiumServeStale(t *testing.T) {
	need(t, "coredns", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, "stale 3 IN A 10.10.0.60\n")
	tc := startTechnitium(t, b, 2, auth.Addr, url.Values{
		"serveStale":            {"true"},
		"serveStaleAnswerTtl":   {"30"},
		"serveStaleMaxWaitTime": {"500"},
	})
	su := "    serve-expired: yes\n    serve-expired-ttl: 3600\n    serve-expired-client-timeout: 0\n"
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}, Extra: su})
	obs := filepath.Join(t.TempDir(), "obs.jsonl")
	vs := []string{"technitium=" + tc.Addr, "unbound=" + b.Addr(3)}
	check(t, CheckOpts{Vantages: vs, Names: []string{"stale.corp.example"}, Count: 2, Interval: "1s", Out: obs})
	auth.Proc.Stop()
	time.Sleep(6 * time.Second)
	check(t, CheckOpts{Vantages: vs, Names: []string{"stale.corp.example"}, Count: 4, Interval: "1s", Timeout: "3s", Out: obs})
	rep := compareFile(t, "", obs)
	logTimeline(t, obs, "stale.corp.example")
	if f := wantClass(t, rep, "stale.corp.example", "SERVING_STALE", "LOW"); f != nil {
		t.Logf("summary: %s", f.Summary)
	}
}

// Technitium blocks an existing name (blocking type NXDOMAIN) while Unbound
// returns the real address. That is a real outcome difference: dnsrel must
// not call it a match, a CDN difference or split horizon.
func TestH1_TechnitiumBlockedName(t *testing.T) {
	need(t, "coredns", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords+"ads 30 IN A 10.10.0.90\n")
	tc := startTechnitium(t, b, 2, auth.Addr, nil)
	tc.api(t, "blocked/add", url.Values{"domain": {"ads.corp.example"}})
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"technitium=" + tc.Addr, "unbound=" + b.Addr(3)},
		Names:    []string{"mail.corp.example", "ads.corp.example"},
	})
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	f := rep.find("ads.corp.example")
	if f == nil {
		t.Fatalf("no finding for ads.corp.example; %s", rep.classes())
	}
	if f.Class != "OUTCOME_DIFFERENCE" || (f.Severity != "HIGH" && f.Severity != "MEDIUM") {
		t.Errorf("blocked name: %s %s (want OUTCOME_DIFFERENCE HIGH/MEDIUM): %s", f.Class, f.Severity, f.Summary)
	}
	oracle(t, obs, nil)
}

// With DNSSEC validation on (Technitium's default), forwarding an unsigned
// lab zone whose parents cannot be reached makes Technitium answer SERVFAIL,
// and the same query with CD=1 succeeds. Found by this lab, not planned: the
// right label is DNSSEC_FAILURE_LIKELY on technitium, never on unbound.
func TestH1_TechnitiumValidationFailure(t *testing.T) {
	need(t, "coredns", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	tc := startTechnitium(t, b, 2, auth.Addr, url.Values{"dnssecValidation": {"true"}})
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"technitium=" + tc.Addr, "unbound=" + b.Addr(3)},
		Names:    []string{"mail.corp.example"},
	})
	f := wantClass(t, rep, "mail.corp.example", "DNSSEC_FAILURE_LIKELY", "HIGH")
	if f != nil && f.VantageA != "technitium" && f.VantageB != "technitium" {
		t.Errorf("finding does not name technitium: %+v", f)
	}
	oracle(t, obs, dynamicSkip{})
}
