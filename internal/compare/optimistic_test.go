package compare

import (
	"strings"
	"testing"
	"time"

	"dnsrel/internal/probe"
)

func reaskObs(r probe.Result, at time.Duration) probe.Result {
	r.ObservedAt = t0.Add(at)
	r.Mode = probe.ModeRecheck
	r.Recheck = 1
	return r
}

// F18: an expired copy (TTL 0) followed a moment later by a fresh one is
// optimistic caching, not an outage.
func TestOptimisticCacheWithReask(t *testing.T) {
	seq := []probe.Result{
		obs("pihole", 0, A, "10.0.0.80/10"), obs("direct", 0, A, "10.0.0.80/10"),
		obs("pihole", 30*time.Second, A, "10.0.0.80/0"), obs("direct", 30*time.Second, A, "10.0.0.80/10"),
		obs("pihole", 35*time.Second, A, "10.0.0.80/0"), obs("direct", 35*time.Second, A, "10.0.0.80/10"),
		reaskObs(obs("pihole", 0, A, "10.0.0.80/10"), 35*time.Second+200*time.Millisecond),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassOptimisticCache || f.Severity != SevInfo {
		t.Fatalf("got %s %v", f.Class, f.Interpretation)
	}
	if !strings.Contains(f.Summary, "pihole serves expired copies") || strings.Contains(strings.Join(f.Interpretation, " "), "could not") {
		t.Fatalf("summary %q interp %v", f.Summary, f.Interpretation)
	}
	if len(f.Causes) != 1 || f.Causes[0].Vantage != "pihole" || !strings.Contains(f.Causes[0].Issue, "optimistic") {
		t.Fatalf("causes %+v", f.Causes)
	}
}

// Without a fresh answer after the latest stale one it stays SERVING_STALE,
// even if the resolver refreshed fine before (an outage that began later).
func TestServingStaleAfterEarlierRefreshes(t *testing.T) {
	seq := []probe.Result{
		obs("pihole", 0, A, "10.0.0.80/10"), obs("direct", 0, A, "10.0.0.80/10"),
		obs("pihole", 12*time.Second, A, "10.0.0.80/0"), obs("direct", 12*time.Second, A, "10.0.0.80/10"),
		reaskObs(obs("pihole", 0, A, "10.0.0.80/10"), 12*time.Second+200*time.Millisecond),
		obs("pihole", 40*time.Second, A, "10.0.0.80/0"), obs("direct", 40*time.Second, A, "10.0.0.80/10"),
		obs("pihole", 45*time.Second, A, "10.0.0.80/0"), obs("direct", 45*time.Second, A, "10.0.0.80/10"),
		reaskObs(obs("pihole", 0, A, "10.0.0.80/0"), 45*time.Second+200*time.Millisecond),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassServingStale {
		t.Fatalf("got %s %v", f.Class, f.Interpretation)
	}
	if !strings.Contains(strings.Join(f.NextSteps, " "), "-recheck 2") {
		t.Errorf("next steps should say how to tell the two apart: %v", f.NextSteps)
	}
}

// F19: Knot Resolver's serve_stale holds TTL 1, below the TTL it handed
// out fresh; recognised without adding 1 to stale_reply_ttls.
func TestHeldBelowFreshTTLIsStale(t *testing.T) {
	seq := []probe.Result{
		obs("knot", 0, A, "10.0.0.60/5"), obs("bind", 0, A, "10.0.0.60/3"),
		obs("knot", 6*time.Second, A, "10.0.0.60/1"), obs("bind", 6*time.Second, A, "10.0.0.60/30"),
		obs("knot", 11*time.Second, A, "10.0.0.60/1"), obs("bind", 11*time.Second, A, "10.0.0.60/30"),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassServingStale || !strings.Contains(f.Summary, "knot is serving it past expiry (likely) with TTL held at 1") {
		t.Fatalf("got %s: %s %v", f.Class, f.Summary, f.Temporal)
	}
	// A source that publishes TTL 1 is not stale.
	auth := []probe.Result{
		obs("a", 0, A, "10.0.0.60/1"), obs("b", 0, A, "10.0.0.60/1"),
		obs("a", 5*time.Second, A, "10.0.0.60/1"), obs("b", 5*time.Second, A, "10.0.0.60/1"),
	}
	if f := only(t, Run(auth, nil)); f.Class != ClassMatch {
		t.Fatalf("TTL-1 source: %s %v", f.Class, f.Temporal)
	}
}

func TestLooksExpired(t *testing.T) {
	if LooksExpired([]probe.Result{obs("a", 0, A, "10.0.0.1/5")}) || !LooksExpired([]probe.Result{obs("a", 0, A, "10.0.0.1/5"), obs("b", 0, A, "10.0.0.1/0")}) {
		t.Fatal("LooksExpired")
	}
}

func TestByLocationAndFindingList(t *testing.T) {
	if got := FindingList([]int{1, 2, 3, 5, 7, 8}); got != "1-3, 5, 7-8" {
		t.Fatalf("FindingList: %s", got)
	}
	fs := []Finding{
		{QName: "x.", QType: "A", Severity: SevHigh, Causes: []Cause{{"adguard", "cname"}}},
		{QName: "y.", QType: "A", Severity: SevMedium, Causes: []Cause{{"adguard", "cname"}, {"bind", "flap"}}},
		{QName: "z.", QType: "A", Severity: SevLow},
	}
	ls := byLocation(fs)
	if len(ls) != 2 || ls[0].Vantage != "adguard" || ls[0].Severity != SevHigh || FindingList(ls[0].Findings) != "1-2" || len(ls[0].Names) != 2 || ls[1].Vantage != "bind" {
		t.Fatalf("byLocation: %+v", ls)
	}
}
