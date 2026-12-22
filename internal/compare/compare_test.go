package compare

import (
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

var t0 = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

// obs builds an observation. answers are "addr/ttl" strings; outcome is
// inferred unless given explicitly via the special values below.
func obs(v string, at time.Duration, outcome probe.Outcome, answers ...string) probe.Result {
	r := probe.Result{Schema: 1, ObservedAt: t0.Add(at), Vantage: v, Resolver: v + "-resolver",
		QName: "h.corp.example.", QType: "A", Outcome: outcome, Answers: []probe.Record{}}
	for _, a := range answers {
		parts := strings.SplitN(a, "/", 2)
		var ttl uint32
		for _, c := range parts[1] {
			ttl = ttl*10 + uint32(c-'0')
		}
		r.Answers = append(r.Answers, probe.Record{Name: "h.corp.example.", Type: "A", TTL: ttl, Data: parts[0]})
	}
	return r
}

const A = probe.OutcomeAnswer

func only(t *testing.T, rep Report) Finding {
	t.Helper()
	if len(rep.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(rep.Findings), rep.Findings)
	}
	return rep.Findings[0]
}

func TestPairKinds(t *testing.T) {
	cases := []struct {
		name string
		a, b probe.Result
		want PairKind
	}{
		{"same", obs("o", 0, A, "10.0.0.1/300"), obs("v", 0, A, "10.0.0.1/12"), PairSame},
		{"order only", obs("o", 0, A, "10.0.0.1/300", "10.0.0.2/300"), obs("v", 0, A, "10.0.0.2/300", "10.0.0.1/300"), PairOrderOnly},
		{"different data", obs("o", 0, A, "10.0.0.1/300"), obs("v", 0, A, "10.0.0.9/300"), PairDiffData},
		{"nodata vs nxdomain", obs("o", 0, probe.OutcomeNoData), obs("v", 0, probe.OutcomeNXDomain), PairDiffOutcom},
		{"nodata vs nodata", obs("o", 0, probe.OutcomeNoData), obs("v", 0, probe.OutcomeNoData), PairSame},
		{"nxdomain vs timeout is not comparable", obs("o", 0, probe.OutcomeNXDomain), obs("v", 0, probe.OutcomeTimeout), PairNoAnswer},
		{"servfail is not comparable", obs("o", 0, A, "10.0.0.1/1"), obs("v", 0, probe.OutcomeServFail), PairNoAnswer},
	}
	for _, c := range cases {
		if got := comparePair(c.a, c.b); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestOrderOnlyIsNotADifference(t *testing.T) {
	f := only(t, Run([]probe.Result{
		obs("office", 0, A, "10.0.0.1/60", "10.0.0.2/60"),
		obs("vpn", 0, A, "10.0.0.2/30", "10.0.0.1/30"),
	}, nil))
	if f.Class != ClassOrderOnly || f.Severity != SevInfo {
		t.Fatalf("got %s/%s", f.Class, f.Severity)
	}
}

func TestNoDataVersusNXDomainIsAnOutcomeDifference(t *testing.T) {
	f := only(t, Run([]probe.Result{obs("office", 0, probe.OutcomeNoData), obs("vpn", 0, probe.OutcomeNXDomain)}, nil))
	if f.Class != ClassOutcome {
		t.Fatalf("got %s", f.Class)
	}
	if !strings.Contains(f.Summary, "NODATA") || !strings.Contains(f.Summary, "NXDOMAIN") {
		t.Fatalf("summary should name both outcomes: %s", f.Summary)
	}
}

func TestTimeoutIsInconclusiveNotNegative(t *testing.T) {
	f := only(t, Run([]probe.Result{obs("office", 0, probe.OutcomeNXDomain), obs("vpn", 0, probe.OutcomeTimeout)}, nil))
	if f.Class != ClassInconclusive {
		t.Fatalf("NXDOMAIN vs timeout must be inconclusive, got %s", f.Class)
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "not a negative answer") {
		t.Fatalf("interpretation should say a timeout is not a negative answer: %v", f.Interpretation)
	}
}

func TestBothTimeoutIsInconclusive(t *testing.T) {
	f := only(t, Run([]probe.Result{obs("office", 0, probe.OutcomeTimeout), obs("vpn", 0, probe.OutcomeTimeout)}, nil))
	if f.Class != ClassInconclusive {
		t.Fatalf("got %s", f.Class)
	}
}

func declared(t *testing.T) *policy.Policy {
	p := &policy.Policy{SplitHorizon: []policy.SplitHorizon{{Name: "h.corp.example", Reason: "test",
		Expected: map[string][]string{"office": {"10.10.0.0/24"}, "vpn": {"172.16.0.20"}}}}}
	// Round-trip through the loader's compile step.
	return compiled(t, p)
}

func TestDeclaredSplitHorizonAndViolation(t *testing.T) {
	pol := declared(t)
	f := only(t, Run([]probe.Result{obs("office", 0, A, "10.10.0.20/300"), obs("vpn", 0, A, "172.16.0.20/300")}, pol))
	if f.Class != ClassDeclared || f.Severity != SevOK {
		t.Fatalf("got %s", f.Class)
	}
	f = only(t, Run([]probe.Result{obs("office", 0, A, "10.10.0.20/300"), obs("vpn", 0, A, "10.10.0.20/300")}, pol))
	if f.Class != ClassPolicyViolation {
		t.Fatalf("VPN getting the office address should violate policy, got %s", f.Class)
	}
	f = only(t, Run([]probe.Result{obs("office", 0, A, "10.10.0.20/300"), obs("vpn", 0, probe.OutcomeNXDomain)}, pol))
	if f.Class != ClassPolicyViolation {
		t.Fatalf("NXDOMAIN for a declared name should violate policy, got %s", f.Class)
	}
}

func TestUndeclaredDifferenceIsUnexpected(t *testing.T) {
	f := only(t, Run([]probe.Result{obs("office", 0, A, "10.10.0.30/300"), obs("vpn", 0, A, "10.99.0.30/300")}, declared(t).WithoutDecls()))
	if f.Class != ClassUnexpected || f.Severity != SevHigh {
		t.Fatalf("got %s", f.Class)
	}
	joined := strings.Join(f.Interpretation, " ")
	if !strings.Contains(joined, "single observation") {
		t.Fatalf("single observation should be called out: %s", joined)
	}
}

// The stale-cache sequence: vpn serves the old address with a TTL counting
// down, then switches to the new address after the predicted expiry.
func staleSeq() []probe.Result {
	return []probe.Result{
		obs("office", 0, A, "10.0.0.51/300"), obs("vpn", 0, A, "10.0.0.50/200"),
		obs("office", 120*time.Second, A, "10.0.0.51/180"), obs("vpn", 120*time.Second, A, "10.0.0.50/80"),
		obs("office", 240*time.Second, A, "10.0.0.51/60"), obs("vpn", 240*time.Second, A, "10.0.0.51/300"),
	}
}

func TestStaleCacheSequence(t *testing.T) {
	f := only(t, Run(staleSeq(), nil))
	if f.Class != ClassStaleCache {
		t.Fatalf("got %s: %v", f.Class, f.Interpretation)
	}
	joined := strings.Join(f.Interpretation, " ")
	for _, want := range []string{"09:03:20Z", "not proof"} {
		if !strings.Contains(joined, want) {
			t.Errorf("interpretation missing %q: %s", want, joined)
		}
	}
}

func TestSingleTTLIsNotProofOfCaching(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.51/300"), obs("vpn", 0, A, "10.0.0.50/200"),
		obs("office", 240*time.Second, A, "10.0.0.51/60"), obs("vpn", 240*time.Second, A, "10.0.0.51/300"),
	}
	f := only(t, Run(seq, nil))
	if f.Class == ClassStaleCache {
		t.Fatal("one TTL observation must not be classified as a stale cache")
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "single TTL") {
		t.Fatalf("should explain that a single TTL is not enough: %v", f.Interpretation)
	}
}

func TestChangeBeforeExpiryIsNotExplainedByCache(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.51/300"), obs("vpn", 0, A, "10.0.0.50/280"),
		obs("office", 60*time.Second, A, "10.0.0.51/240"), obs("vpn", 60*time.Second, A, "10.0.0.50/220"),
		obs("office", 120*time.Second, A, "10.0.0.51/180"), obs("vpn", 120*time.Second, A, "10.0.0.51/300"),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassTransient {
		t.Fatalf("got %s", f.Class)
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "before the cached copy was due to expire") {
		t.Fatalf("%v", f.Interpretation)
	}
}

func TestConstantTTLPointsAwayFromCache(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.51/300"), obs("vpn", 0, A, "10.0.0.50/300"),
		obs("office", 60*time.Second, A, "10.0.0.51/300"), obs("vpn", 60*time.Second, A, "10.0.0.50/300"),
		obs("office", 120*time.Second, A, "10.0.0.51/300"), obs("vpn", 120*time.Second, A, "10.0.0.51/300"),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassTransient || !strings.Contains(strings.Join(f.Interpretation, " "), "not a cached copy") {
		t.Fatalf("got %s: %v", f.Class, f.Interpretation)
	}
}

func TestDifferenceSurvivingRefetchPointsToConfig(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.10.0.30/300"), obs("vpn", 0, A, "10.99.0.30/100"),
		obs("office", 60*time.Second, A, "10.10.0.30/240"), obs("vpn", 60*time.Second, A, "10.99.0.30/40"),
		obs("office", 120*time.Second, A, "10.10.0.30/180"), obs("vpn", 120*time.Second, A, "10.99.0.30/300"),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassUnexpected {
		t.Fatalf("got %s", f.Class)
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "cannot explain a difference that survives re-fetching") {
		t.Fatalf("%v", f.Interpretation)
	}
}

func TestPairingRespectsWindow(t *testing.T) {
	rep := Run([]probe.Result{obs("office", 0, A, "10.0.0.1/1"), obs("vpn", 10*time.Minute, A, "10.0.0.1/1")}, nil)
	if len(rep.Findings) != 0 || len(rep.Warnings) == 0 {
		t.Fatalf("observations 10 minutes apart should not be paired: %+v", rep)
	}
}

func TestSingleVantageWarns(t *testing.T) {
	rep := Run([]probe.Result{obs("office", 0, A, "10.0.0.1/1")}, nil)
	if len(rep.Findings) != 0 || len(rep.Warnings) == 0 {
		t.Fatalf("%+v", rep)
	}
}

// Unbound-style serve-expired: countdown, then the old data once more with
// TTL 30 (above anything seen for it), then the new data.
func TestStaleServeStepIsNotMistakenForConfig(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.51/20"), obs("vpn", 0, A, "10.0.0.50/17"),
		obs("office", 5*time.Second, A, "10.0.0.51/15"), obs("vpn", 5*time.Second, A, "10.0.0.50/12"),
		obs("office", 10*time.Second, A, "10.0.0.51/10"), obs("vpn", 10*time.Second, A, "10.0.0.50/7"),
		obs("office", 15*time.Second, A, "10.0.0.51/5"), obs("vpn", 15*time.Second, A, "10.0.0.50/2"),
		obs("office", 20*time.Second, A, "10.0.0.51/0"), obs("vpn", 20*time.Second, A, "10.0.0.50/30"),
		obs("office", 25*time.Second, A, "10.0.0.51/15"), obs("vpn", 25*time.Second, A, "10.0.0.51/15"),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassStaleCache {
		t.Fatalf("got %s: %v", f.Class, f.Interpretation)
	}
}

// When the post-expiry TTL equals both a stale-reply TTL and the published
// TTL, re-fetch and stale serving cannot be told apart; no config claim.
func TestAmbiguousStaleTTLMakesNoConfigClaim(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.10.0.30/30"), obs("vpn", 0, A, "10.99.0.30/30"),
		obs("office", 20*time.Second, A, "10.10.0.30/10"), obs("vpn", 20*time.Second, A, "10.99.0.30/10"),
		obs("office", 40*time.Second, A, "10.10.0.30/20"), obs("vpn", 40*time.Second, A, "10.99.0.30/30"),
	}
	f := only(t, Run(seq, nil))
	joined := strings.Join(f.Temporal, " ")
	if !strings.Contains(joined, "ambiguous") {
		t.Fatalf("expected ambiguity note: %v", f.Temporal)
	}
	if strings.Contains(strings.Join(f.Interpretation, " "), "vpn kept returning") {
		t.Fatalf("must not claim vpn's difference survived a re-fetch: %v", f.Interpretation)
	}
}

// CoreDNS-style serve_stale: TTL held at 0 well past expiry on both sides.
func TestServingStaleWithTTLZero(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.80/10"), obs("vpn", 0, A, "10.0.0.80/10"),
		obs("office", 30*time.Second, A, "10.0.0.80/0"), obs("vpn", 30*time.Second, A, "10.0.0.80/30"),
		obs("office", 33*time.Second, A, "10.0.0.80/0"), obs("vpn", 33*time.Second, A, "10.0.0.80/30"),
	}
	f := only(t, Run(seq, nil))
	if f.Class != ClassServingStale {
		t.Fatalf("got %s: %v %v", f.Class, f.Temporal, f.Interpretation)
	}
	if !strings.Contains(f.Summary, "TTL held at 0") || !strings.Contains(f.Summary, "TTL held at 30") {
		t.Fatalf("summary: %s", f.Summary)
	}
}

func TestCustomStaleTTLFromPolicy(t *testing.T) {
	pol := compiled(t, &policy.Policy{StaleReplyTTLs: []uint32{1}})
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.80/10"), obs("vpn", 0, A, "10.0.0.80/10"),
		obs("office", 30*time.Second, A, "10.0.0.80/1"), obs("vpn", 30*time.Second, A, "10.0.0.80/1"),
		// A single TTL of 1 after expiry could be a copy fetched 9 s earlier;
		// only a TTL held at 1 over time shows stale serving.
		obs("office", 35*time.Second, A, "10.0.0.80/1"), obs("vpn", 35*time.Second, A, "10.0.0.80/1"),
	}
	if f := only(t, Run(seq, pol)); f.Class != ClassServingStale || !strings.Contains(f.Summary, "likely") {
		t.Fatalf("BIND-style stale-answer-ttl 1 not honoured: %s", f.Class)
	}
}

// Regression for the respdiff shortcoming seen in the tools lab: header
// flag differences (AA passed through by CoreDNS forward, RA from Unbound)
// must not mask or replace the data comparison.
func TestFlagDifferencesDoNotDecideTheClass(t *testing.T) {
	a := obs("office", 0, A, "10.10.0.30/30")
	a.Flags = []string{"qr", "aa", "rd"}
	b := obs("vpn", 0, A, "10.99.0.30/30")
	b.Flags = []string{"qr", "rd", "ra"}
	f := only(t, Run([]probe.Result{a, b}, nil))
	if f.Class != ClassUnexpected {
		t.Fatalf("got %s", f.Class)
	}
	c := obs("office", 0, A, "10.10.0.80/30")
	c.Flags = a.Flags
	d := obs("vpn", 0, A, "10.10.0.80/30")
	d.Flags = b.Flags
	f = only(t, Run([]probe.Result{c, d}, nil))
	if f.Class != ClassMatch {
		t.Fatalf("identical data with different flags must MATCH, got %s", f.Class)
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "Header flags differ") {
		t.Fatalf("flag difference should still be noted: %v", f.Interpretation)
	}
}
