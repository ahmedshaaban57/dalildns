package compare

import (
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func obsA(v string, t time.Time, ip string) probe.Result {
	return probe.Result{Schema: 1, ObservedAt: t, Vantage: v, Resolver: v + ":53", QName: "pool.corp.example.", QType: "A",
		Outcome: probe.OutcomeAnswer, RCode: "NOERROR", Answers: []probe.Record{{Name: "pool.corp.example.", Type: "A", TTL: 1, Data: ip}}}
}

func TestReturned(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want bool
	}{{nil, false}, {[]string{"x"}, false}, {[]string{"x", "y"}, false}, {[]string{"x", "y", "z"}, false},
		{[]string{"x", "y", "x"}, true}, {[]string{"x", "y", "z", "y"}, true}} {
		if got := returned(c.in); got != c.want {
			t.Errorf("returned(%v) = %v", c.in, got)
		}
	}
}

// One change (old answer, then new) is a cache expiry and must not be
// called flapping; going back to the old answer is.
func TestFlappingVsOneChange(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	var once, flap []probe.Result
	for i, ip := range []string{"10.99.0.95", "10.99.0.95", "10.10.0.95", "10.10.0.95", "10.10.0.95"} {
		at := t0.Add(time.Duration(i) * 3 * time.Second)
		once = append(once, obsA("fwd", at, ip), obsA("ref", at, "10.10.0.95"))
	}
	for i, ip := range []string{"10.99.0.95", "10.10.0.95", "10.99.0.95", "10.10.0.95", "10.99.0.95"} {
		at := t0.Add(time.Duration(i) * 3 * time.Second)
		flap = append(flap, obsA("fwd", at, ip), obsA("ref", at, "10.10.0.95"))
	}
	if f := Run(once, policy.Empty()).Findings[0]; f.Class == ClassIntermittent {
		t.Errorf("one change should not be intermittent: %s %v", f.Class, f.Interpretation)
	}
	f := Run(flap, policy.Empty()).Findings[0]
	if f.Class != ClassIntermittent || f.Temporal != nil {
		t.Errorf("flapping forwarder: %s temporal=%v", f.Class, f.Temporal)
	}
}
