package compare

import (
	"testing"
	"time"

	"dnsrel/internal/probe"
)

// Hard-test BUG-1: Unbound serve-expired handed out TTL 30 for a TTL-3 record
// 1.5 s after it expired, inside the 2 s tolerance. A TTL above anything the
// resolver gave out fresh cannot be a re-fetch, so this is stale serving.
func TestStaleTTLJustAfterExpiryInsideTolerance(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.80/3"), obs("vpn", 0, A, "10.0.0.80/3"),
		obs("office", time.Second, A, "10.0.0.80/2"), obs("vpn", time.Second, A, "10.0.0.80/2"),
		obs("office", 4500*time.Millisecond, A, "10.0.0.80/30"), obs("vpn", 4500*time.Millisecond, A, "10.0.0.80/30"),
	}
	if f := only(t, Run(seq, nil)); f.Class != ClassServingStale {
		t.Fatalf("got %s: %v %v", f.Class, f.Temporal, f.Interpretation)
	}
}

// A real re-fetch right at expiry (TTL back to the published 3) stays fresh.
func TestRefetchAtExpiryIsNotStale(t *testing.T) {
	seq := []probe.Result{
		obs("office", 0, A, "10.0.0.80/3"), obs("vpn", 0, A, "10.0.0.80/3"),
		obs("office", 3500*time.Millisecond, A, "10.0.0.80/3"), obs("vpn", 3500*time.Millisecond, A, "10.0.0.80/3"),
	}
	if f := only(t, Run(seq, nil)); f.Class == ClassServingStale {
		t.Fatalf("re-fetch read as stale: %v", f.Temporal)
	}
}

// Hard-test BUG-6 (Unbound, CI): the stale copy was last seen with TTL 0,
// exactly at its expiry, then the new data came back with a full TTL. That is
// the textbook stale-cache sequence, not a transient difference.
func TestStaleCacheLastSeenWithTTLZero(t *testing.T) {
	seq := []probe.Result{
		obs("stale", 0, A, "10.10.0.50/3"), obs("fresh", 0, A, "10.10.0.51/6"),
		obs("stale", 1600*time.Millisecond, A, "10.10.0.50/1"), obs("fresh", 1600*time.Millisecond, A, "10.10.0.51/4"),
		obs("stale", 3200*time.Millisecond, A, "10.10.0.50/0"), obs("fresh", 3200*time.Millisecond, A, "10.10.0.51/3"),
		obs("stale", 4800*time.Millisecond, A, "10.10.0.51/6"), obs("fresh", 4800*time.Millisecond, A, "10.10.0.51/1"),
		obs("stale", 5800*time.Millisecond, A, "10.10.0.51/5"), obs("fresh", 5800*time.Millisecond, A, "10.10.0.51/0"),
	}
	if f := only(t, Run(seq, nil)); f.Class != ClassStaleCache {
		t.Fatalf("got %s: %v", f.Class, f.Interpretation)
	}
}

// Laptop run, 21 Dec 2026: 8.8.8.8 returned example.com with TTL 300, 16, 16 in
// 22 seconds. The first copy had 278 seconds left, so nothing had expired: the
// asks reached different caches behind one address. It was reported as
// SERVING_STALE.
func TestSeveralCachesBehindOneAddressAreNotStale(t *testing.T) {
	for _, held := range []string{"16", "1", "30", "0"} {
		seq := []probe.Result{
			obs("google", 0, A, "104.20.23.154/300"), obs("router", 0, A, "104.20.23.154/269"),
			obs("google", 11*time.Second, A, "104.20.23.154/"+held), obs("router", 11*time.Second, A, "104.20.23.154/258"),
			obs("google", 22*time.Second, A, "104.20.23.154/"+held), obs("router", 22*time.Second, A, "104.20.23.154/247"),
		}
		if f := only(t, Run(seq, nil)); f.Class != ClassMatch {
			t.Errorf("TTL held at %s: got %s: %v", held, f.Class, f.Temporal)
		}
	}
}

// The same held TTL after the fresh copy ran out is still reported.
func TestHeldTTLAfterExpiryIsStillStale(t *testing.T) {
	seq := []probe.Result{
		obs("knot", 0, A, "10.0.0.80/5"), obs("other", 0, A, "10.0.0.80/300"),
		obs("knot", 10*time.Second, A, "10.0.0.80/1"), obs("other", 10*time.Second, A, "10.0.0.80/290"),
		obs("knot", 20*time.Second, A, "10.0.0.80/1"), obs("other", 20*time.Second, A, "10.0.0.80/280"),
	}
	if f := only(t, Run(seq, nil)); f.Class != ClassServingStale {
		t.Errorf("got %s: %v", f.Class, f.Temporal)
	}
}
