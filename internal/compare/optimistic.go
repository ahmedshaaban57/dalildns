package compare

import (
	"fmt"
	"strings"
	"time"

	"dnsrel/internal/probe"
)

// optimisticWithin is how soon after an expired answer a fresh one must
// follow for the expired one to count as optimistic caching.
const optimisticWithin = 10 * time.Second

// checkOptimistic tells optimistic caching apart from an outage (REA finding
// F18). Measured in the dnsrel resolvers lab with a healthy upstream and a
// 1 s TTL: AdGuard Home v0.107.80 (cache_optimistic) answered every expired
// entry with TTL 30 and Pi-hole FTL v6.9 (default dns.cache.optimizer) with
// TTL 0, then refreshed in the background, so dnsrel's quick re-ask a moment
// later got a fresh TTL 1. dnsrel called this SERVING_STALE and said the
// resolver "tried to refresh and could not", which was wrong: the upstream
// was fine and a changed record shows up on the next query.
//
// For each vantage the finding blames for serving stale, it looks at the
// main observations and the re-asks together. When the latest main answer
// with a stale TTL is followed within optimisticWithin by the same data with
// a TTL that is not a stale signature, the resolver did refresh: the finding
// becomes OPTIMISTIC_CACHE (INFO). Refreshes before an outage do not count
// (the reference lab's CoreDNS and Unbound refreshed until the upstream was
// stopped, then served stale: that stays SERVING_STALE). Without re-asks the two cannot be told apart and
// the finding stays SERVING_STALE.
func checkOptimistic(f *Finding, rc rechecks, stale ttlSet) bool {
	if f.Class != ClassServingStale {
		return false
	}
	re := rc[f.QName+"|"+f.QType]
	var notes, who []string
	for _, c := range f.Causes {
		var obs []probe.Result
		for _, o := range f.Evidence {
			if o.Vantage == c.Vantage && o.Mode == "" {
				obs = append(obs, o)
			}
		}
		for _, rs := range re[c.Vantage] {
			obs = append(obs, rs...)
		}
		sortByTime(obs)
		// The latest main (non-re-ask) answer with a stale TTL decides: an
		// outage that began after earlier refreshes must still count as one.
		last := -1
		for i, o := range obs {
			if t, ok := o.MinTTL(); ok && o.Mode == "" && o.Outcome == probe.OutcomeAnswer && stale[t] {
				last = i
			}
		}
		if last < 0 {
			continue
		}
		staleTTL, _ := obs[last].MinTTL()
		refreshed := false
		for _, n := range obs[last+1:] {
			if n.ObservedAt.Sub(obs[last].ObservedAt) > optimisticWithin {
				break
			}
			if nt, ok := n.MinTTL(); ok && n.Outcome == probe.OutcomeAnswer && !stale[nt] && answerKey(n) == answerKey(obs[last]) {
				refreshed = true
				break
			}
		}
		if !refreshed {
			continue
		}
		refreshes := 0 // earlier stale answers that were also refreshed, for the note
		for i, o := range obs {
			t, ok := o.MinTTL()
			if !ok || o.Outcome != probe.OutcomeAnswer || !stale[t] {
				continue
			}
			for _, n := range obs[i+1:] {
				if n.ObservedAt.Sub(o.ObservedAt) > optimisticWithin {
					break
				}
				if nt, ok := n.MinTTL(); ok && n.Outcome == probe.OutcomeAnswer && !stale[nt] && answerKey(n) == answerKey(o) {
					refreshes++
					break
				}
			}
		}
		who = append(who, c.Vantage)
		notes = append(notes, fmt.Sprintf("%s (%s) answered with the expired copy (TTL %d) and a fresh copy followed within %s %d time(s)",
			c.Vantage, obs[0].Resolver, staleTTL, optimisticWithin, refreshes))
	}
	if len(who) == 0 {
		return false
	}
	f.Class = ClassOptimisticCache
	f.Severity = severityOf(f.Class)
	f.Summary = fmt.Sprintf("Both locations return the same data; %s serves expired copies on purpose and refreshes them in the background (optimistic caching). The upstream is reachable.", strings.Join(who, " and "))
	kept := f.Interpretation[:0]
	for _, l := range f.Interpretation {
		if !strings.HasPrefix(l, "An answer served past its expiry") {
			kept = append(kept, l)
		}
	}
	f.Interpretation = append([]string{"Optimistic caching: " + strings.Join(notes, "; ") +
		". A resolver that cannot reach its upstream keeps the stale TTL; one that gets a fresh TTL a moment later has refreshed. Measured in the dnsrel resolvers lab with a healthy upstream: AdGuard Home v0.107.80 with cache_optimistic (TTL 30) and Pi-hole FTL v6.9 with its default dns.cache.optimizer (TTL 0) do exactly this.",
		"Effect: after a record changes, the first client to ask once the old copy has expired still gets the old answer; the next one gets the new answer."}, kept...)
	f.NextSteps = []string{"Nothing is broken. If changes must be seen on the very first query, turn optimistic caching off on " + strings.Join(who, " and ") +
		" (AdGuard Home: dns.cache_optimistic false; Pi-hole: dns.cache.optimizer 0)."}
	for i := range f.Causes {
		for _, v := range who {
			if f.Causes[i].Vantage == v {
				f.Causes[i].Issue = "serves expired answers while refreshing (optimistic caching)"
			}
		}
	}
	return true
}
