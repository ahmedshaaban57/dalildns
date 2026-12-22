package compare

import (
	"fmt"
	"strings"

	"dnsrel/internal/probe"
)

// checkFlapping looks for a vantage whose own answer goes back and forth
// (X, then Y, then X again) within the window (REA finding F15). That is
// what a forwarder does when its upstreams disagree: Blocky 0.38.0
// (parallel_best, the default) answered pool.corp.example from either
// upstream, query by query. (dnsmasq 2.91 stayed on one upstream for the
// whole lab run, so behind it the same fault looks like a steady
// difference.) A cache that expired explains one change, not
// a return to the old answer, so RESOLVED_STALE_CACHE_LIKELY and
// RESOLVED_TRANSIENT_DIFFERENCE are wrong there; the finding becomes
// INTERMITTENT_DIFFERENCE. A more specific class (policy violation, CNAME
// order risk, outcome difference) is kept, with a note.
func checkFlapping(f *Finding) bool {
	type seq struct {
		sets     []string // distinct answer sets in order of change
		switches int
		resolver string
	}
	byV := map[string]*seq{}
	for _, o := range f.Evidence { // oldest first
		if o.Mode != "" || !usable(o) {
			continue
		}
		s := byV[o.Vantage]
		if s == nil {
			s = &seq{resolver: o.Resolver}
			byV[o.Vantage] = s
		}
		key := string(o.Outcome) + " " + strings.Join(probe.EffectiveAnswers(o), ", ")
		if n := len(s.sets); n == 0 || s.sets[n-1] != key {
			if n > 0 {
				s.switches++
			}
			s.sets = append(s.sets, key)
		}
	}
	var who, notes []string
	for _, v := range []string{f.VantageA, f.VantageB} {
		s := byV[v]
		if s == nil || !returned(s.sets) {
			continue
		}
		distinct := map[string]bool{}
		for _, k := range s.sets {
			distinct[k] = true
		}
		who = append(who, v)
		notes = append(notes, fmt.Sprintf("%s (%s) changed its answer %d times in the window and went back to an earlier answer (%d different answers)",
			v, s.resolver, s.switches, len(distinct)))
	}
	if len(who) == 0 {
		return false
	}
	f.Interpretation = append(f.Interpretation, "Flapping: "+strings.Join(notes, "; ")+
		". A cache that expired explains one change, not a return to the old answer. Measured in the dnsrel labs: a forwarder whose upstreams disagree does exactly this (Blocky 0.38.0 parallel_best and AdGuard Home v0.107.80 load_balance, their defaults, switched most; BIND 9.18 and Knot Resolver 5.7.2 switched now and then; dnsmasq 2.91, Pi-hole FTL v6.9 and systemd-resolved 255 stayed on one upstream).")
	for _, v := range who {
		f.Causes = append(f.Causes, Cause{Vantage: v, Issue: "switches between answers (its upstreams disagree)"})
	}
	f.NextSteps = append(f.NextSteps, fmt.Sprintf("List the upstream servers that %s forwards to and probe each directly with dnsrel probe; remove or fix the one that gives the other answer.", strings.Join(who, " and ")))
	switch f.Class {
	case ClassStaleCache, ClassTransient, ClassUnexpected, ClassInconclusive:
		f.Class = ClassIntermittent
		f.Severity = severityOf(f.Class)
		f.Summary = fmt.Sprintf("Intermittent: %s keeps switching between answers for this name, so clients there get one answer or the other from query to query.", strings.Join(who, " and "))
		f.Temporal = nil // TTL timelines assume one stored copy; they mislead here
		kept := f.Interpretation[:0]
		for _, l := range f.Interpretation {
			if !strings.Contains(l, "observed fresh") && !strings.Contains(l, "countdown predicts") {
				kept = append(kept, l)
			}
		}
		f.Interpretation = kept
		return true
	}
	return false
}

// returned reports whether a sequence of answer keys comes back to one it
// had left (X, Y, X).
func returned(keys []string) bool {
	seen := map[string]bool{}
	for i, k := range keys {
		if seen[k] {
			return true
		}
		if i > 0 {
			seen[keys[i-1]] = true
		}
	}
	return false
}
