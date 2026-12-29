package compare

import (
	"fmt"
	"sort"
	"strings"

	"dnsrel/internal/probe"
)

// The missing-name check (nxprobe observations). A resolver is asked for a
// random name that cannot exist; the right answer is NXDOMAIN (or NODATA).
// An address means the resolver rewrites missing names; silence means it
// handles real names but swallows the rest. Both are properties of one
// vantage, so the findings have no second vantage.
const (
	// ClassNXRewriting: the resolver answered a name that does not exist
	// with an address.
	ClassNXRewriting Class = "NXDOMAIN_REWRITING"
	// ClassMissingNoAnswer: the resolver answers real names but mostly does
	// not answer names that do not exist.
	ClassMissingNoAnswer Class = "MISSING_NAME_NO_ANSWER"
)

// missingNames analyses the nxprobe observations per vantage. normal holds
// each vantage's ordinary observations. A vantage that answered none of them is
// not judged, because its resolver is simply unreachable, unless it did say "not
// found" after a longer wait: then it works, and is only slow with missing names.
func missingNames(nx []probe.Result, normal map[string][]probe.Result) (fs []Finding, status map[string]string) {
	status = map[string]string{}
	byV := map[string][]probe.Result{}
	for _, o := range nx {
		byV[o.Vantage] = append(byV[o.Vantage], o)
	}
	for _, v := range sortedKeys(byV) {
		rs := byV[v]
		sortByTime(rs)
		var rewritten, failed, correct, refused []probe.Result
		for _, o := range rs {
			switch {
			case o.Outcome == probe.OutcomeAnswer && len(probe.Addresses(o.Answers)) > 0:
				rewritten = append(rewritten, o)
			case slowNotFound(o) > 0:
				failed = append(failed, o)
			case o.Outcome == probe.OutcomeNXDomain || o.Outcome == probe.OutcomeNoData:
				correct = append(correct, o)
			case o.Outcome == probe.OutcomeRefused:
				refused = append(refused, o)
			default: // timeout, SERVFAIL, error, or an answer with no address
				failed = append(failed, o)
			}
		}
		judged := len(rewritten) + len(failed) + len(correct)
		answeredNormal := 0
		for _, o := range normal[v] {
			if usable(o) {
				answeredNormal++
			}
		}
		last := rs[len(rs)-1]
		name := missingDisplayName(last.QName)
		switch {
		case len(rewritten) > 0:
			o := rewritten[len(rewritten)-1]
			addr := probe.Addresses(o.Answers)[0]
			status[v] = fmt.Sprintf("REWRITES missing names (%d of %d tests returned an address)", len(rewritten), judged)
			f := missingFinding(v, name, ClassNXRewriting, rs)
			f.Summary = fmt.Sprintf("%s returned %s for a name that does not exist. It rewrites missing names (often to an ads or search page). Programs that expect 'not found' get a real address instead.", v, addr)
			f.Interpretation = []string{
				fmt.Sprintf("%s asked %s for %s, a random name that cannot exist. A correct resolver answers NXDOMAIN; this one answered %s at %s (%d of %d tests).", v, o.Resolver, strings.TrimSuffix(o.QName, "."), addr, fmtTime(o.ObservedAt), len(rewritten), judged),
				"Typos, expired domains and blocked names then 'work' and lead to someone else's page; software that relies on NXDOMAIN (mail servers, search-domain lookups, captive-portal and malware checks) misbehaves.",
			}
			f.NextSteps = []string{
				"Switch to a DNS server that does not rewrite, or turn off \"DNS assist\", \"error redirect\" or \"search help\" at the provider or router.",
				"Test by hand: ask the same server for a made-up name; it must say NXDOMAIN.",
			}
			f.Causes = []Cause{{Vantage: v, Issue: "rewrites names that do not exist"}}
			fs = append(fs, f)
		case len(failed) > 0 && 2*len(failed) > judged && (answeredNormal > 0 || slowestLate(failed) > 0):
			if slowestLate(failed) == 0 { // an ordinary missing name may prove what the tests could not
				if late := saidNotFoundLate(normal[v]); slowestLate(append(late, failed...)) > 0 {
					rs, failed, judged = append(rs, late...), append(failed, late...), judged+len(late)
				}
			}
			f := missingFinding(v, name, ClassMissingNoAnswer, rs)
			silent, replied := splitFailures(failed)
			how, impact, meaning, issue := missingWords(silent, replied)
			why, label := "no usable reply", "NO ANSWER"
			if silent == 0 {
				label = "ERROR REPLY"
				why = "it replied, but not with NXDOMAIN"
			}
			for _, o := range failed {
				if o.Outcome == probe.OutcomeTimeout && noReplyText(o) != "" {
					why = noReplyText(o)
				}
			}
			ms := slowestLate(failed)
			if ms > 0 {
				label = "SLOW"
				how = fmt.Sprintf("needs about %.1f seconds to say that a name does not exist", ms/1000)
				impact = "Apps usually give up before that, so a mistyped or blocked name feels like a hang."
				meaning = "With a longer wait the resolver did answer 'not found', so it is slow with missing names, not silent."
				issue = "is very slow for names that do not exist"
			}
			status[v] = fmt.Sprintf("%s for missing names (%d of %d tests failed)", label, len(failed), judged)
			f.Summary = fmt.Sprintf("%s answers real names but %s (%s; %d of %d tests failed: %s). %s", v, how, why, len(failed), judged, failureBreakdown(failed), impact)
			if ms > 0 {
				status[v] = fmt.Sprintf("%s for missing names (%d of %d tests needed a longer wait)", label, lateCount(failed), judged)
				f.Summary = fmt.Sprintf("%s answers real names but %s. In %d of %d tests the answer came only after a longer wait than usual. %s", v, how, lateCount(failed), judged, impact)
			}
			reach := fmt.Sprintf("%s's resolver answered %d of its %d ordinary queries, so it is reachable and working for names that exist.", v, answeredNormal, len(normal[v]))
			if answeredNormal == 0 {
				f.Summary = fmt.Sprintf("%s %s. In %d of %d tests the answer came only after a longer wait than usual. %s", v, how, lateCount(failed), judged, impact)
				reach = fmt.Sprintf("%s's resolver answered none of its %d ordinary queries in time. That is expected when those names do not exist for it either.", v, len(normal[v]))
			}
			f.Interpretation = []string{reach, meaning}
			f.NextSteps = []string{
				"Ask the resolver for a made-up name with dig and look for NXDOMAIN; try the router's upstream DNS directly to see whether the fault is the router or the upstream.",
				"Update the router firmware or point clients at a different DNS server.",
			}
			if ms > 0 {
				f.NextSteps[0] = "Time a made-up name with dig and a wait of 10 seconds; ask the router's upstream DNS directly to see whether the delay comes from the router or the upstream."
			}
			f.Causes = []Cause{{Vantage: v, Issue: issue}}
			fs = append(fs, f)
		case len(failed) > 0 && answeredNormal == 0:
			status[v] = fmt.Sprintf("not judged (%d of %d tests failed, but this resolver answered no ordinary query either)", len(failed), judged)
		case len(failed) > 0:
			status[v] = fmt.Sprintf("OK (%d of %d tests got NXDOMAIN/NODATA; %d failed, not more than half)", len(correct), judged, len(failed))
		case judged == 0 && len(refused) > 0:
			status[v] = fmt.Sprintf("not judged (REFUSED, %d tests; the server does not serve the test zone)", len(refused))
		default:
			status[v] = fmt.Sprintf("OK (%d of %d tests got NXDOMAIN/NODATA)", len(correct), judged)
		}
	}
	return fs, status
}

// splitFailures counts missing-name tests that got no reply at all and tests
// that got a reply which is not a usable answer (SERVFAIL, an error, ...).
func splitFailures(failed []probe.Result) (silent, replied int) {
	for _, o := range failed {
		if o.Outcome == probe.OutcomeTimeout || slowNotFound(o) > 0 {
			silent++
		} else {
			replied++
		}
	}
	return
}

// slowNotFound is how long, in ms, a server took to say that a made-up name does
// not exist when that was longer than one try waits; 0 when it was in time or
// never did. Many forwarders (dnsmasq, AdGuard Home, Unbound) answer the repeated
// question together with the first one, so the answer arrives during a later try.
func slowNotFound(o probe.Result) float64 {
	if o.LateMS > 0 {
		return o.LateMS
	}
	if o.Outcome != probe.OutcomeNXDomain && o.Outcome != probe.OutcomeNoData || o.Tries < 2 || o.EDNSFallback {
		return 0
	}
	// A quick reply to the later try means that the first packet was lost.
	if o.LatencyMS-float64((o.Tries-1)*o.TimeoutMS) < 500 {
		return 0
	}
	return o.LatencyMS
}

// slowestLate is the longest slowNotFound of the failed tests. One late "not
// found" proves that the server does answer, so tests without any reply were
// lost questions. It is 0 without a late reply, or when an error came back.
func slowestLate(failed []probe.Result) (ms float64) {
	for _, o := range failed {
		late := slowNotFound(o)
		if late == 0 && o.Outcome != probe.OutcomeTimeout {
			return 0
		}
		ms = max(ms, late)
	}
	return ms
}

func lateCount(rs []probe.Result) (n int) {
	for _, o := range rs {
		if slowNotFound(o) > 0 {
			n++
		}
	}
	return n
}

// MissingNameDelay is slowestLate for a MISSING_NAME_NO_ANSWER finding.
func MissingNameDelay(f Finding) float64 { return slowestLate(failedMissing(f)) }

// saidNotFoundLate returns the ordinary observations that show a server saying
// "not found" only after a long wait.
func saidNotFoundLate(normal []probe.Result) (out []probe.Result) {
	for _, o := range normal {
		if o.LateMS > 0 && (o.LateOutcome == probe.OutcomeNXDomain || o.LateOutcome == probe.OutcomeNoData) {
			out = append(out, o)
		}
	}
	return out
}

// MissingNameFailures is splitFailures for a MISSING_NAME_NO_ANSWER finding.
func MissingNameFailures(f Finding) (silent, replied int) {
	return splitFailures(failedMissing(f))
}

func failedMissing(f Finding) (failed []probe.Result) {
	for _, o := range f.Evidence {
		if (!usable(o) || slowNotFound(o) > 0) && o.Outcome != probe.OutcomeRefused {
			failed = append(failed, o)
		}
	}
	return failed
}

// missingWords describes the failure: only silence makes apps wait for the
// timeout; an error reply comes back at once but hides that the name does
// not exist (Tailscale's 100.100.100.100 sent SERVFAIL within 3 ms).
func missingWords(silent, replied int) (how, impact, meaning, issue string) {
	switch {
	case replied == 0:
		return "does not answer names that don't exist",
			"Apps wait for the full timeout before they give up on a mistyped or blocked name.",
			"A timeout here is not 'name does not exist': the resolver (often a home or office router) fails to pass the negative answer along, so every lookup of a missing name stalls.",
			"does not answer names that do not exist"
	case silent == 0:
		return "replies with an error for names that don't exist",
			"Apps do not have to wait for a timeout, but they see a DNS failure instead of 'not found' for a mistyped or blocked name, and may try again or ask another server.",
			"An error reply such as SERVFAIL here is not 'name does not exist': the resolver fails to look the name up or to pass the negative answer along.",
			"replies with an error for names that do not exist"
	}
	return "does not properly answer names that don't exist",
		"Apps wait for the full timeout when no reply comes, and see a DNS failure instead of 'not found' when an error comes back.",
		"A timeout or an error reply such as SERVFAIL here is not 'name does not exist': the resolver fails to look the name up or to pass the negative answer along.",
		"does not properly answer names that do not exist"
}

func missingFinding(v, name string, c Class, evidence []probe.Result) Finding {
	return Finding{
		QName: name, QType: "A", VantageA: v, Class: c, Severity: severityOf(c),
		Evidence: append([]probe.Result{}, evidence...), Pairs: []PairView{},
	}
}

// missingDisplayName turns the random per-round name into one stable label,
// dnsrel-nx-*.zone., so a finding keeps the same identity (history, alerts,
// metrics) from round to round; the evidence lists the real names.
func missingDisplayName(qname string) string {
	_, zone, _ := strings.Cut(qname, ".")
	return probe.NXPrefix + "*." + zone
}

func failureBreakdown(rs []probe.Result) string {
	n := map[string]int{}
	for _, o := range rs {
		switch {
		case slowNotFound(o) > 0:
			n["'not found' after a long wait"]++
		case o.Outcome == probe.OutcomeTimeout:
			n["no reply"]++
		case o.Outcome == probe.OutcomeServFail:
			n["SERVFAIL"]++
		default:
			n[string(o.Outcome)]++
		}
	}
	var parts []string
	for k, c := range n {
		parts = append(parts, fmt.Sprintf("%s x%d", k, c))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// VantagesText is "a vs b" for a pairwise finding and just "a" for one about
// a single vantage (VantageB empty).
func VantagesText(a, b string) string {
	if b == "" {
		return a
	}
	return a + " vs " + b
}

// Vantages is the finding's location(s) for display.
func (f Finding) Vantages() string { return VantagesText(f.VantageA, f.VantageB) }
