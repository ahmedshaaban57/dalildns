package compare

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"dnsrel/internal/probe"
)

// ClassIntermittent: re-asking right after a disagreement gave the
// difference some of the time but not every time. Typical causes are a
// resolver pool where one member has different data, or load-balanced
// answers. respdiff's diffsum drops such queries as "not 100% reproducible"
// (REA finding F12); here they stay visible.
const ClassIntermittent Class = "INTERMITTENT_DIFFERENCE"

// Disagree reports whether any two observations (one name, one round,
// different vantages) differ in outcome or data, or one has no usable
// answer. Order-only differences do not count.
func Disagree(rs []probe.Result) bool {
	for i := range rs {
		for j := i + 1; j < len(rs); j++ {
			if rs[i].Vantage == rs[j].Vantage {
				continue
			}
			switch comparePair(rs[i], rs[j]) {
			case PairDiffData, PairDiffOutcom, PairNoAnswer:
				return true
			}
		}
	}
	return false
}

// LooksExpired reports whether any observation is an answer with TTL 0, the
// stale-serving signature of dnsmasq, Pi-hole FTL and CoreDNS. Re-asking such
// a name a moment later shows whether the resolver refreshed it (optimistic
// caching, REA finding F18) or keeps serving the expired copy (an outage).
func LooksExpired(rs []probe.Result) bool {
	for _, r := range rs {
		if t, ok := r.MinTTL(); ok && t == 0 && r.Outcome == probe.OutcomeAnswer {
			return true
		}
	}
	return false
}

// rechecks indexes re-ask observations by name|type -> vantage -> round.
type rechecks map[string]map[string]map[int][]probe.Result

func (r rechecks) add(o probe.Result) {
	k := o.QName + "|" + o.QType
	if r[k] == nil {
		r[k] = map[string]map[int][]probe.Result{}
	}
	if r[k][o.Vantage] == nil {
		r[k][o.Vantage] = map[int][]probe.Result{}
	}
	r[k][o.Vantage][o.Round] = append(r[k][o.Vantage][o.Round], o)
}

// applyRechecks uses the re-asks taken after the finding's latest
// disagreeing round. Every re-ask pair that shows the same kind of
// difference counts as a reproduction:
//   - all reproduced: class kept, "reproduced N/N" noted;
//   - some reproduced: INTERMITTENT_DIFFERENCE, with the answers seen;
//   - none reproduced: RESOLVED_TRANSIENT_DIFFERENCE (a one-off).
//
// Silence is not a different answer. When the only trouble was a missing reply
// and every reply that came agrees, the class is MATCH (no re-ask was lost) or
// stays INCONCLUSIVE, but LOW (some were).
//
// It returns true when the class changed.
func applyRechecks(f *Finding, rc rechecks, window time.Duration) bool {
	switch f.Class {
	case ClassUnexpected, ClassPolicyViolation, ClassOutcome, ClassInconclusive:
	default:
		return false
	}
	byV := rc[f.QName+"|"+f.QType]
	if byV == nil {
		return false
	}
	a, b, ra, rb, when, ok := rechecksByRound(f, byV)
	if !ok {
		a, b, ra, rb, when, ok = rechecksByTime(f, byV, window)
	}
	if !ok {
		return false
	}
	want := comparePair(a, b)
	n, k := 0, 0
	onlySilence := want == PairNoAnswer && silentPair(a, b)
	for _, p := range f.Pairs {
		onlySilence = onlySilence && p.Kind != PairDiffData && p.Kind != PairDiffOutcom
	}
	seen := map[string]map[string]int{}
	note := func(o probe.Result) {
		if seen[o.Vantage] == nil {
			seen[o.Vantage] = map[string]int{}
		}
		seen[o.Vantage][outcomeText(o)]++
	}
	note(a)
	note(b)
	for i, x := range ra {
		y, ok := rb[i]
		if !ok || want != PairNoAnswer && (!usable(x) || !usable(y)) {
			continue // a lost re-ask does not show that the difference went away
		}
		n++
		note(x)
		note(y)
		kind := comparePair(x, y)
		if kind == want {
			k++
		}
		onlySilence = onlySilence && (kind == PairSame || kind == PairOrderOnly || kind == PairNoAnswer && silentPair(x, y))
	}
	if n == 0 {
		return false
	}
	var parts []string
	for _, v := range []string{f.VantageA, f.VantageB} {
		var vs []string
		for ans, c := range seen[v] {
			vs = append(vs, fmt.Sprintf("%s ×%d", ans, c))
		}
		sort.Strings(vs)
		parts = append(parts, fmt.Sprintf("%s: %s", v, strings.Join(vs, "; ")))
	}
	answers := strings.Join(parts, " | ")
	line := fmt.Sprintf("Re-asked %d times right after the %s disagreement: the difference was reproduced %d/%d. Answers seen (first query + re-asks): %s.", n, when, k, n, answers)
	f.Interpretation = append(f.Interpretation, line)
	switch {
	case k == n:
		return false
	case onlySilence && k == 0:
		f.Class = ClassMatch
		f.Severity = severityOf(f.Class)
		f.Summary = fmt.Sprintf("Both locations gave the same answer. One question got no reply, but all %d immediate re-asks were answered, so that packet was lost.", n)
		f.Interpretation, f.NextSteps, f.Causes = []string{line}, nil, nil
	case onlySilence:
		f.Severity = SevLow
		f.Summary = fmt.Sprintf("Not every question got a reply: %d of %d immediate re-asks went unanswered as well. Every reply that came is the same.", k, n)
		f.Interpretation = []string{line, "Lost packets (weak Wi-Fi, a busy line) or a server that is too busy look like this. It says nothing against the answers."}
		return false
	case k > 0:
		f.Class = ClassIntermittent
		f.Severity = severityOf(f.Class)
		f.Summary = fmt.Sprintf("Intermittent: the difference came back in %d of %d immediate re-asks. Some queries get the other answer, so some clients fail some of the time.", k, n)
		f.NextSteps = append(f.NextSteps,
			"Look for a resolver pool or anycast group behind this address where members disagree; probe each member directly with dnsrel probe.",
			"Do not treat this as noise: a tool that keeps only fully reproducible differences (respdiff diffsum's default) hides it.")
	default:
		f.Class = ClassTransient
		f.Severity = severityOf(f.Class)
		f.Summary = fmt.Sprintf("Not reproduced: none of %d immediate re-asks showed the difference, so the %s result looks like a one-off.", n, when)
		f.NextSteps = append(f.NextSteps, "Keep watching; if it recurs in later rounds it will be reported again.")
	}
	return true
}

// fillLost judges a finding again from its re-asks when the question they
// followed was only lost, and most of them show a real difference. Without it
// "the difference" to look for in the re-asks would be the silence, and two
// servers that disagree every time would be told as "agreed after all".
func (c *context) fillLost(f *Finding, rc rechecks) bool {
	byV := rc[f.QName+"|"+f.QType]
	if byV == nil {
		return false
	}
	a, b, ra, rb, _, ok := rechecksByRound(f, byV)
	if !ok {
		a, b, ra, rb, _, ok = rechecksByTime(f, byV, c.window)
	}
	if !ok || comparePair(a, b) != PairNoAnswer || !silentPair(a, b) {
		return false
	}
	var as, bs []probe.Result
	differ := 0
	for i := 1; i <= len(ra)+len(rb); i++ {
		x, okX := ra[i]
		y, okY := rb[i]
		if !okX || !okY || !usable(x) || !usable(y) {
			continue
		}
		if k := comparePair(x, y); k != PairSame && k != PairOrderOnly {
			differ++
		}
		x.Mode, y.Mode = "", "" // stand in for the lost question
		x.Round, y.Round = -i, -i
		as, bs = append(as, x), append(bs, y)
	}
	if 2*differ <= len(as) {
		return false
	}
	g, ok := c.compare(f.QName, f.QType, f.VantageA, f.VantageB, as, bs)
	if !ok {
		return false
	}
	g.Evidence = f.Evidence
	g.Interpretation = append(g.Interpretation, fmt.Sprintf("Recheck: one question got no reply, so the re-asks were compared instead; %d of %d of them show this difference.", differ, len(as)))
	*f = g
	return true
}

// silentPair reports whether each side that gave no usable answer was silent,
// as opposed to replying with an error.
func silentPair(a, b probe.Result) bool {
	return (usable(a) || a.Outcome == probe.OutcomeTimeout) && (usable(b) || b.Outcome == probe.OutcomeTimeout)
}

func byRecheck(rs []probe.Result) map[int]probe.Result {
	out := map[int]probe.Result{}
	for _, r := range rs {
		out[r.Recheck] = r
	}
	return out
}

// rechecksByRound finds the latest round in which the two vantages disagreed
// and both re-asked (local probers, which number their rounds).
func rechecksByRound(f *Finding, byV map[string]map[int][]probe.Result) (a, b probe.Result, ra, rb map[int]probe.Result, when string, ok bool) {
	round := -1
	for _, o := range f.Evidence {
		if o.Vantage != f.VantageA || o.Round <= 0 || len(byV[f.VantageA][o.Round]) == 0 || len(byV[f.VantageB][o.Round]) == 0 {
			continue
		}
		for _, p := range f.Evidence {
			if p.Vantage == f.VantageB && p.Round == o.Round {
				if k := comparePair(o, p); k != PairSame && k != PairOrderOnly && o.Round >= round {
					a, b, round = o, p, o.Round
				}
			}
		}
	}
	if round < 0 {
		return a, b, nil, nil, "", false
	}
	return a, b, byRecheck(byV[f.VantageA][round]), byRecheck(byV[f.VantageB][round]), fmt.Sprintf("round-%d", round), true
}

// rechecksByTime handles vantages that do not share round numbers: remote
// agents (dnsrel agent) re-ask on their own when the collector names a
// disagreeing name, and the collector re-asks its local vantages at the same
// time. For the latest disagreeing pair taken within window of each other,
// each side's re-asks are the first series taken within window after its own
// observation.
func rechecksByTime(f *Finding, byV map[string]map[int][]probe.Result, window time.Duration) (a, b probe.Result, ra, rb map[int]probe.Result, when string, ok bool) {
	if window <= 0 {
		window = time.Minute
	}
	after := func(v string, t time.Time) map[int]probe.Result {
		out := map[int]probe.Result{}
		for _, rs := range byV[v] {
			for _, r := range rs {
				d := r.ObservedAt.Sub(t)
				if d <= 0 || d > window {
					continue
				}
				if cur, seen := out[r.Recheck]; !seen || r.ObservedAt.Before(cur.ObservedAt) {
					out[r.Recheck] = r
				}
			}
		}
		return out
	}
	var at time.Time
	for _, o := range f.Evidence {
		if o.Vantage != f.VantageA {
			continue
		}
		for _, p := range f.Evidence {
			if p.Vantage != f.VantageB || (o.Round > 0 && p.Round > 0 && o.Round == p.Round) {
				continue
			}
			d := o.ObservedAt.Sub(p.ObservedAt)
			if d < 0 {
				d = -d
			}
			if d > window {
				continue
			}
			if k := comparePair(o, p); k == PairSame || k == PairOrderOnly || o.ObservedAt.Before(at) {
				continue
			}
			x, y := after(f.VantageA, o.ObservedAt), after(f.VantageB, p.ObservedAt)
			if len(x) == 0 || len(y) == 0 {
				continue
			}
			a, b, ra, rb, at, ok = o, p, x, y, o.ObservedAt, true
		}
	}
	if !ok {
		return
	}
	return a, b, ra, rb, at.UTC().Format("15:04:05") + " UTC", true
}
