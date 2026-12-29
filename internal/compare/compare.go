// Package compare turns probe observations into findings: for each queried
// name it lines up observations from different vantage points, normalises
// them, checks them against policy, and looks at how they change over time.
package compare

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// Class is the verdict for one name/type between two vantage points.
type Class string

const (
	ClassUnexpected      Class = "UNEXPECTED_DIFFERENCE"
	ClassPolicyViolation Class = "SPLIT_HORIZON_POLICY_VIOLATION"
	ClassOutcome         Class = "OUTCOME_DIFFERENCE"
	ClassInconclusive    Class = "INCONCLUSIVE"
	ClassStaleCache      Class = "RESOLVED_STALE_CACHE_LIKELY"
	ClassTransient       Class = "RESOLVED_TRANSIENT_DIFFERENCE"
	ClassServingStale    Class = "SERVING_STALE"
	ClassOptimisticCache Class = "OPTIMISTIC_CACHE"
	ClassDeclared        Class = "DECLARED_SPLIT_HORIZON"
	ClassCDN             Class = "CDN_DIFFERENCE"
	// ClassBlocked: one server answers with a dead-end address (0.0.0.0) where
	// the other gives a public one, as ad blockers and filters do.
	ClassBlocked   Class = "BLOCKED_NAME"
	ClassOrderOnly Class = "ORDER_ONLY"
	ClassMatch     Class = "MATCH"
)

// Severity orders findings in the report.
type Severity int

const (
	SevOK Severity = iota
	SevInfo
	SevLow
	SevMedium
	SevHigh
)

func (s Severity) String() string {
	return [...]string{"OK", "INFO", "LOW", "MEDIUM", "HIGH"}[s]
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func severityOf(c Class) Severity {
	switch c {
	case ClassUnexpected, ClassPolicyViolation, ClassCNAMEOrderRisk, ClassNXRewriting, ClassDNSSECFailure:
		return SevHigh
	case ClassOutcome, ClassInconclusive, ClassIntermittent, ClassMissingNoAnswer:
		return SevMedium
	case ClassStaleCache, ClassTransient, ClassServingStale, ClassEDNSDropped, ClassBlocked:
		return SevLow
	case ClassOrderOnly, ClassOptimisticCache:
		return SevInfo
	}
	return SevOK
}

// PairKind is the comparison of two single observations.
type PairKind string

const (
	PairSame       PairKind = "same"
	PairOrderOnly  PairKind = "order-only"
	PairDiffData   PairKind = "different-data"
	PairDiffOutcom PairKind = "different-outcome"
	PairNoAnswer   PairKind = "no-usable-response"
)

// Pair is one observation from each of two vantages, taken close together.
type Pair struct {
	A, B probe.Result
	Kind PairKind
}

// Finding is the result for one name/type between two vantages.
type Finding struct {
	QName    string   `json:"qname"`
	QType    string   `json:"qtype"`
	VantageA string   `json:"vantage_a"`
	VantageB string   `json:"vantage_b"`
	Class    Class    `json:"class"`
	Severity Severity `json:"severity"`
	Summary  string   `json:"summary"`
	// Interpretation explains what the evidence does and does not show.
	Interpretation []string `json:"interpretation"`
	NextSteps      []string `json:"next_steps,omitempty"`
	// Temporal holds per-vantage observations of how answers and TTLs
	// changed between observations.
	Temporal []string `json:"temporal,omitempty"`
	// Evidence is every observation the finding is based on, oldest first.
	Evidence []probe.Result `json:"evidence"`
	Pairs    []PairView     `json:"pairs"`
	Policy   *PolicyView    `json:"policy,omitempty"`
	// Causes names the vantage(s) whose own behaviour explains the finding
	// (for example the one that sends the CNAME last), so a report with many
	// vantages can group pairwise findings by location.
	Causes []Cause `json:"causes,omitempty"`
	// NotTheSite names the vantages whose address showed another site's
	// certificate (Options.Sites).
	NotTheSite []string `json:"not_the_site,omitempty"`
	// Unconfirmed is set when servers gave different public addresses and
	// Options.Sites holds no proof for or against any address of the name, or
	// the address of one of the two did not reply in time to be checked.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
	// LateMS is set on an INCONCLUSIVE finding when the side without an answer
	// did reply after a longer wait, and says the same as the other side about
	// whether the name exists: it is slow with this name, not silent.
	LateMS float64 `json:"late_ms,omitempty"`
	// Inside is the vantage that gave the inside address of an INTERNAL_NAME.
	Inside string `json:"inside,omitempty"`
	// runsApart is set when the pairs come from separate runs: the longest
	// time between the two observations of a pair.
	runsApart time.Duration
}

// Cause is one vantage's own behaviour behind a finding.
type Cause struct {
	Vantage string `json:"vantage"`
	Issue   string `json:"issue"`
}

// LocationIssue groups the pairwise findings that one vantage's own
// behaviour explains (REA finding F17: with six vantages, two misbehaving
// servers produced twelve pairwise CNAME findings).
type LocationIssue struct {
	Vantage  string   `json:"vantage"`
	Issue    string   `json:"issue"`
	Severity Severity `json:"severity"`
	Names    []string `json:"names"`
	Findings []int    `json:"findings"` // 1-based positions in Report.Findings
}

// PairView is the serialisable form of a Pair.
type PairView struct {
	ATime time.Time `json:"a_observed_at"`
	BTime time.Time `json:"b_observed_at"`
	Kind  PairKind  `json:"kind"`
}

// PolicyView records which declaration applied.
type PolicyView struct {
	Reason   string              `json:"reason"`
	Owner    string              `json:"owner,omitempty"`
	Expected map[string][]string `json:"expected"`
}

// Report is the complete comparison.
type Report struct {
	GeneratedFrom []string `json:"generated_from,omitempty"`
	// Intro is plain-English context the caller puts at the top of the
	// report, e.g. that the demo's resolvers are simulated.
	Intro        []string      `json:"intro,omitempty"`
	Observations int           `json:"observations"`
	Vantages     []VantageInfo `json:"vantages"`
	From         time.Time     `json:"from"`
	To           time.Time     `json:"to"`
	Findings     []Finding     `json:"findings"`
	Warnings     []string      `json:"warnings,omitempty"`
	// NotCompared lists names that could not be compared between two
	// vantages. A report with entries here must never read as "all good".
	NotCompared []NotCompared `json:"not_compared,omitempty"`
	// RunsApartSeconds is the longest time between two observations that were
	// compared although they come from runs taken one after the other
	// (Options.SeparateRuns); 0 when everything was compared side by side.
	RunsApartSeconds float64       `json:"runs_apart_seconds,omitempty"`
	Counts           map[Class]int `json:"counts"`
	Zones            []ZoneView    `json:"zones,omitempty"`
	Snoop            []SnoopView   `json:"snoop,omitempty"`
	// ByLocation lists, per vantage, the issues its own behaviour causes,
	// with the findings that show them.
	ByLocation []LocationIssue `json:"by_location,omitempty"`
}

// NotCompared is one name/type that was not compared. VantageB is empty when
// only VantageA was asked for it.
type NotCompared struct {
	QName    string `json:"qname"`
	QType    string `json:"qtype"`
	VantageA string `json:"vantage_a"`
	VantageB string `json:"vantage_b,omitempty"`
}

// Compared counts the findings that compare two vantages. Zero means the
// report says nothing about whether the locations agree.
func (r Report) Compared() int {
	n := 0
	for _, f := range r.Findings {
		if f.VantageB != "" {
			n++
		}
	}
	return n
}

// VantageInfo summarises one vantage's observations.
type VantageInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Resolvers   []string `json:"resolvers"`
	Count       int      `json:"observations"`
	Timeouts    int      `json:"timeouts"`
	// NoReply counts every query without a reply: the timeouts plus the ones
	// that failed at once, such as "connection refused".
	NoReply int `json:"no_reply"`
	// AnsweredLater counts replies to re-asks, to questions with a longer wait
	// and to the missing-name check. A server with any is not silent, whatever NoReply says.
	AnsweredLater int `json:"answered_later,omitempty"`
	// Latency of the queries this vantage's resolver answered (answer,
	// NODATA or NXDOMAIN); zero when none were answered.
	MedianMS float64 `json:"median_latency_ms,omitempty"`
	MaxMS    float64 `json:"max_latency_ms,omitempty"`
	// MissingName is the result of the missing-name check for this vantage
	// ("OK (3 of 3 tests got NXDOMAIN/NODATA)", ...); empty when it was off.
	MissingName string `json:"missing_name_check,omitempty"`
}

// Options changes how observations are lined up.
type Options struct {
	// SeparateRuns allows comparing runs taken one after the other, such as
	// VPN off and then VPN on: when two vantages have no observations of a
	// name within the pair window, their latest observations are compared
	// anyway, and the report says how far apart they were. It is for files a
	// person chose to compare; live monitoring must not compare a silent
	// agent's old answers with new ones.
	SeparateRuns bool
	// Sites holds the result of probe.CheckSite per canonical name and
	// address. Not nil means the check was made: public addresses that prove
	// they are the site are a normal difference, one that shows somebody
	// else's certificate is wrong, and an unproven one is MEDIUM, not HIGH.
	Sites map[string]map[string]probe.SiteCheck
	// Outside names the vantages whose server is known to be outside the
	// company or VPN network, such as public resolvers. Not empty turns on
	// INTERNAL_NAME.
	Outside map[string]bool
}

// Run compares all observations under the given policy.
func Run(obs []probe.Result, pol *policy.Policy) Report {
	return RunWith(obs, pol, Options{})
}

// RunWith is Run with options.
func RunWith(obs []probe.Result, pol *policy.Policy, opt Options) Report {
	if pol == nil {
		pol = policy.Empty()
	}
	rep := Report{Observations: len(obs), Counts: map[Class]int{}}
	if len(obs) == 0 {
		rep.Warnings = append(rep.Warnings, "no observations to compare")
		return rep
	}

	// Normalise names and group.
	byVantage := map[string][]probe.Result{}
	type qkey struct{ name, typ string }
	groups := map[qkey]map[string][]probe.Result{}
	var snoops, nxprobes []probe.Result
	rc := rechecks{}
	zones := map[string]map[string]zoneSerial{} // zone -> vantage -> latest serial
	for _, o := range obs {
		o.QName = probe.CanonicalName(o.QName)
		o.QType = strings.ToUpper(o.QType)
		if o.Mode == probe.ModeNXProbe {
			nxprobes = append(nxprobes, o)
			continue
		}
		noteSerial(zones, o)
		if o.Mode == probe.ModeSnoop {
			snoops = append(snoops, o)
			continue
		}
		if o.Mode == probe.ModeRecheck {
			rc.add(o)
			continue
		}
		if o.QType == "SOA" {
			continue // used as zone-version evidence, not compared as a name
		}
		byVantage[o.Vantage] = append(byVantage[o.Vantage], o)
		k := qkey{o.QName, o.QType}
		if groups[k] == nil {
			groups[k] = map[string][]probe.Result{}
		}
		groups[k][o.Vantage] = append(groups[k][o.Vantage], o)
		if rep.From.IsZero() || o.ObservedAt.Before(rep.From) {
			rep.From = o.ObservedAt
		}
		if o.ObservedAt.After(rep.To) {
			rep.To = o.ObservedAt
		}
	}

	vantages := sortedKeys(byVantage)
	nxFindings, nxStatus := missingNames(nxprobes, byVantage)
	slowMissing := map[string]bool{}
	for _, f := range nxFindings {
		slowMissing[f.VantageA] = MissingNameDelay(f) > 0
	}
	for _, v := range vantages {
		vi := VantageInfo{Name: v, Count: len(byVantage[v])}
		if d, ok := pol.Vantages[v]; ok {
			vi.Description = d.Description
		} else if len(pol.Vantages) > 0 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("vantage %q is not described in the policy", v))
		}
		rs := map[string]bool{}
		for _, o := range byVantage[v] {
			rs[o.Resolver] = true
			if o.Outcome == probe.OutcomeTimeout {
				vi.Timeouts++
			}
			if o.RCode == "" && (o.Outcome == probe.OutcomeTimeout || o.Outcome == probe.OutcomeError) {
				vi.NoReply++
			}
			if o.LateMS > 0 {
				vi.AnsweredLater++
			}
		}
		for _, byV := range rc {
			for _, again := range byV[v] {
				for _, o := range again {
					if o.RCode != "" {
						vi.AnsweredLater++
					}
				}
			}
		}
		for _, o := range nxprobes {
			if o.Vantage == v && o.RCode != "" {
				vi.AnsweredLater++
			}
		}
		vi.MedianMS, vi.MaxMS = usualLatency(byVantage[v], slowMissing[v])
		vi.Resolvers = sortedKeys(rs)
		rep.Vantages = append(rep.Vantages, vi)
	}
	if len(vantages) < 2 {
		rep.Warnings = append(rep.Warnings, "observations come from fewer than two vantage points; nothing to compare")
	}

	keys := make([]qkey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		return keys[i].typ < keys[j].typ
	})

	ctx := &context{pol: pol, byVantage: byVantage,
		tol:      time.Duration(pol.TTLToleranceSeconds) * time.Second,
		window:   time.Duration(pol.PairWindowSeconds) * time.Second,
		separate: opt.SeparateRuns,
		stale:    newTTLSet(pol.StaleReplyTTLs),
		sites:    opt.Sites,
		outside:  opt.Outside,
		rewrites: map[string]bool{}}
	for _, o := range nxprobes {
		if o.Outcome == probe.OutcomeAnswer {
			ctx.rewrites[o.Vantage] = true
		}
	}

	for _, k := range keys {
		g := groups[k]
		vs := sortedKeys(g)
		for i := 0; i < len(vs); i++ {
			for j := i + 1; j < len(vs); j++ {
				a, b := g[vs[i]], g[vs[j]]
				sortByTime(a)
				sortByTime(b)
				f, ok := ctx.compare(k.name, k.typ, vs[i], vs[j], a, b)
				if !ok {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf(
						"%s %s: no observations from %s and %s within %s of each other",
						k.name, k.typ, vs[i], vs[j], ctx.window))
					rep.NotCompared = append(rep.NotCompared, NotCompared{k.name, k.typ, vs[i], vs[j]})
					continue
				}
				if s := f.runsApart.Seconds(); s > rep.RunsApartSeconds {
					rep.RunsApartSeconds = s
				}
				rep.Findings = append(rep.Findings, f)
				rep.Counts[f.Class]++
			}
		}
		if len(vs) == 1 && len(vantages) > 1 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s %s was only observed from %s", k.name, k.typ, vs[0]))
			rep.NotCompared = append(rep.NotCompared, NotCompared{QName: k.name, QType: k.typ, VantageA: vs[0]})
		}
	}
	settleInternal(&rep)
	rep.Zones = zoneViews(zones)
	rep.Snoop = assessSnoop(snoops)
	for i := range rep.Vantages {
		rep.Vantages[i].MissingName = nxStatus[rep.Vantages[i].Name]
	}
	for i := range rep.Findings {
		before := rep.Findings[i].Class
		changed := false
		if rep.Findings[i].runsApart == 0 {
			// Re-asks of separate runs were not taken side by side, so they
			// cannot show whether the difference was reproduced.
			changed = ctx.fillLost(&rep.Findings[i], rc) || applyRechecks(&rep.Findings[i], rc, ctx.window)
		}
		if checkFlapping(&rep.Findings[i]) {
			changed = true
		}
		if checkCNAMEOrder(&rep.Findings[i]) {
			changed = true
		}
		if checkOptimistic(&rep.Findings[i], rc, ctx.stale) {
			changed = true
		}
		ctx.unconfirmed(&rep.Findings[i], rc)
		if changed && rep.Findings[i].Class != before {
			rep.Counts[before]--
			if rep.Counts[before] == 0 {
				delete(rep.Counts, before)
			}
			rep.Counts[rep.Findings[i].Class]++
		}
		annotate(&rep.Findings[i], zones, rep.Snoop)
	}
	var all []probe.Result
	for _, v := range vantages {
		all = append(all, byVantage[v]...)
	}
	all = append(all, nxprobes...)
	nxFindings = append(nxFindings, ednsDropped(all)...)
	for _, f := range nxFindings {
		rep.Findings = append(rep.Findings, f)
		rep.Counts[f.Class]++
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return rep.Findings[i].Severity > rep.Findings[j].Severity
	})
	rep.ByLocation = byLocation(rep.Findings)
	return rep
}

// byLocation groups findings by the vantage and issue named in their Causes.
func byLocation(fs []Finding) []LocationIssue {
	idx := map[string]int{}
	var out []LocationIssue
	for i, f := range fs {
		for _, c := range f.Causes {
			k := c.Vantage + "\x00" + c.Issue
			j, ok := idx[k]
			if !ok {
				j = len(out)
				idx[k] = j
				out = append(out, LocationIssue{Vantage: c.Vantage, Issue: c.Issue})
			}
			li := &out[j]
			if f.Severity > li.Severity {
				li.Severity = f.Severity
			}
			li.Findings = append(li.Findings, i+1)
			n := strings.TrimSuffix(f.QName, ".") + " " + f.QType
			if f.QName == "*" {
				n = "any name"
			}
			if !contains(li.Names, n) {
				li.Names = append(li.Names, n)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Vantage < out[j].Vantage
	})
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

type context struct {
	pol       *policy.Policy
	byVantage map[string][]probe.Result
	tol       time.Duration
	window    time.Duration
	separate  bool // Options.SeparateRuns
	stale     ttlSet
	sites     map[string]map[string]probe.SiteCheck
	outside   map[string]bool
	rewrites  map[string]bool // vantages that give missing names an address
}

// pairUp matches each observation in a with the closest observation in b,
// preferring the same round when rounds are recorded.
func pairUp(a, b []probe.Result, window time.Duration) []Pair {
	var out []Pair
	used := map[int]bool{}
	for _, x := range a {
		best, bestD := -1, time.Duration(1<<62)
		for j, y := range b {
			if used[j] {
				continue
			}
			if x.Round > 0 && y.Round > 0 && x.Round != y.Round {
				continue
			}
			d := x.ObservedAt.Sub(y.ObservedAt)
			if d < 0 {
				d = -d
			}
			if d <= window && d < bestD {
				best, bestD = j, d
			}
		}
		if best >= 0 {
			used[best] = true
			out = append(out, Pair{A: x, B: b[best], Kind: comparePair(x, b[best])})
		}
	}
	return out
}

// pairRuns lines up two runs taken one after the other: latest with latest,
// the one before with the one before, and so on. It also returns the longest
// time between the two observations of a pair. a and b are sorted by time.
func pairRuns(a, b []probe.Result) (out []Pair, apart time.Duration) {
	n := min(len(a), len(b))
	a, b = a[len(a)-n:], b[len(b)-n:]
	for i := range a {
		out = append(out, Pair{A: a[i], B: b[i], Kind: comparePair(a[i], b[i])})
		apart = max(apart, a[i].ObservedAt.Sub(b[i].ObservedAt).Abs())
	}
	return out, apart
}

func usable(o probe.Result) bool {
	switch o.Outcome {
	case probe.OutcomeAnswer, probe.OutcomeNoData, probe.OutcomeNXDomain:
		return true
	}
	return false
}

// sameRecords reports whether two observations hold the same records, CNAMEs
// included. sameAnswer is the weaker question whether clients get the same.
func sameRecords(a, b probe.Result) bool {
	return equal(probe.NormalizeAnswers(a.Answers), probe.NormalizeAnswers(b.Answers))
}

// dataOrder is the answer data without CNAMEs, in the order received.
func dataOrder(o probe.Result) []string {
	var out []string
	for _, r := range o.Answers {
		if !strings.EqualFold(r.Type, "CNAME") {
			out = append(out, probe.CanonicalData(r.Type, r.Data))
		}
	}
	return out
}

// aliasNote explains a pair that agrees although the CNAME records differ.
const aliasNote = "The two answers list different CNAME (alias) records but lead to the same result. Some routers leave the alias out when they answer from their cache. Programs connect to the same place, so this is not a difference."

// comparePair compares two single observations. TTLs are ignored, and so are
// CNAMEs that lead to the same data (EffectiveAnswers); answer order is
// normalised, but an order-only difference is still reported.
func comparePair(a, b probe.Result) PairKind {
	if !usable(a) || !usable(b) {
		return PairNoAnswer
	}
	if a.Outcome != b.Outcome {
		return PairDiffOutcom
	}
	if !equal(probe.EffectiveAnswers(a), probe.EffectiveAnswers(b)) {
		return PairDiffData
	}
	oa, ob := probe.RawOrder(a.Answers), probe.RawOrder(b.Answers)
	if !sameRecords(a, b) {
		// Same result, but one side left out or renamed CNAMEs: only the
		// order of the data itself can be compared.
		oa, ob = dataOrder(a), dataOrder(b)
	}
	if !equal(oa, ob) {
		return PairOrderOnly
	}
	return PairSame
}

func (c *context) compare(name, typ, va, vb string, a, b []probe.Result) (Finding, bool) {
	pairs := pairUp(a, b, c.window)
	var apart time.Duration
	if len(pairs) == 0 && c.separate {
		pairs, apart = pairRuns(a, b)
	}
	if len(pairs) == 0 {
		return Finding{}, false
	}
	f := Finding{QName: name, QType: typ, VantageA: va, VantageB: vb, runsApart: apart}
	f.Evidence = append(append([]probe.Result{}, a...), b...)
	sortByTime(f.Evidence)
	for _, p := range pairs {
		f.Pairs = append(f.Pairs, PairView{ATime: p.A.ObservedAt, BTime: p.B.ObservedAt, Kind: p.Kind})
	}
	last := pairs[len(pairs)-1]
	decl := c.pol.Find(name, typ)
	if decl != nil {
		f.Policy = &PolicyView{Reason: decl.Reason, Owner: decl.Owner, Expected: decl.Expected}
	}
	ta := analyseVantage(a, c.tol, c.stale)
	tb := analyseVantage(b, c.tol, c.stale)

	switch {
	case decl == nil && filteredSide(last) != "":
		v := filteredSide(last)
		f.Class = ClassBlocked
		f.Summary = fmt.Sprintf("%s blocks %s on purpose: its reply says so (%s).", v, strings.TrimSuffix(name, "."), pick(last, v).EDEText())
		f.Interpretation = append(f.Interpretation,
			fmt.Sprintf("%s returned %s; %s returned %s.", va, describe(last.A), vb, describe(last.B)),
			"The reason comes from the server itself (Extended DNS Errors, RFC 8914): 15 is Blocked, 16 Censored and 17 Filtered. So this is a rule, not a fault and not a missing name.")
		f.NextSteps = append(f.NextSteps, "If the name should not be blocked, remove it from the block list of "+v+" or ask whoever runs it.")
		f.Causes = append(f.Causes, Cause{Vantage: v, Issue: "blocks names (its reply says so)"})
	case last.Kind == PairNoAnswer && servfailVsAnswer(last):
		servfailDifference(&f, last)
	case last.Kind == PairNoAnswer:
		c.inconclusive(&f, last)
	case decl != nil:
		c.declared(&f, decl, last)
	case blockedSide(last) != "":
		v := blockedSide(last)
		f.Class = ClassBlocked
		f.Summary = fmt.Sprintf("%s blocks %s: it answers with a dead-end address.", v, strings.TrimSuffix(name, "."))
		f.Interpretation = append(f.Interpretation,
			fmt.Sprintf("%s returned %s; %s returned %s.", va, describe(last.A), vb, describe(last.B)),
			"Ad blockers, parental controls and security filters answer this way on purpose. No program can reach the site through that address.")
		f.NextSteps = append(f.NextSteps, "If the name should not be blocked, remove it from the block list of "+v+" or ask whoever runs it.")
		f.Causes = append(f.Causes, Cause{Vantage: v, Issue: "blocks names (answers with a dead-end address)"})
	case c.internalName(&f, pairs):
	case last.Kind == PairDiffOutcom:
		outcomeDifference(&f, last)
	case last.Kind == PairDiffData && c.cdnPublic(&f, last):
		f.Class = ClassCDN
		f.Summary = fmt.Sprintf("%s and %s got different addresses for %s; this site is served from many places (CDN), so that is normal.",
			va, vb, strings.TrimSuffix(name, "."))
		f.Interpretation = append(f.Interpretation,
			fmt.Sprintf("%s returned %s; %s returned %s. Every address is a public one.", va, describe(last.A), vb, describe(last.B)))
		if cdn := c.pol.FindCDN(name, typ); cdn != nil && cdn.Reason != "" {
			f.Interpretation = append(f.Interpretation, "Policy reason: "+cdn.Reason)
		}
	case last.Kind == PairDiffData:
		f.Class = ClassUnexpected
		f.Summary = fmt.Sprintf("%s returns %s but %s returns %s, and no split-horizon declaration covers this name.",
			va, describe(last.A), vb, describe(last.B))
		f.Interpretation = append(f.Interpretation,
			"Answer sets were compared after sorting and ignoring TTLs, so this is a difference in data, not in ordering.")
		f.Temporal = append(prefixed(va, ta.notes), prefixed(vb, tb.notes)...)
		f.Interpretation = append(f.Interpretation, divergenceVerdict(va, vb, ta, tb, last)...)
		if c.pol.FindCDN(name, typ) != nil {
			for _, o := range []probe.Result{last.A, last.B} {
				for _, a := range probe.Addresses(o.Answers) {
					if !publicUnicast(a) {
						f.Interpretation = append(f.Interpretation, fmt.Sprintf(
							"%s returned %s, a private or reserved address; a CDN never does that, so this looks like blocking or rewriting.", o.Vantage, a))
						break
					}
				}
			}
		}
		for _, o := range []probe.Result{last.A, last.B} {
			if c.site(name, o) == probe.SiteBad {
				f.NotTheSite = append(f.NotTheSite, o.Vantage)
				f.Causes = append(f.Causes, Cause{Vantage: o.Vantage, Issue: "gives an address that is not the site"})
				f.Interpretation = append(f.Interpretation, fmt.Sprintf(
					"%s returned %s, and that address showed a certificate that does not belong to %s: it is not the real site.", o.Vantage, describe(o), strings.TrimSuffix(name, ".")))
			}
		}
		f.NextSteps = append(f.NextSteps,
			"If this difference is intended, declare it under split_horizon in the policy file with the expected addresses per vantage.",
			"If it is not intended, compare the two resolvers' configuration for this zone: forwarders, conditional forwarding / stub zones, views and local overrides.",
			"Query each resolver for the zone's SOA and compare serials; query the authoritative server for the zone directly from both vantage points.")
	default: // same or order-only now
		c.agreeNow(&f, pairs, ta, tb, va, vb, last)
	}
	if apart > 0 && f.Class != ClassMatch && f.Class != ClassOrderOnly {
		f.Interpretation = append(f.Interpretation, fmt.Sprintf(
			"The two locations were not asked at the same time (up to %s apart), so the record may simply have changed in between. Repeat both runs: a difference that comes back each time belongs to the location, not to the time.", apart.Round(time.Second)))
	}
	if f.Class != ClassBlocked {
		for _, o := range []probe.Result{last.A, last.B} {
			if t := o.EDEText(); t != "" {
				f.Interpretation = append(f.Interpretation, fmt.Sprintf("%s gave a reason with its reply: %s.", o.Vantage, t))
			}
		}
	}
	f.Severity = max(f.Severity, severityOf(f.Class))
	switch {
	case f.Class == ClassUnexpected && c.sites != nil && len(f.NotTheSite) == 0 && allPublic(last.A) && allPublic(last.B):
		f.Severity = SevMedium
		f.Interpretation = append(f.Interpretation, "Every address is a public one, and it could not be confirmed that they all belong to the site. Big sites often give each server a different address.")
	case f.Class == ClassInconclusive && f.LateMS > 0:
		f.Severity = SevLow
	case f.Class == ClassBlocked && c.pol.FindCDN(name, typ) != nil:
		f.Severity = SevMedium // a well-known site, not an ad server
	}
	return f, true
}

// cdnPublic reports whether different addresses are normal here: both sides gave
// only public ones, none was shown to be another site, and either the name is
// declared as a CDN name or both sides proved they are the site.
func (c *context) cdnPublic(f *Finding, last Pair) bool {
	if !allPublic(last.A) || !allPublic(last.B) {
		return false
	}
	a, b := c.site(f.QName, last.A), c.site(f.QName, last.B)
	if a == probe.SiteBad || b == probe.SiteBad {
		return false
	}
	return c.pol.FindCDN(f.QName, f.QType) != nil || a == probe.SiteOK && b == probe.SiteOK
}

// unconfirmed lowers a difference between public addresses when the site check
// ran and settled nothing: that is no evidence against any server.
func (c *context) unconfirmed(f *Finding, rc rechecks) {
	if f.Class != ClassUnexpected && f.Class != ClassIntermittent || f.Policy != nil {
		return
	}
	checked, ok := c.sites[f.QName]
	if !ok {
		return
	}
	settled := false // some address of the name was proven or ruled out
	for _, r := range checked {
		settled = settled || r == probe.SiteOK || r == probe.SiteBad
	}
	seen := append([]probe.Result{}, f.Evidence...)
	for _, v := range []string{f.VantageA, f.VantageB} {
		for _, rs := range rc[f.QName+"|"+f.QType][v] {
			seen = append(seen, rs...)
		}
	}
	for _, o := range seen {
		if usable(o) && !allPublic(o) {
			return
		}
		// Next to an address that is the site, one that refuses to prove itself
		// is suspicious. One that only did not reply in time is not.
		if s := c.site(f.QName, o); usable(o) && settled && s != probe.SiteOK && s != probe.SiteNoReply {
			return
		}
	}
	f.Unconfirmed, f.Severity = true, SevLow
	why := "None of the addresses could be confirmed or ruled out by a security certificate"
	if settled {
		why = "At least one address did not reply in time to show its security certificate"
	}
	f.Interpretation = append(f.Interpretation, why+", so this difference is not evidence against any server.")
}

// site is what is known about the addresses of one answer: bad when any was
// shown not to be the site, ok when at least one proved that it is, no reply
// when time ran out for one and none settled it.
func (c *context) site(name string, o probe.Result) probe.SiteCheck {
	out := probe.SiteUnknown
	for _, a := range probe.Addresses(o.Answers) {
		switch c.sites[name][a] {
		case probe.SiteBad:
			return probe.SiteBad
		case probe.SiteOK:
			out = probe.SiteOK
		case probe.SiteNoReply:
			if out == probe.SiteUnknown {
				out = probe.SiteNoReply
			}
		}
	}
	return out
}

func allPublic(o probe.Result) bool {
	addrs := probe.Addresses(o.Answers)
	for _, a := range addrs {
		if !publicUnicast(a) {
			return false
		}
	}
	return o.Outcome == probe.OutcomeAnswer && len(addrs) > 0
}

// PublicUnicast is publicUnicast for other packages.
func PublicUnicast(s string) bool { return publicUnicast(s) }

// DeadEnd reports whether o is an answer whose every address leads nowhere
// (0.0.0.0, :: or loopback), which is how DNS filters block a name.
func DeadEnd(o probe.Result) bool {
	addrs := probe.Addresses(o.Answers)
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.IsUnspecified() && !ip.IsLoopback() {
			return false
		}
	}
	return o.Outcome == probe.OutcomeAnswer && len(addrs) > 0
}

// blockedSide is the vantage that blocks the name with a dead-end address while
// the other gives public addresses or says that the name does not exist (another
// way to block it), or "".
func blockedSide(p Pair) string {
	open := func(o probe.Result) bool {
		return allPublic(o) || o.Outcome == probe.OutcomeNXDomain || o.Outcome == probe.OutcomeNoData
	}
	switch {
	case DeadEnd(p.A) && open(p.B):
		return p.A.Vantage
	case DeadEnd(p.B) && open(p.A):
		return p.B.Vantage
	}
	return ""
}

// filteredSide is the vantage that says itself that it withholds the name (EDE
// 15 to 17) and gives no public address, while the other gives one, or "". A
// blocking server that does give a public address is judged by that address.
func filteredSide(p Pair) string {
	switch {
	case p.A.Filtered() && !allPublic(p.A) && allPublic(p.B):
		return p.A.Vantage
	case p.B.Filtered() && !allPublic(p.B) && allPublic(p.A):
		return p.B.Vantage
	}
	return ""
}

var reservedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",       // "this network", unspecified
		"10.0.0.0/8",      // RFC 1918
		"100.64.0.0/10",   // CGNAT
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local
		"172.16.0.0/12",   // RFC 1918
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation
		"192.168.0.0/16",  // RFC 1918
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved, includes broadcast
		"::/128",          // unspecified
		"::1/128",         // loopback
		"fc00::/7",        // ULA
		"fe80::/10",       // link-local
		"ff00::/8",        // multicast
		"2001:db8::/32",   // documentation
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// publicUnicast reports whether s is an IP address that can belong to a
// public server: not private, loopback, link-local, CGNAT, unspecified,
// multicast, ULA, documentation or otherwise reserved. Unparseable is false.
func publicUnicast(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range reservedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func (c *context) inconclusive(f *Finding, last Pair) {
	f.Class = ClassInconclusive
	bad, good := last.A, last.B
	if usable(bad) {
		bad, good = good, bad
	}
	via := bad.Resolver
	if nr := noReplyText(bad); bad.Outcome == probe.OutcomeTimeout && nr != "" {
		via += "; " + nr
	}
	f.Summary = fmt.Sprintf("No usable answer from %s (%s via %s), so the two locations cannot be compared for this name.",
		bad.Vantage, outcomeText(bad), via)
	if bad.Outcome == probe.OutcomeTimeout {
		f.Interpretation = append(f.Interpretation,
			"A timeout is not a negative answer. NXDOMAIN or an empty NOERROR would be statements about the name; a timeout says nothing about the name at all.")
	}
	if usable(good) {
		f.Interpretation = append(f.Interpretation, fmt.Sprintf("%s answered %s at the same time.", good.Vantage, describe(good)))
	}
	if ms, ok := agreesLate(f, bad, good); ok {
		f.LateMS = ms
		f.Summary = fmt.Sprintf("%s needs about %.1f seconds to answer for this name, longer than one try waits.", bad.Vantage, ms/1000)
		f.Interpretation = append(f.Interpretation, "The question was asked again with a longer wait and was answered. The late reply says the same as the other location about whether the name exists, so the server is slow with this name, not silent.")
		f.NextSteps = append(f.NextSteps, "Ask the resolver's upstream directly to see where the delay comes from; -timeout 5s makes dnsrel wait longer.")
		return
	}
	// Is this resolver failing for everything, or only for this name?
	total, failed := 0, 0
	for _, o := range c.byVantage[bad.Vantage] {
		if o.Resolver != bad.Resolver {
			continue
		}
		total++
		if !usable(o) {
			failed++
		}
	}
	if failed < total {
		f.Interpretation = append(f.Interpretation, fmt.Sprintf(
			"%s's resolver answered %d of its %d queries, so it is reachable; the failure is specific to some names. That usually means the resolver forwards this name (or its sub-zone) to a server it cannot reach.",
			bad.Vantage, total-failed, total))
	} else {
		f.Interpretation = append(f.Interpretation, fmt.Sprintf(
			"Every one of %s's %d queries to %s failed: the resolver itself looks unreachable from that vantage (tunnel down, firewall, wrong address).",
			bad.Vantage, total, bad.Resolver))
	}
	f.NextSteps = append(f.NextSteps,
		"Re-probe with a longer timeout and over TCP to rule out packet loss.",
		"On the resolver, check where this name is forwarded and whether that upstream is reachable from the resolver.")
}

// agreesLate returns how long bad's vantage took when it did answer this name
// after a longer wait, in any round, and that reply agrees with good (or with
// good's own late reply) about whether the name has a record.
func agreesLate(f *Finding, bad, good probe.Result) (float64, bool) {
	late := func(v string) (out probe.Outcome, ms float64) {
		for _, o := range f.Evidence { // oldest first
			if o.Vantage == v && o.Mode == "" && o.LateMS > 0 {
				out, ms = o.LateOutcome, max(ms, o.LateMS)
			}
		}
		return out, ms
	}
	if bad.Outcome != probe.OutcomeTimeout {
		return 0, false
	}
	b, ms := late(bad.Vantage)
	g := good.Outcome
	if g == probe.OutcomeTimeout {
		g, _ = late(good.Vantage)
	}
	negative := func(o probe.Outcome) bool { return o == probe.OutcomeNXDomain || o == probe.OutcomeNoData }
	return ms, ms > 0 && (b == probe.OutcomeAnswer && g == b || negative(b) && negative(g))
}

func (c *context) declared(f *Finding, decl *policy.SplitHorizon, last Pair) {
	okA, whyA := decl.Check(last.A.Vantage, probe.Addresses(last.A.Answers))
	okB, whyB := decl.Check(last.B.Vantage, probe.Addresses(last.B.Answers))
	if okA && okB {
		f.Class = ClassDeclared
		f.Summary = fmt.Sprintf("%s returns %s and %s returns %s, as declared in policy.",
			last.A.Vantage, describe(last.A), last.B.Vantage, describe(last.B))
		f.Interpretation = append(f.Interpretation, "Policy reason: "+decl.Reason)
		if last.Kind == PairSame || last.Kind == PairOrderOnly {
			f.Interpretation = append(f.Interpretation, "Both locations currently return the same data, which the policy also allows.")
		}
		return
	}
	f.Class = ClassPolicyViolation
	var why []string
	if !okA {
		why = append(why, last.A.Vantage+": "+whyA)
	}
	if !okB {
		why = append(why, last.B.Vantage+": "+whyB)
	}
	f.Summary = fmt.Sprintf("This name is declared split-horizon, but the answers do not match the declaration (%s).", strings.Join(why, "; "))
	f.Interpretation = append(f.Interpretation, "Policy reason: "+decl.Reason)
	f.NextSteps = append(f.NextSteps,
		"Check which view each resolver is serving to this vantage (source-address match lists, VPN client DNS settings).",
		"If the declaration is out of date, update the expected addresses in the policy file.")
}

func outcomeDifference(f *Finding, last Pair) {
	f.Class = ClassOutcome
	a, b := last.A, last.B
	f.Summary = fmt.Sprintf("%s gets %s but %s gets %s.", a.Vantage, outcomeText(a), b.Vantage, outcomeText(b))
	has := func(x, y probe.Outcome) bool {
		return (a.Outcome == x && b.Outcome == y) || (a.Outcome == y && b.Outcome == x)
	}
	switch {
	case has(probe.OutcomeNoData, probe.OutcomeNXDomain):
		f.Interpretation = append(f.Interpretation,
			"NOERROR with an empty answer means the name exists but has no records of this type. NXDOMAIN means the name does not exist at all. These are different statements, so the two resolvers are consulting different data for this name, not merely returning different addresses.")
	case has(probe.OutcomeAnswer, probe.OutcomeNXDomain):
		f.Interpretation = append(f.Interpretation, "One resolver knows the name and the other says it does not exist: the name is missing from one resolver's view of the zone.")
		if allPublic(a) || allPublic(b) {
			f.Interpretation = append(f.Interpretation, "Some filters block a name this way: they say that it does not exist (measured with a BIND 9.18 response policy zone).")
		}
	case has(probe.OutcomeAnswer, probe.OutcomeNoData):
		f.Interpretation = append(f.Interpretation, "Both resolvers know the name, but only one has records of this type for it.")
	}
	for _, o := range []probe.Result{a, b} {
		if o.Authority != nil {
			f.Interpretation = append(f.Interpretation, fmt.Sprintf(
				"%s's negative answer came with SOA %s serial %d (negative-cache TTL %ds).",
				o.Vantage, o.Authority.Zone, o.Authority.Serial, o.Authority.Minimum))
		}
	}
	if a.Authority != nil && b.Authority != nil && a.Authority.Serial != b.Authority.Serial {
		f.Interpretation = append(f.Interpretation, "The SOA serials differ, so the two resolvers are reading different versions or different views of the zone.")
	}
	f.NextSteps = append(f.NextSteps,
		"Compare the zone (or view) each resolver serves for this name; check for a missing record or a missing conditional forwarder.",
		"Negative answers are cached for the SOA minimum; re-probe after that interval before concluding the difference is permanent.")
}

func (c *context) agreeNow(f *Finding, pairs []Pair, ta, tb vantageTimeline, va, vb string, last Pair) {
	var diverged []Pair
	for _, p := range pairs {
		if p.Kind == PairDiffData || p.Kind == PairDiffOutcom {
			diverged = append(diverged, p)
		}
	}
	if len(diverged) == 0 {
		orderOnly := 0
		for _, p := range pairs {
			if p.Kind == PairOrderOnly {
				orderOnly++
			}
		}
		// A blocked name is not stale: filters send 0.0.0.0 with any TTL they
		// like (dnsmasq 0, AdGuard Home 10), including the ones that mark stale data.
		if sv, who := servingStale(va, vb, ta, tb); len(sv) > 0 && !DeadEnd(last.A) {
			f.Class = ClassServingStale
			f.Summary = fmt.Sprintf("Both locations return %s, but %s.", describe(last.A), strings.Join(sv, " and "))
			f.Temporal = append(prefixed(va, ta.notes), prefixed(vb, tb.notes)...)
			f.Interpretation = append(f.Interpretation,
				"An answer served past its expiry (RFC 8767 serve-stale) has two causes that look the same in one answer: the resolver tried to refresh it and could not (upstream problem), or it serves expired copies on purpose and refreshes them in the background (optimistic caching). Measured in the dnsrel resolvers lab with a healthy upstream: AdGuard Home v0.107.80 with cache_optimistic answers every expired entry with TTL 30, and Pi-hole FTL v6.9 by default (dns.cache.optimizer 3600) with TTL 0; the next answer, a moment later, is fresh.",
				"Stale TTL signatures differ by product and were measured in the dnsrel labs: TTL 0 from CoreDNS 1.15.0 serve_stale, dnsmasq 2.91 and Pi-hole FTL v6.9; TTL 1 from Knot Resolver 5.7.2 serve_stale; TTL 30 from Unbound 1.19.2 serve-expired, BIND 9.18 stale-answer-enable and AdGuard Home v0.107.80. All three are accepted by default (policy stale_reply_ttls).")
			for _, side := range []struct {
				v  string
				tl vantageTimeline
			}{{va, ta}, {vb, tb}} {
				if r := side.tl.lastRun(); r != nil && r.staleAmbiguous && !(r.servingStale && r.staleNote != "") {
					f.Interpretation = append(f.Interpretation, fmt.Sprintf("%s: %s.", side.v, r.ambiguousNote))
				}
			}
			for _, v := range who {
				f.Causes = append(f.Causes, Cause{Vantage: v, Issue: "serves answers past their expiry"})
			}
			f.NextSteps = append(f.NextSteps,
				"Ask "+strings.Join(who, " and ")+" again within a second (dnsrel check -recheck 2): a fresh TTL on the second answer means the upstream is reachable and this is optimistic caching; the same stale TTL again means it cannot refresh.",
				"Check that each resolver can reach its upstream or forwarder for this zone (logs will show refresh failures or timeouts).",
				"Re-probe after the upstream is restored: a fresh full TTL that then counts down confirms the refresh.")
			return
		}
		if orderOnly > 0 {
			f.Class = ClassOrderOnly
			f.Summary = fmt.Sprintf("Both locations return the same %d records, in a different order (in %d of %d paired observations).", len(probe.EffectiveAnswers(last.A)), orderOnly, len(pairs))
			ex := last
			for _, p := range pairs {
				if p.Kind == PairOrderOnly {
					ex = p
				}
			}
			f.Interpretation = append(f.Interpretation,
				fmt.Sprintf("Example at %s: %s order %s; %s order %s.", fmtTime(ex.A.ObservedAt), va, strings.Join(addrsInOrder(ex.A), ", "), vb, strings.Join(addrsInOrder(ex.B), ", ")))
			for _, side := range []struct {
				v  string
				tl vantageTimeline
			}{{va, ta}, {vb, tb}} {
				n, total := side.tl.distinctOrders()
				switch {
				case n > 1:
					f.Interpretation = append(f.Interpretation, fmt.Sprintf("%s returned %d different orders of the same records across %d observations: its resolver rotates the order between queries (Unbound's rrset-roundrobin does this by default).", side.v, n, total))
				case n == 1 && total > 1:
					f.Interpretation = append(f.Interpretation, fmt.Sprintf("%s returned one stable order across %d observations.", side.v, total))
				}
			}
			f.Interpretation = append(f.Interpretation,
				"Record order within an answer carries no meaning in DNS and resolvers commonly rotate it. After normalisation the answers are identical, so this is not a resolution difference.",
				"It can still matter if clients always connect to the first address; if one backend gets all of one location's traffic, look at client behaviour, not DNS data.")
		} else {
			f.Class = ClassMatch
			f.Summary = fmt.Sprintf("Both locations return %s.", describe(last.A))
		}
		for _, p := range pairs {
			if (p.Kind == PairSame || p.Kind == PairOrderOnly) && !sameRecords(p.A, p.B) {
				f.Interpretation = append(f.Interpretation, aliasNote)
				break
			}
		}
		return
	}
	// A site served from many places may give two servers the same address in
	// one round and different ones in another: normal, like any CDN difference.
	normal := true
	for _, p := range diverged {
		normal = normal && p.Kind == PairDiffData && c.cdnPublic(f, p)
	}
	if normal {
		f.Class = ClassCDN
		f.Summary = fmt.Sprintf("%s and %s got different addresses for %s in %d of %d rounds; this site is served from many places (CDN), so that is normal.",
			va, vb, strings.TrimSuffix(f.QName, "."), len(diverged), len(pairs))
		return
	}

	// Answers differed earlier and now agree. Work out which side changed.
	firstDiff := diverged[0]
	lastDiff := diverged[len(diverged)-1]
	changed, other := "", ""
	var tl vantageTimeline
	if !sameAnswer(firstDiff.A, last.A) && sameAnswer(firstDiff.B, last.B) {
		changed, other, tl = va, vb, ta
	} else if !sameAnswer(firstDiff.B, last.B) && sameAnswer(firstDiff.A, last.A) {
		changed, other, tl = vb, va, tb
	}
	f.Temporal = append(prefixed(va, ta.notes), prefixed(vb, tb.notes)...)
	convergedAt := firstAgreementAfter(pairs, lastDiff)
	if changed == "" {
		f.Class = ClassTransient
		f.Summary = fmt.Sprintf("The two locations disagreed in %d of %d paired observations but agree now; both sides changed, so the cause cannot be attributed to one resolver.", len(diverged), len(pairs))
		return
	}
	verdict := tl.staleVerdict(convergedAt, c.tol)
	staleAns := describe(pick(firstDiff, changed))
	f.Summary = fmt.Sprintf("%s returned %s while %s returned %s, until %s; since then both agree.",
		changed, staleAns, other, describe(pick(firstDiff, other)), fmtTime(convergedAt))
	f.Interpretation = append(f.Interpretation, verdict.lines...)
	if sv, _ := servingStale(va, vb, ta, tb); len(sv) > 0 {
		f.Interpretation = append(f.Interpretation, "Latest observations: "+strings.Join(sv, " and ")+". Expired copies are being served: either the resolver cannot refresh from its source, or it uses optimistic caching (see SERVING_STALE).")
	}
	if verdict.consistent {
		f.Class = ClassStaleCache
	} else {
		f.Class = ClassTransient
	}
	f.NextSteps = append(f.NextSteps, cacheVsConfigSteps(changed)...)
}

// divergenceVerdict explains whether a still-open difference is explained by
// caching, based on each side's TTL behaviour.
func divergenceVerdict(va, vb string, ta, tb vantageTimeline, last Pair) []string {
	var out []string
	for _, side := range []struct {
		v  string
		tl vantageTimeline
	}{{va, ta}, {vb, tb}} {
		r := side.tl.lastRun()
		if r == nil {
			continue
		}
		switch {
		case r.servingStale && !r.staleAmbiguous:
			out = append(out, fmt.Sprintf(
				"%s is serving %s past its expiry (%s). Stale serving means the resolver could not refresh the entry, so this difference may be an outage of %s's upstream rather than a configuration difference. Check the upstream's reachability from that resolver.",
				side.v, strings.Join(r.addrs, ", "), r.staleNote, side.v))
		case r.persistedPastExpiry:
			out = append(out, fmt.Sprintf(
				"%s kept returning %s after its cached copy had expired and been fetched again (%s). A stale cache entry cannot explain a difference that survives re-fetching; this points to a difference in what the resolver is configured to consult (view, forwarder, local override).",
				side.v, strings.Join(r.addrs, ", "), r.refetchNote))
		case r.staleAmbiguous:
			out = append(out, fmt.Sprintf(
				"%s cannot be judged from TTLs alone: %s. Re-probe after %s; if %s still returns %s with a fresh countdown after a second expiry, the difference is configuration.",
				side.v, r.ambiguousNote, fmtTime(r.expiry()), side.v, strings.Join(r.addrs, ", ")))
		case r.refetchedSameData:
			out = append(out, fmt.Sprintf(
				"%s's TTL behaviour is irregular for a single cache: %s. Probe repeatedly and compare the TTL sequence before drawing conclusions.",
				side.v, r.refetchNote))
		case len(r.obs) == 1:
			out = append(out, fmt.Sprintf(
				"%s has a single observation of %s (TTL %d). One TTL value cannot distinguish a cached answer from configured data; re-probe after %s.",
				side.v, strings.Join(r.addrs, ", "), r.lastTTL(), fmtTime(r.expiry())))
		case r.countdown:
			out = append(out, fmt.Sprintf(
				"%s's TTL is counting down in step with the clock and has not expired yet (expected expiry %s). Caching is still a possible explanation; re-probe after that time.",
				side.v, fmtTime(r.expiry())))
		case r.constant:
			out = append(out, fmt.Sprintf(
				"%s returned the same TTL on every observation, so it is not serving a counting-down cached copy; the data comes from its configured source.", side.v))
		}
	}
	return out
}

// servingStale describes vantages whose latest observations are served past
// expiry.
func servingStale(va, vb string, ta, tb vantageTimeline) (out, who []string) {
	for _, side := range []struct {
		v  string
		tl vantageTimeline
	}{{va, ta}, {vb, tb}} {
		r := side.tl.lastRun()
		if r == nil || !r.servingStale {
			continue
		}
		last := r.obs[len(r.obs)-1]
		if len(r.stale) == 0 || !r.stale[len(r.stale)-1].ObservedAt.Equal(last.ObservedAt) {
			continue // refreshed since
		}
		t, _ := last.MinTTL()
		q := ""
		if r.staleAmbiguous && r.staleNote == "" {
			q = " (likely)"
		}
		out = append(out, fmt.Sprintf("%s is serving it past expiry%s with TTL held at %d", side.v, q, t))
		who = append(who, side.v)
	}
	return out, who
}

func cacheVsConfigSteps(v string) []string {
	return []string{
		"To confirm caching: on " + v + "'s resolver, inspect or flush the cache entry for this name and re-probe; a cached answer disappears on flush, configured data does not.",
		"Ask " + v + "'s resolver non-recursively (RD=0): a cache hit is answered, a miss is not, without changing the cache.",
		"Record the zone's SOA serial from each resolver and the time of the last zone change; a change shortly before the divergence started supports the cache explanation.",
	}
}

func firstAgreementAfter(pairs []Pair, lastDiff Pair) time.Time {
	seen := false
	for _, p := range pairs {
		if seen && (p.Kind == PairSame || p.Kind == PairOrderOnly) {
			return later(p.A.ObservedAt, p.B.ObservedAt)
		}
		if p.A.ObservedAt.Equal(lastDiff.A.ObservedAt) && p.B.ObservedAt.Equal(lastDiff.B.ObservedAt) {
			seen = true
		}
	}
	return time.Time{}
}

func pick(p Pair, v string) probe.Result {
	if p.A.Vantage == v {
		return p.A
	}
	return p.B
}

func sameAnswer(a, b probe.Result) bool {
	return a.Outcome == b.Outcome && equal(probe.EffectiveAnswers(a), probe.EffectiveAnswers(b))
}

// describe renders an observation's answer compactly for summaries.
func describe(o probe.Result) string {
	switch o.Outcome {
	case probe.OutcomeAnswer:
		addrs := probe.Addresses(o.Answers)
		if len(addrs) == 0 {
			var ds []string
			for _, k := range probe.NormalizeAnswers(o.Answers) {
				ds = append(ds, k)
			}
			return strings.Join(ds, ", ")
		}
		return strings.Join(addrs, ", ")
	}
	return outcomeText(o)
}

func outcomeText(o probe.Result) string {
	switch o.Outcome {
	case probe.OutcomeNoData:
		return "NOERROR with an empty answer (NODATA)"
	case probe.OutcomeNXDomain:
		return "NXDOMAIN"
	case probe.OutcomeTimeout:
		return "no response (timeout)"
	case probe.OutcomeServFail:
		return "SERVFAIL (server failure)"
	case probe.OutcomeRefused:
		return "REFUSED"
	case probe.OutcomeError:
		return "error: " + o.Error
	}
	return describe(o)
}

func addrsInOrder(o probe.Result) []string {
	var out []string
	for _, r := range o.Answers {
		out = append(out, probe.CanonicalData(r.Type, r.Data))
	}
	return out
}

func prefixed(v string, notes []string) []string {
	out := make([]string, len(notes))
	for i, n := range notes {
		out[i] = v + ": " + n
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sortByTime(rs []probe.Result) {
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].ObservedAt.Before(rs[j].ObservedAt) })
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "(unknown)"
	}
	return t.UTC().Format("15:04:05Z")
}

// latencyStats returns the median and the maximum of ms (0, 0 when empty).
// minRepeated is how many answers it takes to call repeated questions the rule
// and not bad luck.
const minRepeated = 4

// waitedForLost is the part of the latency that was spent waiting for replies
// that never came.
func waitedForLost(o probe.Result) float64 {
	lost := max(o.Tries-1, 0)
	if o.EDNSFallback {
		lost = max(o.Tries, 1)
	}
	return float64(lost * o.TimeoutMS)
}

// usualLatency is the median and the longest time of the answered queries. A
// "not found" that came late, or any from a server that is slow with missing
// names, is left out: the missing-name check judges those.
func usualLatency(obs []probe.Result, slowMissing bool) (median, longest float64) {
	var lat, quick []float64 // quick: without the waits for lost replies
	repeated := 0
	for _, o := range obs {
		lost := waitedForLost(o)
		if !usable(o) || o.Outcome != probe.OutcomeAnswer && (slowMissing || lost > 0) {
			continue
		}
		lat, quick = append(lat, o.LatencyMS), append(quick, max(0, o.LatencyMS-lost))
		if lost > 0 {
			repeated++
		}
	}
	median, longest = latencyStats(lat)
	if len(lat) < minRepeated || 3*repeated <= 2*len(lat) {
		// A lost packet says nothing about the server's speed. Only when most
		// questions had to be repeated does the wait count: then it is what
		// programs get from this server.
		median, _ = latencyStats(quick)
	}
	return median, longest
}

func latencyStats(ms []float64) (median, max float64) {
	if len(ms) == 0 {
		return 0, 0
	}
	s := append([]float64(nil), ms...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		median = s[n/2]
	} else {
		median = (s[n/2-1] + s[n/2]) / 2
	}
	return median, s[n-1]
}
