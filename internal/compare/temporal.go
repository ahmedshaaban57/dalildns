package compare

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"dnsrel/internal/probe"
)

// A run is a stretch of consecutive observations from one vantage that all
// returned the same normalised answer.
type run struct {
	key   string
	addrs []string
	obs   []probe.Result

	// fresh holds the observations before the first stale-served one; TTL
	// countdown and the predicted expiry are judged on these.
	fresh []probe.Result
	// stale holds observations served past expiry (RFC 8767 serve-stale).
	stale []probe.Result

	steps          int
	countdownSteps int
	constantSteps  int
	maxTTL         uint32

	refetchedSameData   bool
	persistedPastExpiry bool
	refetchNote         string

	servingStale   bool // at least one observation is stale-served
	staleAmbiguous bool // stale serving is likely but a fresh source could also explain it
	staleNote      string
	ambiguousNote  string

	stepNotes []string
}

func (r *run) countdown() bool { return r.steps > 0 && r.countdownSteps == r.steps }
func (r *run) constant() bool  { return r.steps > 0 && r.constantSteps == r.steps }

func (r *run) lastTTL() uint32 {
	t, _ := r.obs[len(r.obs)-1].MinTTL()
	return t
}

// expiry is when the most recent fresh copy would leave a cache.
func (r *run) expiry() time.Time {
	src := r.fresh
	if len(src) == 0 {
		src = r.obs
	}
	l := src[len(src)-1]
	t, _ := l.MinTTL()
	return l.ObservedAt.Add(time.Duration(t) * time.Second)
}

type vantageTimeline struct {
	runs  []*run
	notes []string
	// orders counts distinct raw answer orders per answer set, to show a
	// resolver that rotates records between queries.
	orders map[string]map[string]int
	obs    int
}

func (t vantageTimeline) lastRun() *runView {
	if len(t.runs) == 0 {
		return nil
	}
	return newRunView(t.runs[len(t.runs)-1])
}

// distinctOrders returns the largest number of different orders observed for
// one answer set, and how many observations that set had.
func (t vantageTimeline) distinctOrders() (int, int) {
	best, n := 0, 0
	for _, m := range t.orders {
		total := 0
		for _, c := range m {
			total += c
		}
		if len(m) > best {
			best, n = len(m), total
		}
	}
	return best, n
}

// runView exposes run properties as fields for readability at call sites.
type runView struct {
	*run
	countdown, constant bool
}

func newRunView(r *run) *runView {
	return &runView{run: r, countdown: r.countdown(), constant: r.constant()}
}

// heldCopyCouldHaveExpired reports whether the last copy seen with a TTL above
// ttl was due to expire by now. Until then a low, unchanging TTL cannot be an
// expired copy being served: public resolvers put many separate caches behind
// one address, and two asks may simply have reached caches that hold the record
// with the same time left. Seen on a laptop: 8.8.8.8 gave example.com TTL 300,
// 16 and 16, eleven seconds apart, and was wrongly called stale.
func (r *run) heldCopyCouldHaveExpired(ttl uint32, now time.Time, tol time.Duration) bool {
	for i := len(r.fresh) - 1; i >= 0; i-- {
		if t, _ := r.fresh[i].MinTTL(); t > ttl {
			exp := r.fresh[i].ObservedAt.Add(time.Duration(t) * time.Second)
			return !now.Before(exp.Add(-tol))
		}
	}
	return true
}

// fetchedSince reports whether the resolver went to its source between two
// answers with the same data: a record other than the one with the lowest TTL
// has more time left than a stored copy could have. Unbound and BIND give an
// expired alias the stale TTL while the other records keep counting down (REA
// finding F23), so a record that does not count down shows a fresh answer.
// www.baidu.com publishes an alias with TTL 30, which is also a stale TTL.
func fetchedSince(prev, o probe.Result, tol time.Duration) bool {
	lowest, _ := o.MinTTL()
	left := map[string]float64{}
	key := func(r probe.Record) string { return strings.ToLower(r.Name + " " + r.Type + " " + r.Data) }
	for _, r := range prev.Answers {
		left[key(r)] = float64(r.TTL) - o.ObservedAt.Sub(prev.ObservedAt).Seconds()
	}
	for _, r := range o.Answers {
		if l, ok := left[key(r)]; ok && r.TTL != lowest && float64(r.TTL) > max(l, 0)+tol.Seconds() {
			return true
		}
	}
	return false
}

// publicServices are addresses with many separate caches behind them.
var publicServices = newNameSet(
	"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001", "cloudflare-dns.com", "one.one.one.one",
	"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", "dns.google",
	"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9", "dns.quad9.net",
	"208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53", "doh.opendns.com",
)

func newNameSet(names ...string) map[string]bool {
	s := map[string]bool{}
	for _, n := range names {
		s[n] = true
	}
	return s
}

// manyCaches reports whether a resolver (host:port or an encrypted address) is a known
// public service. Two answers from it may come from two caches, so their TTLs
// say nothing about one stored copy. Seen on a laptop: 1.1.1.1 gave brave.com
// TTL 0 twice, 6 s apart, because the site's own server gives TTLs that jump
// between 2 and 60. The same two answers from a home router or forwarder do
// mean an expired copy (dnsmasq, Pi-hole and CoreDNS serve those with TTL 0).
func manyCaches(resolver string) bool {
	if u, err := url.Parse(resolver); err == nil && u.Scheme == "https" {
		return publicServices[strings.ToLower(u.Hostname())]
	}
	if h, _, err := probe.SplitDoT(resolver); err == nil && probe.IsDoT(resolver) {
		return publicServices[strings.ToLower(h)]
	}
	host, _, err := net.SplitHostPort(resolver)
	return err == nil && publicServices[strings.ToLower(host)]
}

func answerKey(o probe.Result) string {
	return string(o.Outcome) + "|" + strings.Join(probe.EffectiveAnswers(o), ",")
}

type ttlSet map[uint32]bool

func newTTLSet(ts []uint32) ttlSet {
	s := ttlSet{}
	for _, t := range ts {
		s[t] = true
	}
	return s
}

// analyseVantage splits one vantage's observations of a name into runs and
// classifies each step between consecutive observations by TTL behaviour:
//
//   - countdown: the TTL fell by the elapsed time (within tol), as it does
//     when a cache serves the same stored copy;
//   - stale-served: the copy must have expired, yet the same data came back
//     with a TTL from the stale-reply set (RFC 8767). It is unambiguous when
//     that TTL is 0 well after expiry or larger than any TTL seen for this
//     data (a fresh fetch cannot exceed the published TTL);
//   - refetch: the copy must have expired and the same data came back with a
//     fresh TTL, so the resolver went back to its source and got it again;
//   - constant: the TTL did not change although time passed, as when an
//     authoritative or non-caching source answers.
func analyseVantage(obs []probe.Result, tol time.Duration, stale ttlSet) vantageTimeline {
	tl := vantageTimeline{orders: map[string]map[string]int{}, obs: len(obs)}
	var cur *run
	tolS := tol.Seconds()
	for _, o := range obs {
		if o.Outcome == probe.OutcomeAnswer {
			set := strings.Join(probe.NormalizeAnswers(o.Answers), ",")
			if tl.orders[set] == nil {
				tl.orders[set] = map[string]int{}
			}
			tl.orders[set][strings.Join(probe.RawOrder(o.Answers), ",")]++
		}
		k := answerKey(o)
		nt, hasTTL := o.MinTTL()
		if cur == nil || cur.key != k {
			cur = &run{key: k, addrs: []string{describe(o)}}
			tl.runs = append(tl.runs, cur)
			cur.obs = append(cur.obs, o)
			cur.fresh = append(cur.fresh, o)
			cur.maxTTL = nt
			continue
		}
		prev := cur.obs[len(cur.obs)-1]
		cur.obs = append(cur.obs, o)
		if !hasTTL {
			continue
		}
		pt, _ := prev.MinTTL()
		fetched := manyCaches(o.Resolver) || fetchedSince(prev, o, tol)
		staleTTL := stale[nt] && !fetched
		dt := o.ObservedAt.Sub(prev.ObservedAt)
		expected := float64(pt) - dt.Seconds()
		heldBelowUnexpired := nt == pt && dt.Seconds() > tolS && !cur.heldCopyCouldHaveExpired(nt, o.ObservedAt, tol)
		prevStale := len(cur.stale) > 0 && cur.stale[len(cur.stale)-1].ObservedAt.Equal(prev.ObservedAt)
		markStale := func(ambiguous bool, note string) {
			cur.servingStale = true
			cur.stale = append(cur.stale, o)
			if ambiguous {
				cur.staleAmbiguous = true
				cur.ambiguousNote = note
			} else if cur.staleNote == "" {
				cur.staleNote = note
			}
			cur.stepNotes = append(cur.stepNotes, note)
		}
		switch {
		case prevStale && nt == pt && staleTTL:
			markStale(false, fmt.Sprintf("still served stale at %s (TTL held at %d)", fmtTime(o.ObservedAt), nt))
		case prevStale:
			cur.refetchedSameData = true
			cur.persistedPastExpiry = true
			cur.refetchNote = fmt.Sprintf("after stale serving, the same data came back at %s with TTL %ds (refresh succeeded)", fmtTime(o.ObservedAt), nt)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("refreshed at %s (TTL %d)", fmtTime(o.ObservedAt), nt))
			cur.fresh = append(cur.fresh, o)
		case heldBelowUnexpired:
			cur.steps++
			cur.fresh = append(cur.fresh, o)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("TTL %d again after %ds, while a copy with more time left had not expired yet: several caches behind one address, or the source lowered the record's TTL", nt, int(dt.Seconds()+0.5)))
		case staleTTL && ((expected < -tolS && (nt == 0 || nt > cur.maxTTL)) ||
			(expected <= tolS && nt != 0 && nt > cur.maxTTL)):
			// A TTL above anything this resolver handed out fresh, at or
			// near expiry, cannot be a re-fetch of the same record: it is
			// the stale-reply TTL (hard-test BUG-1: Unbound served TTL 30
			// 1.5s after a TTL-3 record expired, inside the tolerance).
			exp := prev.ObservedAt.Add(time.Duration(pt) * time.Second)
			markStale(false, fmt.Sprintf("served after expiry at %s with TTL %d at %s (stale-serving signature)", fmtTime(exp), nt, fmtTime(o.ObservedAt)))
		case nt == pt && dt.Seconds() > tolS && nt == 0 && staleTTL:
			markStale(false, fmt.Sprintf("TTL held at 0 for %ds (an expired copy being served)", int(dt.Seconds()+0.5)))
		case nt == pt && dt.Seconds() > tolS && nt < cur.maxTTL && !fetched:
			// REA finding F19: Knot Resolver 5.7.2 serve_stale answers with
			// TTL 1 and holds it, below the TTL it handed out fresh. A cache
			// counts down and a fresh fetch restores the full TTL, so a held
			// TTL below that is most likely an expired copy, whatever its
			// value; the other reading is that the source lowered the
			// record's TTL. (Adding 1 to stale_reply_ttls instead made every
			// source that publishes TTL 1 look stale.)
			markStale(true, fmt.Sprintf("TTL held at %d for %ds, below the %d this resolver handed out fresh: an expired copy being served (Knot Resolver's serve_stale holds TTL 1), unless the source lowered the record's TTL", nt, int(dt.Seconds()+0.5), cur.maxTTL))
		case nt == pt && dt.Seconds() > tolS && staleTTL:
			markStale(true, fmt.Sprintf("TTL held at %d for %ds: matches a stale-reply TTL, but a non-caching source publishing TTL %d looks the same", nt, int(dt.Seconds()+0.5), nt))
		case expected <= 0 && staleTTL && nt != 0 && abs(expected) > tolS:
			exp := prev.ObservedAt.Add(time.Duration(pt) * time.Second)
			cur.staleAmbiguous = true
			cur.ambiguousNote = fmt.Sprintf("after expiry at %s the same data came back with TTL %d, which is both a stale-reply TTL and within the published TTL: a fresh re-fetch and stale serving look identical here", fmtTime(exp), nt)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("TTL %d after expiry at %s (re-fetch or stale serve, ambiguous)", nt, fmtTime(exp)))
			cur.fresh = append(cur.fresh, o)
		case abs(float64(nt)-expected) <= tolS:
			cur.steps++
			cur.countdownSteps++
			cur.fresh = append(cur.fresh, o)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("TTL fell %ds in %ds (countdown)", int(pt)-int(nt), int(dt.Seconds()+0.5)))
		case expected <= 0:
			exp := prev.ObservedAt.Add(time.Duration(pt) * time.Second)
			cur.refetchedSameData = true
			cur.persistedPastExpiry = true
			cur.refetchNote = fmt.Sprintf("copy seen at %s with TTL %ds expired at %s; at %s the same data came back with TTL %ds",
				fmtTime(prev.ObservedAt), pt, fmtTime(exp), fmtTime(o.ObservedAt), nt)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("re-fetched after expiry at %s (TTL reset to %d)", fmtTime(exp), nt))
			cur.fresh = append(cur.fresh, o)
			cur.steps++
			cur.countdownSteps++ // a clean expiry and re-fetch does not break the countdown model
		case nt == pt && dt.Seconds() > tolS:
			cur.steps++
			cur.constantSteps++
			cur.fresh = append(cur.fresh, o)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("TTL unchanged at %d after %ds (not counting down)", nt, int(dt.Seconds()+0.5)))
		case nt > pt:
			cur.steps++
			cur.refetchedSameData = true
			cur.fresh = append(cur.fresh, o)
			cur.refetchNote = fmt.Sprintf("TTL rose from %d to %d before the old copy was due to expire (early refresh, or several resolver instances behind one address)", pt, nt)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("TTL rose from %d to %d before expiry", pt, nt))
		default:
			cur.steps++
			cur.fresh = append(cur.fresh, o)
			cur.stepNotes = append(cur.stepNotes, fmt.Sprintf("TTL went from %d to %d in %ds (irregular: another cache behind the same address, or a changed record)", pt, nt, int(dt.Seconds()+0.5)))
		}
		if nt > cur.maxTTL && !(len(cur.stale) > 0 && cur.stale[len(cur.stale)-1].ObservedAt.Equal(o.ObservedAt)) {
			cur.maxTTL = nt
		}
	}
	// One readable timeline line per vantage.
	var parts []string
	for _, r := range tl.runs {
		var ttls []string
		for _, o := range r.obs {
			if t, ok := o.MinTTL(); ok {
				ttls = append(ttls, fmt.Sprintf("%s ttl=%d", fmtTime(o.ObservedAt), t))
			} else {
				ttls = append(ttls, fmtTime(o.ObservedAt))
			}
		}
		p := fmt.Sprintf("%s [%s]", r.addrs[0], strings.Join(ttls, ", "))
		if notes := compactNotes(r.stepNotes); len(notes) > 0 {
			p += " — " + strings.Join(notes, "; ")
		}
		parts = append(parts, p)
	}
	if len(parts) > 0 {
		tl.notes = append(tl.notes, strings.Join(parts, "  ⇒  "))
	}
	return tl
}

// compactNotes collapses consecutive identical countdown notes ("TTL fell
// 5s in 5s (countdown)" x7) into one with a count.
func compactNotes(ns []string) []string {
	var out []string
	for i := 0; i < len(ns); {
		j := i
		for j < len(ns) && ns[j] == ns[i] {
			j++
		}
		if j-i > 1 {
			out = append(out, fmt.Sprintf("%s ×%d", ns[i], j-i))
		} else {
			out = append(out, ns[i])
		}
		i = j
	}
	return out
}

type verdict struct {
	consistent bool
	lines      []string
}

// staleVerdict decides whether a vantage's change of answer at convergedAt
// fits a cache entry expiring. It needs the old answer observed fresh at
// least twice with its TTL counting down, the old answer last seen fresh
// before the predicted expiry, and the new answer first seen after it. Old
// data served after the expiry with a stale-reply TTL is accepted and named.
func (t vantageTimeline) staleVerdict(convergedAt time.Time, tol time.Duration) verdict {
	var old, fresh *run
	for i, r := range t.runs {
		if !r.obs[0].ObservedAt.Before(convergedAt) && i > 0 {
			old, fresh = t.runs[i-1], r
			break
		}
	}
	if old == nil {
		if len(t.runs) < 2 {
			return verdict{lines: []string{"Not enough observations on the changing side to judge."}}
		}
		old, fresh = t.runs[len(t.runs)-2], t.runs[len(t.runs)-1]
	}
	ov := newRunView(old)
	freshTTL, _ := fresh.obs[0].MinTTL()
	firstNew := fresh.obs[0].ObservedAt
	lastFresh := old.fresh[len(old.fresh)-1]
	lastFreshTTL, _ := lastFresh.MinTTL()
	exp := old.expiry()
	switch {
	case len(old.fresh) == 1 && len(old.stale) == 0:
		return verdict{lines: []string{
			fmt.Sprintf("The old answer was observed only once (TTL %ds at %s). A single TTL value is consistent with a cached copy but does not show one: a resolver serving configured data reports a TTL too.", lastFreshTTL, fmtTime(lastFresh.ObservedAt)),
			"Classified as a transient difference rather than a stale cache because there is no countdown to check against the clock.",
		}}
	case ov.countdown && len(old.fresh) >= 2 && !lastFresh.ObservedAt.After(exp) && !firstNew.Before(exp.Add(-tol)):
		first := old.fresh[0]
		ft, _ := first.MinTTL()
		lines := []string{
			fmt.Sprintf("The old answer was observed fresh %d times and its TTL counted down in step with the clock (%ds at %s to %ds at %s), so the resolver was serving one stored copy.",
				len(old.fresh), ft, fmtTime(first.ObservedAt), lastFreshTTL, fmtTime(lastFresh.ObservedAt)),
			fmt.Sprintf("That countdown predicts the copy would expire at %s.", fmtTime(exp)),
		}
		if len(old.stale) > 0 {
			s := old.stale[0]
			st, _ := s.MinTTL()
			lines = append(lines, fmt.Sprintf(
				"At %s, after that expiry, the resolver returned the old answer once more with TTL %ds. A TTL that jumps to a fixed value after expiry with unchanged data is the signature of stale serving (RFC 8767): Unbound's serve-expired answers with serve-expired-reply-ttl (30 by default) while it refreshes in the background, and CoreDNS's serve_stale answers with TTL 0. This was observed directly in the reference lab.",
				fmtTime(s.ObservedAt), st))
		}
		lines = append(lines,
			fmt.Sprintf("The new answer was first seen at %s, after the predicted expiry, with TTL %ds.", fmtTime(firstNew), freshTTL),
			"This sequence is consistent with a stale cache entry that expired and was re-fetched. It is strong circumstantial evidence, not proof: a configuration change made at the same moment would look identical from outside. The next steps below can settle it.")
		return verdict{consistent: true, lines: lines}
	case ov.countdown && firstNew.Before(exp.Add(-tol)):
		return verdict{lines: []string{
			fmt.Sprintf("The old answer's TTL was counting down, but the answer changed at %s, before the cached copy was due to expire at %s.", fmtTime(firstNew), fmtTime(exp)),
			"Expiry does not explain the change: something replaced the entry early (a cache flush, a resolver restart, or a configuration change).",
		}}
	case ov.constant:
		return verdict{lines: []string{
			fmt.Sprintf("The old answer's TTL stayed at %ds across observations instead of counting down, so it was not a cached copy ageing out. The change is more likely a change in the resolver's configured data or upstream.", lastFreshTTL),
		}}
	}
	return verdict{lines: []string{"The TTLs before the change do not follow a clean countdown, so caching can neither be confirmed nor ruled out from these observations."}}
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}
