package compare

import (
	"strings"
	"testing"
	"time"

	"dnsrel/internal/probe"
)

// Behaviour that scripts/mutate.py showed no test was watching.

func TestLocationsAreListedWorstFirst(t *testing.T) {
	got := byLocation([]Finding{
		{QName: "a.example.", QType: "A", Class: ClassBlocked, Severity: SevLow, Causes: []Cause{{Vantage: "a"}}},
		{QName: "b.example.", QType: "A", Class: ClassNXRewriting, Severity: SevHigh, Causes: []Cause{{Vantage: "z"}}},
		{QName: "c.example.", QType: "A", Class: ClassNXRewriting, Severity: SevHigh, Causes: []Cause{{Vantage: "m"}}},
	})
	order := ""
	for _, li := range got {
		order += li.Vantage
	}
	if order != "mza" {
		t.Errorf("order %q, want mza", order)
	}
}

// One vantage measured through two servers: the failures of one say nothing
// about how reachable the other is.
func TestReachabilityCountsOnlyTheSameServer(t *testing.T) {
	other := obs("vpn", 0, A, "10.0.0.9/60")
	other.Resolver, other.QName = "192.0.2.77:53", "z.corp.example."
	first := obs("vpn", 0, probe.OutcomeTimeout)
	good := obs("vpn", time.Second, A, "10.0.0.5/60")
	good.QName = "y.corp.example."
	rep := Run([]probe.Result{other, obs("office", 0, A, "10.0.0.5/60"), first, good}, nil)
	for _, f := range rep.Findings {
		if f.Class == ClassInconclusive {
			if text := strings.Join(f.Interpretation, " "); !strings.Contains(text, "answered 1 of its 2 queries") {
				t.Errorf("%s", text)
			}
			return
		}
	}
	t.Errorf("no inconclusive finding: %+v", rep.Findings)
}

func TestRotationIsBlamedOnTheServerThatRotates(t *testing.T) {
	rep := Run([]probe.Result{
		obs("office", 0, A, "10.0.0.1/60", "10.0.0.2/60"), obs("vpn", 0, A, "10.0.0.2/60", "10.0.0.1/60"),
		obs("office", time.Minute, A, "10.0.0.1/60", "10.0.0.2/60"), obs("vpn", time.Minute, A, "10.0.0.1/60", "10.0.0.2/60"),
	}, nil)
	text := strings.Join(only(t, rep).Interpretation, "\n")
	if !strings.Contains(text, "office returned one stable order across 2 observations") ||
		!strings.Contains(text, "vpn returned 2 different orders of the same records across 2 observations") {
		t.Errorf("%s", text)
	}
}

func TestRoundsAreNotMixed(t *testing.T) {
	a, b := obs("a", 0, A, "10.0.0.1/60"), obs("b", 0, A, "10.0.0.1/60")
	for _, c := range []struct{ x, y, want int }{{1, 1, 1}, {2, 1, 0}, {1, 2, 0}, {0, 2, 1}, {2, 0, 1}} {
		a.Round, b.Round = c.x, c.y
		if got := len(pairUp([]probe.Result{a}, []probe.Result{b}, time.Minute)); got != c.want {
			t.Errorf("rounds %d and %d: %d pairs, want %d", c.x, c.y, got, c.want)
		}
	}
}

func TestAgreementIsLookedForAfterTheDifference(t *testing.T) {
	p := func(k PairKind, sec int) Pair {
		return Pair{A: obs("a", time.Duration(sec)*time.Second, A), B: obs("b", time.Duration(sec)*time.Second, A), Kind: k}
	}
	diff := p(PairDiffData, 5)
	got := firstAgreementAfter([]Pair{p(PairSame, 1), diff, p(PairSame, 9), p(PairSame, 12)}, diff)
	if !got.Equal(p(PairSame, 9).A.ObservedAt) {
		t.Errorf("agreed at %s", got)
	}
	if got := firstAgreementAfter([]Pair{p(PairSame, 1), diff}, diff); !got.IsZero() {
		t.Errorf("never agreed again, got %s", got)
	}
}

func TestOutcomeTextFitsTheTwoOutcomes(t *testing.T) {
	const nodataNX, missing = "NOERROR with an empty answer means the name exists", "the name is missing from one resolver's view"
	nx, nodata := probe.OutcomeNXDomain, probe.OutcomeNoData
	for _, c := range []struct {
		x, y      probe.Outcome
		has, hasT string
	}{{nodata, nx, nodataNX, missing}, {nx, nodata, nodataNX, missing}, {A, nx, missing, nodataNX}, {nx, A, missing, nodataNX}, {A, nodata, "", missing}, {nodata, A, "", nodataNX}} {
		mk := func(v string, o probe.Outcome) probe.Result {
			if o == A {
				return obs(v, 0, A, "10.0.0.1/60")
			}
			return obs(v, 0, o)
		}
		text := strings.Join(only(t, Run([]probe.Result{mk("a", c.x), mk("b", c.y)}, nil)).Interpretation, "\n")
		if !strings.Contains(text, c.has) || strings.Contains(text, c.hasT) || strings.Contains(text, nodataNX) && c.has != nodataNX {
			t.Errorf("%s and %s: %s", c.x, c.y, text)
		}
	}
}

func TestCNAMEOrderText(t *testing.T) {
	answer := func(v string, at time.Duration, last bool) probe.Result {
		r := obs(v, at, A, "10.0.0.1/60")
		r.Answers[0].Name = "x.corp.example."
		alias := probe.Record{Name: "h.corp.example.", Type: "CNAME", TTL: 60, Data: "x.corp.example."}
		if last {
			r.Answers = append(r.Answers, alias)
		} else {
			r.Answers = append([]probe.Record{alias}, r.Answers...)
		}
		return r
	}
	always := only(t, Run([]probe.Result{answer("a", 0, false), answer("b", 0, true), answer("a", time.Second, false), answer("b", time.Second, true)}, nil))
	once := only(t, Run([]probe.Result{answer("a", 0, false), answer("b", 0, true), answer("a", time.Second, false), answer("b", time.Second, false)}, nil))
	x, y := strings.Join(always.Interpretation, "\n"), strings.Join(once.Interpretation, "\n")
	if always.Class != ClassCNAMEOrderRisk || strings.Contains(x, "answers had this order") || strings.Contains(x, "carries no meaning") {
		t.Errorf("always: %s %s", always.Class, x)
	}
	if once.Class != ClassCNAMEOrderRisk || !strings.Contains(y, "1 of 2 answers had this order, not the latest one") {
		t.Errorf("once: %s %s", once.Class, y)
	}
	if len(always.Causes) != 1 || always.Causes[0].Vantage != "b" {
		t.Errorf("causes %+v", always.Causes)
	}
}

func TestNoReplyIsNotAnErrorReply(t *testing.T) {
	servfail := obs("b", 0, probe.OutcomeServFail)
	servfail.RCode = "SERVFAIL"
	broken := obs("b", time.Second, probe.OutcomeError)
	broken.RCode = "FORMERR"
	lost := obs("b", 2*time.Second, probe.OutcomeError)
	for _, v := range Run([]probe.Result{obs("a", 0, A, "10.0.0.1/60"), servfail, broken, lost, obs("b", 3*time.Second, probe.OutcomeTimeout)}, nil).Vantages {
		if v.Name == "b" && (v.NoReply != 2 || v.Timeouts != 1) {
			t.Errorf("%+v", v)
		}
	}
}
