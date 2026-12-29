package gui

import (
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

func edns(q *dns.Msg) bool { return q.IsEdns0() != nil }
func aaaa(q *dns.Msg) bool { return q.Question[0].Qtype == dns.TypeAAAA }
func named(want string) func(*dns.Msg) bool {
	return func(q *dns.Msg) bool { return q.Question[0].Name == want }
}
func always(*dns.Msg) bool    { return true }
func missing(q *dns.Msg) bool { return isMissing(q.Question[0].Name) }
func reply(code int, when func(*dns.Msg) bool) func(*dns.Msg) int {
	return func(q *dns.Msg) int {
		if when(q) {
			return code
		}
		return 0
	}
}

func without(name string) zone {
	z := zone{}
	for n, a := range world {
		if n != name {
			z[n] = a
		}
	}
	return z
}

func with(name, addr string) zone {
	z := without(name)
	z[name] = addr
	return z
}

var someNames = regexp.MustCompile(`[0-9]+ names \([^)]*\)`)
var seconds = regexp.MustCompile(`[0-9.]+ seconds`)

// messages is everything the page says, problems and notes, with its severity.
func messages(v Verdict) (out []string) {
	for _, p := range v.Problems {
		out = append(out, p.Severity.String()+" "+seconds.ReplaceAllString(p.Text, "N seconds"))
	}
	for _, p := range v.Notes {
		out = append(out, "note "+seconds.ReplaceAllString(p.Text, "N seconds"))
	}
	sort.Strings(out)
	return out
}

// atOnce runs the jobs, a number of them at a time.
func atOnce(jobs []func()) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, places)
	for _, j := range jobs {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			j()
		}()
	}
	wg.Wait()
}

const typoText = "LOW No server found an address for gogle-typo-12345.com"

// Every made-up faulty server, with every list of names, on a good line and on
// one that loses 8% of all packets: the page must say exactly these messages. A
// test that looks for one message does not notice a second, wrong one next to it
// (third Windows test, 2026-12-29).
func TestEveryMessageForEveryFault(t *testing.T) {
	sites := []string{"google.com", "github.com", "wikipedia.org", "example.org"}
	const typo, four = "gogle-typo-12345.com", "4 names (example.org, github.com, google.com and 1 more)"
	const five = "5 names (example.org, github.com, gogle-typo-12345.com and 2 more)"
	const ednsText = "LOW router is slow because something drops modern DNS questions on the way to it"
	const slowNote = "note router is slow with names that don't exist (about N seconds)"
	const rewriteText = "HIGH router sends you to an address for names that don't exist (it rewrites mistakes, often to an ads page)"
	const silentText = "MEDIUM router did not answer at all"
	type want struct{ sites, one, typo []string } // sites+typo: as sites, plus typoText
	same := func(m ...string) want { return want{m, m, nil} }
	is := func(m ...string) []string { return m }
	faults := map[string]struct {
		house house
		want  want
		mixed []string // sites+typo, when it is not sites plus typoText
	}{
		"healthy":    {house{knows: world}, want{}, nil},
		"silent":     {house{knows: world, dropQ: always}, want{is(silentText), is(silentText), is(silentText)}, nil},
		"drops EDNS": {house{knows: world, dropQ: edns}, want{is(ednsText), is(ednsText), is(ednsText)}, nil},
		// Only a mistyped name: the slow "not found" is all there is to see.
		"drops EDNS, slow missing": {house{knows: world, dropQ: edns, slow: isMissing}, want{is(ednsText, slowNote), is(ednsText, slowNote), is(slowNote)}, nil},
		"drops AAAA":               {house{knows: world, dropQ: aaaa}, same("MEDIUM router does not answer questions about IPv6 addresses"), nil},
		"drops EDNS AAAA":          {house{knows: world, dropQ: func(q *dns.Msg) bool { return edns(q) && aaaa(q) }}, want{}, nil},
		"slow missing":             {house{knows: world, slow: isMissing}, want{is(slowNote), is(slowNote), is(slowNote)}, nil},
		"slow missing, merged":     {house{knows: world, slow: isMissing, merged: true}, want{}, nil},
		"silent missing":           {house{knows: world, dropQ: missing}, want{is("MEDIUM router doesn't answer names that don't exist"), is("MEDIUM router doesn't answer names that don't exist"), is(silentText)}, nil},
		"error for missing": {house{knows: world, rcode: reply(dns.RcodeServerFailure, missing)},
			want{is("MEDIUM router replies with an error for names that don't exist"), is("MEDIUM router replies with an error for names that don't exist"), is("MEDIUM router replied with an error for " + typo)}, nil},
		"error for all": {house{knows: world, rcode: reply(dns.RcodeServerFailure, always)},
			want{is("MEDIUM router replied with an error for " + four), is("MEDIUM router replied with an error for google.com"), is("MEDIUM router replied with an error for " + typo)},
			is("MEDIUM router replied with an error for " + five)},
		"refuses all": {house{knows: world, rcode: reply(dns.RcodeRefused, always)},
			want{is("MEDIUM router replied with an error for " + four), is("MEDIUM router replied with an error for google.com"), is("MEDIUM router replied with an error for " + typo)},
			is("MEDIUM router replied with an error for " + five)},
		"error for AAAA": {house{knows: world, rcode: reply(dns.RcodeNotImplemented, aaaa)}, same("LOW router replies with an error to questions about IPv6 addresses"), nil},
		"NXDOMAIN for AAAA": {house{knows: world, rcode: reply(dns.RcodeNameError, aaaa)},
			want{is("MEDIUM router wrongly says \"does not exist\" when asked for the IPv6 address of " + four), is("MEDIUM router wrongly says \"does not exist\" when asked for the IPv6 address of google.com"), nil}, nil},
		"slow for all": {house{knows: world, slow: func(string) bool { return true }},
			want{is("LOW router is slow to answer " + four + " (about N seconds)"), is("LOW router is slow to answer google.com (about N seconds)"), is(slowNote)}, nil},
		"loses first packet": {house{knows: world, drop: func(_ string, n int) bool { return n == 1 }}, want{}, nil},
		"loses first two":    {house{knows: world, drop: func(_ string, n int) bool { return n <= 2 }}, want{}, nil},
		"loses first three":  {house{knows: world, drop: func(_ string, n int) bool { return n <= 3 }}, want{}, nil},
		"silent for google":  {house{knows: world, dropQ: named("google.com.")}, same("MEDIUM router did not answer google.com"), nil},
		"slow for google":    {house{knows: world, slow: func(n string) bool { return n == "google.com." }}, same("LOW router is slow to answer google.com (about N seconds)"), nil},
		"error for google":   {house{knows: world, rcode: reply(dns.RcodeServerFailure, named("google.com."))}, same("MEDIUM router replied with an error for google.com"), nil},
		"google missing":     {house{knows: without("google.com.")}, same("MEDIUM router and the other 2 servers disagree about whether google.com exists"), nil},
		"google private":     {house{knows: with("google.com.", "10.9.9.9")}, same("HIGH router gives a different address for google.com than the other 2 servers"), nil},
		"google blocked":     {house{knows: with("google.com.", "0.0.0.0")}, same("MEDIUM router blocks google.com"), nil},
		"rewrites missing":   {house{knows: world, rewrite: "203.0.113.9"}, want{is(rewriteText), is(rewriteText), is(rewriteText)}, is(rewriteText)},
	}
	var jobs []func()
	for fname, f := range faults {
		mixed := f.mixed
		if mixed == nil {
			mixed = f.want.sites
		}
		for _, c := range []struct {
			names []string
			want  []string
		}{
			{sites, f.want.sites}, {[]string{"google.com"}, f.want.one},
			{[]string{typo}, append([]string{typoText}, f.want.typo...)},
			{append([]string{typo}, sites...), append([]string{typoText}, mixed...)},
		} {
			for _, loss := range []int{0, 8} {
				jobs = append(jobs, func() {
					h, seed := f.house, extraSeed()
					h.loss, h.seed = loss, 31+seed
					v := checkKinds(t, patientApp(), c.names, 2, map[string]string{
						"router": h.start(t), "pub": house{knows: world, loss: loss, seed: 32 + seed}.start(t), "other": house{knows: world, loss: loss, seed: 33 + seed}.start(t),
					})
					got, want := messages(v), append([]string{}, c.want...)
					if fname == "rewrites missing" { // no name is missing there
						want = c.want[len(c.want)-1:]
					}
					if fname == "slow missing, merged" && realtime { // in the short version the delay is too small to be told
						want = append(want, slowNote)
					}
					sort.Strings(want)
					if loss > 0 { // true, but a lost reply can hide it
						got, want = except(got, slowNote), except(want, slowNote)
						for _, list := range [][]string{got, want} { // nor is every name asked with success
							for i := range list {
								list[i] = someNames.ReplaceAllString(list[i], "N names")
							}
						}
					}
					if g, w := strings.Join(got, "\n  "), strings.Join(want, "\n  "); g != w {
						t.Errorf("%s, %d names (%s...), %d%% lost:\n  %s\nwant:\n  %s", fname, len(c.names), c.names[0], loss, g, w)
					}
				})
			}
		}
	}
	atOnce(jobs)
}

func except(xs []string, x string) (out []string) {
	for _, s := range xs {
		if s != x {
			out = append(out, s)
		}
	}
	return out
}

// extraSeed lets a longer search lose other packets: SEED=1000 go test ...
func extraSeed() int64 {
	n, _ := strconv.ParseInt(os.Getenv("SEED"), 10, 64)
	return n
}
