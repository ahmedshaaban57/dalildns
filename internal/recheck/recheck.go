// Package recheck runs one probe round and then re-asks every name on which
// the vantages disagreed, so that comparison can tell a reproducible
// difference from an intermittent one or a one-off blip.
//
// respdiff's diffrepro re-asks disagreeing queries and then drops any that
// were not reproduced every time (REA finding F12). dnsrel keeps the count
// instead and reports intermittent differences as their own class.
//
// Queries run concurrently (at most Parallel at a time) so that one name
// that times out no longer holds up the whole round. Re-asks of one name are
// started gap apart, in order, without waiting for the previous re-ask to
// answer: a round with one dropped name now takes about
// 2*timeout + n*gap instead of (n+1)*(timeout+gap) plus the rest of the
// names. The results are returned in the same order as a sequential run.
package recheck

import (
	"context"
	"sync"
	"time"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

// Parallel bounds how many queries are in flight at once per round.
var Parallel = 16

// Round queries every name from every prober once (tagged with round),
// then, for names where any two vantages disagree or any answer has TTL 0
// (compare.LooksExpired), re-asks all vantages n times, started gap apart. Re-asks carry Mode=recheck and the same round.
func Round(ctx context.Context, probers []probe.Prober, queries []sim.Query, round, n int, gap time.Duration) []probe.Result {
	return ask(ctx, probers, queries, round, n, gap, false)
}

// latePerServer bounds how many unanswered names one server is asked again with
// a longer wait in one round.
const latePerServer = 8

// askLate asks the names that a server left unanswered once more, with a longer
// wait. A quick reply means that the first questions were lost, so it takes the
// place of the timeout; a slow one is noted on it (LateMS). A server that
// answered nothing is asked for one name first, so that silence costs little.
func askLate(ctx context.Context, probers []probe.Prober, queries []sim.Query, byName [][]probe.Result) *sync.WaitGroup {
	var wg sync.WaitGroup
	for pi, pr := range probers {
		var open []int
		alive := false
		for qi := range queries {
			alive = alive || byName[qi][pi].RCode != ""
			if byName[qi][pi].Outcome == probe.OutcomeTimeout {
				open = append(open, qi)
			}
		}
		if len(open) == 0 || ctx.Err() != nil {
			continue
		}
		open = open[:min(len(open), latePerServer)]
		again := func(qi int) bool {
			first := &byName[qi][pi]
			late := pr.QueryPatiently(ctx, queries[qi].Name, queries[qi].Type)
			switch {
			case late.RCode == "":
				return false
			case late.LatencyMS > float64(first.TimeoutMS):
				first.LateOutcome, first.LateMS = late.Outcome, late.LatencyMS
			default:
				*first = afterLoss(*first, late)
			}
			return true
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !alive {
				if !again(open[0]) {
					return
				}
				open = open[1:]
			}
			var inner sync.WaitGroup
			for _, qi := range open {
				inner.Add(1)
				go func() { defer inner.Done(); again(qi) }()
			}
			inner.Wait()
		}()
	}
	return &wg
}

// afterLoss is reply, told as the answer to a further try of first.
func afterLoss(first, reply probe.Result) probe.Result {
	reply.Round, reply.TimeoutMS = first.Round, first.TimeoutMS
	lost := max(first.Tries, 1)
	reply.Tries = lost + 1
	reply.LatencyMS += float64(lost * first.TimeoutMS)
	return reply
}

func ask(ctx context.Context, probers []probe.Prober, queries []sim.Query, round, n int, gap time.Duration, late bool) []probe.Result {
	byName := make([][]probe.Result, len(queries))
	for qi := range queries {
		byName[qi] = make([]probe.Result, len(probers))
	}
	sem := make(chan struct{}, max(1, Parallel))
	var wg sync.WaitGroup
	for qi, q := range queries {
		for pi, pr := range probers {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				r := pr.Query(ctx, q.Name, q.Type)
				r.Round = round
				byName[qi][pi] = r
			}()
		}
	}
	wg.Wait()
	reask := make([]bool, len(queries))
	for qi := range queries {
		reask[qi] = n > 0 && (compare.Disagree(byName[qi]) || compare.LooksExpired(byName[qi]))
	}
	var lates *sync.WaitGroup
	if late {
		lates = askLate(ctx, probers, queries, byName) // at the same time as the re-asks
	}

	// re[qi][i-1][pi] holds re-ask i of query qi from prober pi.
	re := make([][][]probe.Result, len(queries))
	var outer sync.WaitGroup
	for qi, q := range queries {
		if !reask[qi] {
			continue
		}
		re[qi] = make([][]probe.Result, n)
		outer.Add(1)
		go func() {
			defer outer.Done()
			var inner sync.WaitGroup
			defer inner.Wait()
			for i := 1; i <= n; i++ {
				if gap > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(gap):
					}
				}
				re[qi][i-1] = make([]probe.Result, len(probers))
				for pi, pr := range probers {
					inner.Add(1)
					go func() {
						defer inner.Done()
						r := pr.Query(ctx, q.Name, q.Type)
						r.Round = round
						r.Mode = probe.ModeRecheck
						r.Recheck = i
						re[qi][i-1][pi] = r
					}()
				}
			}
		}()
	}
	outer.Wait()
	if lates != nil {
		lates.Wait()
	}
	var out []probe.Result
	for qi := range queries {
		out = append(out, byName[qi]...)
	}
	for qi := range queries {
		for _, attempt := range re[qi] {
			for _, r := range attempt {
				if r.Vantage != "" || r.QName != "" {
					out = append(out, r)
				}
			}
		}
	}
	return out
}

// Reask asks one name n times from every prober, started gap apart, and
// tags the results as re-asks (Mode=recheck, Recheck=1..n, Round 0). Used
// for per-site re-asks, where a remote agent and the collector re-ask the
// same name at about the same time and the comparison pairs them by time.
func Reask(ctx context.Context, probers []probe.Prober, q sim.Query, n int, gap time.Duration) []probe.Result {
	res := make([][]probe.Result, n)
	var wg sync.WaitGroup
	for i := 1; i <= n; i++ {
		if i > 1 && gap > 0 {
			select {
			case <-ctx.Done():
				wg.Wait()
				return flatten(res)
			case <-time.After(gap):
			}
		}
		res[i-1] = make([]probe.Result, len(probers))
		for pi, pr := range probers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := pr.Query(ctx, q.Name, q.Type)
				r.Mode = probe.ModeRecheck
				r.Recheck = i
				res[i-1][pi] = r
			}()
		}
	}
	wg.Wait()
	return flatten(res)
}

func flatten(rs [][]probe.Result) []probe.Result {
	var out []probe.Result
	for _, a := range rs {
		out = append(out, a...)
	}
	return out
}

// NXRound asks every prober for the same fresh random name under zone (see
// probe.NXName) at the same time. The results carry Mode=nxprobe and the
// round number; they are analysed per vantage, never compared pairwise.
func NXRound(ctx context.Context, probers []probe.Prober, zone string, round int) []probe.Result {
	name := probe.NXName(zone)
	var asked []probe.Prober
	for _, pr := range probers {
		if !pr.SkipNX {
			asked = append(asked, pr)
		}
	}
	probers = asked
	out := make([]probe.Result, len(probers))
	var wg sync.WaitGroup
	for i, pr := range probers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := pr.Query(ctx, name, "A")
			if r.Outcome == probe.OutcomeTimeout && ctx.Err() == nil {
				r = askLonger(ctx, pr, zone, r)
			}
			r.Round = round
			r.Mode = probe.ModeNXProbe
			out[i] = r
		}()
	}
	wg.Wait()
	return out
}

// askLonger tells a slow server from a silent one: after a timeout it asks for
// another fresh name with a longer wait (probe.QueryPatiently).
func askLonger(ctx context.Context, pr probe.Prober, zone string, first probe.Result) probe.Result {
	late := pr.QueryPatiently(ctx, probe.NXName(zone), "A")
	if late.RCode != "" && late.LatencyMS <= float64(first.TimeoutMS) {
		return afterLoss(first, late)
	}
	switch late.Outcome {
	case probe.OutcomeNXDomain, probe.OutcomeNoData:
		first.LateOutcome, first.LateMS = late.Outcome, late.LatencyMS
	case probe.OutcomeAnswer:
		return late // it rewrites missing names, slowly
	}
	return first
}

// RoundNX is Round plus a longer wait for unanswered names and the missing-name check, run at the same time so it
// adds no waiting to the round unless a server times out on it. nxZone "" turns the check off.
func RoundNX(ctx context.Context, probers []probe.Prober, queries []sim.Query, round, n int, gap time.Duration, nxZone string) []probe.Result {
	if nxZone == "" {
		return ask(ctx, probers, queries, round, n, gap, true)
	}
	var nx []probe.Result
	done := make(chan struct{})
	go func() {
		defer close(done)
		nx = NXRound(ctx, probers, nxZone, round)
	}()
	out := ask(ctx, probers, queries, round, n, gap, true)
	<-done
	return append(out, nx...)
}
