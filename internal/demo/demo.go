// Package demo runs a fixture end to end: it starts the simulated resolvers,
// probes them over real UDP on a simulated clock, and returns observations.
package demo

import (
	"context"
	"time"

	"dnsrel/internal/probe"
	"dnsrel/internal/recheck"
	"dnsrel/internal/sim"
)

// Run executes every round of the fixture and returns all observations.
func Run(ctx context.Context, fx *sim.Fixture) ([]probe.Result, error) {
	clock := sim.NewFakeClock(fx.Start)
	var resolvers []*sim.Resolver
	defer func() {
		for _, r := range resolvers {
			r.Stop()
		}
	}()
	for _, def := range fx.Resolvers {
		r, err := sim.NewResolver(def, fx.Zone, clock)
		if err != nil {
			return nil, err
		}
		if err := r.Start(); err != nil {
			return nil, err
		}
		resolvers = append(resolvers, r)
	}
	var probers []probe.Prober
	for _, r := range resolvers {
		probers = append(probers, probe.Prober{Vantage: r.Def.Vantage, Resolver: r.Addr(), Timeout: fx.ProbeTimeout, Clock: clock,
			Tries: 1}) // one attempt: the demo drops names on purpose, and a second try only doubles the wait
	}
	var out []probe.Result
	for round := 1; round <= fx.Rounds; round++ {
		clock.Set(fx.Start.Add(time.Duration(round-1) * fx.Interval))
		// Re-asks happen at the same simulated instant (gap 0).
		out = append(out, recheck.Round(ctx, probers, fx.Queries, round, fx.Recheck, 0)...)
	}
	return out, nil
}
