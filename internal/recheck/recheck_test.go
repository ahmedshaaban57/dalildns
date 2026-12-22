package recheck

import (
	"context"
	"testing"
	"time"

	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

func TestRoundReasksOnlyDisagreeingNames(t *testing.T) {
	clock := sim.NewFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC))
	mk := func(def sim.ResolverDef) string {
		r, err := sim.NewResolver(def, "corp.example.", clock)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Stop)
		return r.Addr()
	}
	same := sim.RecordDef{Name: "same.corp.example", Type: "A", TTL: 60, Data: "10.0.0.1"}
	a := mk(sim.ResolverDef{Vantage: "a", Records: []sim.RecordDef{same, {Name: "pool.corp.example", Type: "A", TTL: 60, Data: "10.0.0.5"}}})
	b := mk(sim.ResolverDef{Vantage: "b", Records: []sim.RecordDef{same},
		Sequences: []sim.Sequence{{Name: "pool.corp.example", Type: "A", TTL: 60, Data: []string{"10.9.9.5", "10.0.0.5"}, Cycle: true}}})
	probers := []probe.Prober{{Vantage: "a", Resolver: a, Clock: clock, Timeout: time.Second}, {Vantage: "b", Resolver: b, Clock: clock, Timeout: time.Second}}
	out := Round(context.Background(), probers, []sim.Query{{Name: "same.corp.example", Type: "A"}, {Name: "pool.corp.example", Type: "A"}}, 7, 3, 0)

	var normal, re int
	seen := map[string]int{}
	for _, o := range out {
		if o.Round != 7 {
			t.Errorf("round %d", o.Round)
		}
		if o.Mode == probe.ModeRecheck {
			re++
			if o.QName != "pool.corp.example." || o.Recheck < 1 || o.Recheck > 3 {
				t.Errorf("unexpected re-ask %+v", o)
			}
			if o.Vantage == "b" {
				seen[o.Answers[0].Data]++
			}
		} else {
			normal++
		}
	}
	if normal != 4 || re != 6 {
		t.Fatalf("normal %d re-asks %d, want 4 and 6", normal, re)
	}
	if seen["10.0.0.5"] != 2 || seen["10.9.9.5"] != 1 {
		t.Errorf("vpn re-ask answers %v, want the sequence to continue", seen)
	}
	if n := len(Round(context.Background(), probers, []sim.Query{{Name: "pool.corp.example", Type: "A"}}, 1, 0, 0)); n != 2 {
		t.Errorf("n=0 should not re-ask: %d results", n)
	}
}

// A name that one vantage never answers used to hold up the round for
// (n+1)*(timeout+gap) plus every other name. Queries now run concurrently and
// re-asks start gap apart, so the round takes about 2*timeout + n*gap.
func TestRoundDroppedNameIsFast(t *testing.T) {
	clock := sim.NewFakeClock(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	var recs []sim.RecordDef
	var queries []sim.Query
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "lost"} {
		recs = append(recs, sim.RecordDef{Name: n + ".corp.example", Type: "A", TTL: 60, Data: "10.0.0.1"})
		queries = append(queries, sim.Query{Name: n + ".corp.example", Type: "A"})
	}
	mk := func(def sim.ResolverDef) string {
		r, err := sim.NewResolver(def, "corp.example.", clock)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Stop)
		return r.Addr()
	}
	a := mk(sim.ResolverDef{Vantage: "a", Records: recs})
	b := mk(sim.ResolverDef{Vantage: "b", Records: recs, Drop: []string{"lost.corp.example"}})
	timeout := 400 * time.Millisecond // Tries: 1 below, so the timing arithmetic is per single attempt
	probers := []probe.Prober{{Vantage: "a", Resolver: a, Clock: clock, Timeout: timeout, Tries: 1, UDPSize: -1}, {Vantage: "b", Resolver: b, Clock: clock, Timeout: timeout, Tries: 1, UDPSize: -1}}
	start := time.Now()
	out := Round(context.Background(), probers, queries, 1, 3, 50*time.Millisecond)
	took := time.Since(start)
	// Sequential: 4 timeouts + 3 gaps = 1.75 s. Concurrent: ~2*0.4 + 0.15 = 0.95 s.
	if took > 1300*time.Millisecond {
		t.Errorf("round took %v, want well under the sequential 1.75s", took)
	}
	if len(out) != 7*2+3*2 {
		t.Fatalf("%d results, want 20", len(out))
	}
	// Order stays as in a sequential run: all names, then re-asks 1..3.
	for i, q := range queries {
		if out[2*i].QName != q.Name+"." || out[2*i].Vantage != "a" || out[2*i+1].Vantage != "b" {
			t.Errorf("result %d out of order: %s %s", i, out[2*i].Vantage, out[2*i].QName)
		}
	}
	for i := 0; i < 3; i++ {
		r := out[14+2*i+1]
		if r.Mode != probe.ModeRecheck || r.Recheck != i+1 || r.Outcome != probe.OutcomeTimeout {
			t.Errorf("re-ask %d: mode %q recheck %d outcome %q", i+1, r.Mode, r.Recheck, r.Outcome)
		}
	}
}

// REA finding F18: an agreeing name answered with TTL 0 (the stale-serving
// signature of Pi-hole and dnsmasq) is re-asked too, so that comparison can
// tell optimistic caching from an outage.
func TestRoundReasksTTLZeroAnswers(t *testing.T) {
	clock := sim.NewFakeClock(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	mk := func(def sim.ResolverDef) string {
		r, err := sim.NewResolver(def, "corp.example.", clock)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Stop)
		return r.Addr()
	}
	zero := sim.RecordDef{Name: "zero.corp.example", Type: "A", TTL: 0, Data: "10.0.0.1"}
	a := mk(sim.ResolverDef{Vantage: "a", Records: []sim.RecordDef{zero}})
	b := mk(sim.ResolverDef{Vantage: "b", Records: []sim.RecordDef{zero}})
	probers := []probe.Prober{{Vantage: "a", Resolver: a, Clock: clock, Timeout: time.Second}, {Vantage: "b", Resolver: b, Clock: clock, Timeout: time.Second}}
	out := Round(context.Background(), probers, []sim.Query{{Name: "zero.corp.example", Type: "A"}}, 1, 2, 0)
	if len(out) != 2+4 {
		t.Fatalf("want 2 answers and 4 re-asks, got %d", len(out))
	}
}
