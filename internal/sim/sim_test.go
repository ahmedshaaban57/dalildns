package sim

import (
	"context"
	"fmt"
	"testing"
	"time"

	"dnsrel/internal/probe"
)

func start(t *testing.T, def ResolverDef, clock *FakeClock) *Resolver {
	t.Helper()
	r, err := NewResolver(def, "corp.example.", clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return r
}

func TestSimulatorOutcomesAndCache(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	clock := NewFakeClock(t0)
	r := start(t, ResolverDef{Vantage: "v", Serial: 7,
		Records: []RecordDef{{Name: "a.corp.example", Type: "A", TTL: 100, Data: "10.0.0.1"}},
		Drop:    []string{"dead.corp.example"}}, clock)
	p := probe.Prober{Vantage: "v", Resolver: r.Addr(), Timeout: 200 * time.Millisecond, Clock: clock}
	ctx := context.Background()

	if o := p.Query(ctx, "a.corp.example", "A"); o.Outcome != probe.OutcomeAnswer || o.Answers[0].TTL != 100 {
		t.Fatalf("first answer: %+v", o)
	}
	clock.Set(t0.Add(30 * time.Second))
	if o := p.Query(ctx, "a.corp.example", "A"); o.Answers[0].TTL != 70 {
		t.Fatalf("cache should count down to 70, got %d", o.Answers[0].TTL)
	}
	clock.Set(t0.Add(101 * time.Second))
	if o := p.Query(ctx, "a.corp.example", "A"); o.Answers[0].TTL != 100 {
		t.Fatalf("expired entry should be re-fetched with full TTL, got %d", o.Answers[0].TTL)
	}
	o := p.Query(ctx, "a.corp.example", "AAAA")
	if o.Outcome != probe.OutcomeNoData || o.RCode != "NOERROR" || o.Authority == nil || o.Authority.Serial != 7 {
		t.Fatalf("AAAA should be NODATA with SOA: %+v", o)
	}
	if o := p.Query(ctx, "nope.corp.example", "A"); o.Outcome != probe.OutcomeNXDomain {
		t.Fatalf("missing name should be NXDOMAIN: %s", o.Outcome)
	}
	if o := p.Query(ctx, "dead.corp.example", "A"); o.Outcome != probe.OutcomeTimeout {
		t.Fatalf("dropped name should time out: %s", o.Outcome)
	}
	if o := p.Query(ctx, "example.org", "A"); o.Outcome != probe.OutcomeRefused {
		t.Fatalf("out-of-zone should be REFUSED: %s", o.Outcome)
	}
}

func TestCacheSeedAndRecordWindows(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	change := t0.Add(-60 * time.Second)
	clock := NewFakeClock(t0)
	r := start(t, ResolverDef{Vantage: "v",
		Records: []RecordDef{
			{Name: "w.corp.example", Type: "A", TTL: 300, Data: "10.0.0.50", Until: &change},
			{Name: "w.corp.example", Type: "A", TTL: 300, Data: "10.0.0.51", From: &change},
		},
		CacheSeed: []CacheSeed{{Name: "w.corp.example", Type: "A", TTL: 300, Data: []string{"10.0.0.50"}, CachedAt: t0.Add(-100 * time.Second)}},
	}, clock)
	p := probe.Prober{Vantage: "v", Resolver: r.Addr(), Timeout: time.Second, Clock: clock}
	o := p.Query(context.Background(), "w.corp.example", "A")
	if o.Answers[0].Data != "10.0.0.50" || o.Answers[0].TTL != 200 {
		t.Fatalf("seeded stale copy: %+v", o.Answers)
	}
	clock.Set(t0.Add(201 * time.Second))
	o = p.Query(context.Background(), "w.corp.example", "A")
	if o.Answers[0].Data != "10.0.0.51" || o.Answers[0].TTL != 300 {
		t.Fatalf("after expiry the new record should be fetched: %+v", o.Answers)
	}
}

// Regression for the blackbox_exporter 0.30.0 shortcoming seen in the tools
// lab: a truncated UDP answer must not be taken as the answer. dnsrel retries
// over TCP and records that the UDP reply was partial.
func TestTruncatedUDPIsRetriedOverTCP(t *testing.T) {
	clock := NewFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC))
	var recs []RecordDef
	for i := 1; i <= 100; i++ {
		recs = append(recs, RecordDef{Name: "huge.corp.example", Type: "A", TTL: 30, Data: fmt.Sprintf("10.21.0.%d", i)})
	}
	r := start(t, ResolverDef{Vantage: "v", Records: recs}, clock)
	for _, size := range []int{0, -1} { // EDNS 1232, and no EDNS (512)
		p := probe.Prober{Vantage: "v", Resolver: r.Addr(), Timeout: time.Second, Clock: clock, UDPSize: size}
		o := p.Query(context.Background(), "huge.corp.example", "A")
		if o.Outcome != probe.OutcomeAnswer || len(o.Answers) != 100 {
			t.Fatalf("udpsize %d: got %s with %d records, want 100 via TCP", size, o.Outcome, len(o.Answers))
		}
		if !o.UDPTruncated || o.UDPAnswerCount == nil || *o.UDPAnswerCount >= 100 || o.Transport != "tcp" {
			t.Fatalf("udpsize %d: truncation not recorded: %+v", size, o)
		}
	}
	// 40 records fit in 1232 bytes: no truncation with EDNS.
	small := start(t, ResolverDef{Vantage: "v", Records: recs[:40]}, clock)
	p := probe.Prober{Vantage: "v", Resolver: small.Addr(), Timeout: time.Second, Clock: clock}
	if o := p.Query(context.Background(), "huge.corp.example", "A"); o.UDPTruncated || len(o.Answers) != 40 {
		t.Fatalf("40 records with EDNS 1232 should fit in UDP: %+v", o)
	}
}

func TestCNAMEChainOrder(t *testing.T) {
	clock := NewFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC))
	recs := []RecordDef{
		{Name: "app.corp.example", Type: "CNAME", TTL: 300, Data: "app-lb.corp.example."},
		{Name: "app-lb.corp.example", Type: "A", TTL: 60, Data: "10.10.0.80"},
		{Name: "empty.corp.example", Type: "CNAME", TTL: 300, Data: "app-lb.corp.example."},
	}
	for _, order := range []string{"", "last"} {
		r := start(t, ResolverDef{Vantage: "v", Records: recs, CNAMEOrder: order}, clock)
		p := probe.Prober{Vantage: "v", Resolver: r.Addr(), Timeout: time.Second, Clock: clock}
		o := p.Query(context.Background(), "app.corp.example", "A")
		if o.Outcome != probe.OutcomeAnswer || len(o.Answers) != 2 {
			t.Fatalf("order %q: %+v", order, o)
		}
		first := o.Answers[0].Type
		if (order == "last") != (first == "A") {
			t.Errorf("order %q: first record is %s", order, first)
		}
		if o.Answers[0].TTL != 60 || o.Answers[1].TTL != 60 {
			t.Errorf("order %q: chain TTL should be the minimum, got %+v", order, o.Answers)
		}
		if got := probe.CNAMEOrderRisk(o.QName, o.QType, o.Answers); got != (order == "last") {
			t.Errorf("order %q: risk %v", order, got)
		}
		if o := p.Query(context.Background(), "empty.corp.example", "AAAA"); o.Outcome != probe.OutcomeNoData || len(o.Answers) != 1 {
			t.Errorf("order %q: CNAME to a name without AAAA should be NODATA with the CNAME: %+v", order, o)
		}
	}
}
