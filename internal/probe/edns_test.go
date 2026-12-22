package probe

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// dropsOPT ignores any query that carries an OPT record, like an old router.
func dropsOPT(n int, req *dns.Msg) *dns.Msg {
	if req.IsEdns0() != nil {
		return nil
	}
	return answerA(req, "192.0.2.7")
}

func TestPlainDNSFallbackWhenEDNSIsDropped(t *testing.T) {
	ts := startTestServer(t, dropsOPT)
	r := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 100 * time.Millisecond}.Query(context.Background(), "x.corp.example", "A")
	if r.Outcome != OutcomeAnswer || !r.EDNSFallback || r.Tries != 2 || len(r.Answers) != 1 {
		t.Fatalf("%s fallback=%v tries=%d", r.Outcome, r.EDNSFallback, r.Tries)
	}
	qs := ts.Queries()
	if len(qs) != 3 || qs[0].IsEdns0() == nil || qs[1].IsEdns0() == nil || qs[2].IsEdns0() != nil {
		t.Fatalf("want 2 EDNS tries then 1 plain query, got %d queries", len(qs))
	}
	if r.LatencyMS < 200 {
		t.Errorf("latency %.0fms must include both timed-out EDNS tries", r.LatencyMS)
	}
}

func TestNoFallbackWhenAlreadyPlainOrStillSilent(t *testing.T) {
	// -edns -1 sends plain DNS from the start: nothing more to try.
	ts := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg { return nil })
	r := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 80 * time.Millisecond, UDPSize: -1}.Query(context.Background(), "x.corp.example", "A")
	if r.Outcome != OutcomeTimeout || r.EDNSFallback || len(ts.Queries()) != 2 {
		t.Fatalf("plain probe: %s fallback=%v queries=%d", r.Outcome, r.EDNSFallback, len(ts.Queries()))
	}
	// A dead server stays a timeout after the one extra plain query.
	ts2 := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg { return nil })
	r = Prober{Vantage: "v", Resolver: ts2.Addr, Timeout: 80 * time.Millisecond, Tries: 1}.Query(context.Background(), "x.corp.example", "A")
	if r.Outcome != OutcomeTimeout || r.EDNSFallback || len(ts2.Queries()) != 2 {
		t.Fatalf("dead server: %s fallback=%v queries=%d", r.Outcome, r.EDNSFallback, len(ts2.Queries()))
	}
}

func TestNoFallbackWhenEDNSWorks(t *testing.T) {
	ts := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg { return answerA(req, "192.0.2.7") })
	r := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 100 * time.Millisecond}.Query(context.Background(), "x.corp.example", "A")
	if r.EDNSFallback || len(ts.Queries()) != 1 {
		t.Fatalf("fallback=%v queries=%d", r.EDNSFallback, len(ts.Queries()))
	}
}
