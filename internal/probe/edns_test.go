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
	if len(qs) != 4 || qs[0].IsEdns0() == nil || qs[1].IsEdns0() == nil || qs[2].IsEdns0() != nil || qs[3].IsEdns0() == nil {
		t.Fatalf("want 2 EDNS tries, 1 plain query and 1 EDNS question to make sure, got %d queries", len(qs))
	}
	if r.EDNSAnswered || r.LatencyMS > 290 {
		t.Errorf("answered=%v latency=%.0fms: the last question is no part of the lookup", r.EDNSAnswered, r.LatencyMS)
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

// A weak connection that loses two packets and then works is not a path that
// drops EDNS (Windows laptop test of 1.0.0, 10 to 13% packet loss).
func TestLostPacketsAreNotDroppedEDNS(t *testing.T) {
	ts := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg {
		if n <= 2 {
			return nil
		}
		return answerA(req, "192.0.2.7")
	})
	for _, size := range []int{0, 4096} {
		ts.mu.Lock()
		ts.log = nil
		ts.mu.Unlock()
		r := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 100 * time.Millisecond, UDPSize: size, Source: "127.0.0.1"}.Query(context.Background(), "x.corp.example", "A")
		if r.Outcome != OutcomeAnswer || !r.EDNSFallback || !r.EDNSAnswered {
			t.Errorf("size %d: %s fallback=%v answered=%v", size, r.Outcome, r.EDNSFallback, r.EDNSAnswered)
		}
		if qs := ts.Queries(); len(qs) != 4 || qs[3].IsEdns0() == nil || qs[3].IsEdns0().UDPSize() != map[int]uint16{0: 1232, 4096: 4096}[size] {
			t.Errorf("size %d: the EDNS question was not asked again as before", size)
		}
	}
}
