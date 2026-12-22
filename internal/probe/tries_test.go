package probe

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestLateAnswerOnSecondTryIsAnAnswer(t *testing.T) {
	ts := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg {
		if n == 1 {
			return nil // lost
		}
		return answerA(req, "192.0.2.7")
	})
	p := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 150 * time.Millisecond, UDPSize: -1} // Tries 0 = default 2; plain DNS keeps the EDNS fallback out of this test
	r := p.Query(context.Background(), "x.corp.example", "A")
	if r.Outcome != OutcomeAnswer || r.Tries != 2 || r.TimeoutMS != 150 {
		t.Fatalf("outcome %s tries %d timeout_ms %d (%s)", r.Outcome, r.Tries, r.TimeoutMS, r.Error)
	}
	if r.LatencyMS < 150 {
		t.Errorf("latency %.1fms must include the lost first try", r.LatencyMS)
	}
	if n := len(ts.Queries()); n != 2 {
		t.Errorf("server saw %d queries", n)
	}
}

func TestNeverAnsweringServerTimesOutAfterAllTries(t *testing.T) {
	for _, c := range []struct{ tries, want int }{{0, 2}, {1, 1}, {2, 2}, {3, 3}} {
		ts := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg { return nil })
		p := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 100 * time.Millisecond, Tries: c.tries, UDPSize: -1}
		start := time.Now()
		r := p.Query(context.Background(), "x.corp.example", "A")
		if r.Outcome != OutcomeTimeout || r.TimeoutMS != 100 {
			t.Fatalf("tries=%d: %s timeout_ms %d", c.tries, r.Outcome, r.TimeoutMS)
		}
		gotTries := r.Tries
		if gotTries == 0 {
			gotTries = 1
		}
		if gotTries != c.want || len(ts.Queries()) != c.want {
			t.Errorf("tries=%d: result says %d, server saw %d, want %d", c.tries, gotTries, len(ts.Queries()), c.want)
		}
		if el := time.Since(start); el < time.Duration(c.want)*100*time.Millisecond {
			t.Errorf("tries=%d: gave up after %s, too early", c.tries, el)
		}
		if r.LatencyMS < float64(c.want)*100*0.9 {
			t.Errorf("tries=%d: latency %.0fms", c.tries, r.LatencyMS)
		}
	}
}

// -tries 1 is the old behaviour: one query, and Tries is not recorded.
func TestOneTryKeepsOldBehaviour(t *testing.T) {
	ts := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg {
		if n == 1 {
			return nil
		}
		return answerA(req, "192.0.2.7")
	})
	r := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 100 * time.Millisecond, Tries: 1, UDPSize: -1}.Query(context.Background(), "x.corp.example", "A")
	if r.Outcome != OutcomeTimeout || r.Tries != 0 || len(ts.Queries()) != 1 {
		t.Fatalf("%s tries=%d queries=%d", r.Outcome, r.Tries, len(ts.Queries()))
	}
}

// An answer on the first try does not record Tries (omitempty when 1) and a
// negative answer is final: it is never retried.
func TestFirstTryAnswerRecordsNoTries(t *testing.T) {
	ts := startTestServer(t, func(n int, req *dns.Msg) *dns.Msg { return rcodeReply(req, dns.RcodeNameError) })
	r := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 100 * time.Millisecond}.Query(context.Background(), "x.corp.example", "A")
	if r.Outcome != OutcomeNXDomain || r.Tries != 0 || len(ts.Queries()) != 1 {
		t.Fatalf("%s tries=%d queries=%d", r.Outcome, r.Tries, len(ts.Queries()))
	}
}
