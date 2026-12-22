package probe

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCDRetryKeepsServFailAndRecordsRetryOutcome(t *testing.T) {
	cases := []struct {
		name    string
		cdRetry bool
		handler func(n int, req *dns.Msg) *dns.Msg
		want    Outcome // CDRetryOutcome
		queries int
	}{
		{"dnssec failure: SERVFAIL, then answer with CD=1", true, func(n int, req *dns.Msg) *dns.Msg {
			if req.CheckingDisabled {
				return answerA(req, "192.0.2.7")
			}
			return rcodeReply(req, dns.RcodeServerFailure)
		}, OutcomeAnswer, 2},
		{"broken upstream: SERVFAIL either way", true, func(n int, req *dns.Msg) *dns.Msg {
			return rcodeReply(req, dns.RcodeServerFailure)
		}, OutcomeServFail, 2},
		{"retry unanswered", true, func(n int, req *dns.Msg) *dns.Msg {
			if req.CheckingDisabled {
				return nil
			}
			return rcodeReply(req, dns.RcodeServerFailure)
		}, OutcomeTimeout, 2},
		{"switched off", false, func(n int, req *dns.Msg) *dns.Msg {
			return rcodeReply(req, dns.RcodeServerFailure)
		}, "", 1},
		{"answers need no retry", true, func(n int, req *dns.Msg) *dns.Msg { return answerA(req, "192.0.2.7") }, "", 1},
		{"NXDOMAIN needs no retry", true, func(n int, req *dns.Msg) *dns.Msg { return rcodeReply(req, dns.RcodeNameError) }, "", 1},
	}
	for _, c := range cases {
		ts := startTestServer(t, c.handler)
		p := Prober{Vantage: "v", Resolver: ts.Addr, Timeout: 200 * time.Millisecond, CDRetry: c.cdRetry}
		r := p.Query(context.Background(), "x.corp.example", "A")
		qs := ts.Queries()
		if len(qs) != c.queries {
			t.Errorf("%s: server saw %d queries, want %d", c.name, len(qs), c.queries)
		}
		if c.queries == 2 && (qs[0].CheckingDisabled || !qs[1].CheckingDisabled || qs[0].Id == qs[1].Id) {
			t.Errorf("%s: first query must have CD=0, retry CD=1 with a new id", c.name)
		}
		if r.CDRetryOutcome != c.want {
			t.Errorf("%s: CDRetryOutcome %q, want %q", c.name, r.CDRetryOutcome, c.want)
		}
		if c.want != "" && r.Outcome != OutcomeServFail {
			t.Errorf("%s: Outcome must stay servfail, got %s", c.name, r.Outcome)
		}
	}
}
