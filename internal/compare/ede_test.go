package compare

import (
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func reply(v string, out probe.Outcome, addr string, ede ...uint16) probe.Result {
	r := probe.Result{Vantage: v, Resolver: "192.0.2.1:53", QName: "a.example.", QType: "A", Outcome: out, RCode: "X", ObservedAt: time.Unix(1000, 0)}
	if addr != "" {
		r.Answers = []probe.Record{{Name: "a.example.", Type: "A", TTL: 60, Data: addr}}
	}
	for _, c := range ede {
		r.EDE = append(r.EDE, probe.EDE{Code: c, Text: "rule 7"})
	}
	return r
}

func TestServerSaysItBlocks(t *testing.T) {
	good := reply("good", probe.OutcomeAnswer, "93.184.216.34")
	for name, c := range map[string]struct {
		r    probe.Result
		want Class
	}{
		"nxdomain blocked":  {reply("f", probe.OutcomeNXDomain, "", 15), ClassBlocked},
		"refused filtered":  {reply("f", probe.OutcomeRefused, "", 17), ClassBlocked},
		"servfail censored": {reply("f", probe.OutcomeServFail, "", 16), ClassBlocked},
		"private page":      {reply("f", probe.OutcomeAnswer, "192.168.1.9", 15), ClassBlocked},
		// Saying "blocked" does not excuse another public address.
		"public address":        {reply("f", probe.OutcomeAnswer, "8.8.4.4", 15), ClassUnexpected},
		"nxdomain other reason": {reply("f", probe.OutcomeNXDomain, "", 22), ClassOutcome},
		"nxdomain no reason":    {reply("f", probe.OutcomeNXDomain, ""), ClassOutcome},
	} {
		for _, obs := range [][]probe.Result{{good, c.r}, {c.r, good}} {
			f := Run(obs, nil).Findings[0]
			if f.Class != c.want {
				t.Errorf("%s: %s, want %s", name, f.Class, c.want)
			}
			if f.Class == ClassBlocked && (len(f.Causes) != 1 || f.Causes[0].Vantage != "f" || !strings.Contains(f.Summary, "rule 7") || f.Severity != SevLow) {
				t.Errorf("%s: %+v", name, f)
			}
			if name == "nxdomain other reason" && !strings.Contains(strings.Join(f.Interpretation, " "), "EDE 22") {
				t.Errorf("reason not shown: %v", f.Interpretation)
			}
		}
	}
	// Both sides without the site: a filter proves nothing about the other one.
	if f := Run([]probe.Result{reply("f", probe.OutcomeRefused, "", 15), reply("g", probe.OutcomeNXDomain, "")}, nil).Findings[0]; f.Class == ClassBlocked {
		t.Errorf("no server has the site, yet %s", f.Class)
	}
	pol, err := policy.Parse([]byte("split_horizon:\n  - name: a.example\n    reason: r\n    expected:\n      good: [93.184.216.34]\n      f: [10.0.0.1]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f := Run([]probe.Result{good, reply("f", probe.OutcomeNXDomain, "", 15)}, pol).Findings[0]; f.Class != ClassPolicyViolation {
		t.Errorf("a declared name must follow the policy, got %s", f.Class)
	}
}
