package compare

import (
	"bytes"
	"strings"
	"testing"

	"dnsrel/internal/probe"
)

func servfail(v string, cd probe.Outcome) probe.Result {
	o := obs(v, 0, probe.OutcomeServFail)
	o.RCode = "SERVFAIL"
	o.CDRetryOutcome = cd
	return o
}

func TestServFailAgainstAnswer(t *testing.T) {
	cases := []struct {
		name  string
		bad   probe.Result
		other probe.Result
		want  Class
		sev   Severity
		text  string
	}{
		{"SERVFAIL goes away with CD=1", servfail("vpn", A), obs("office", 0, A, "10.0.0.1/60"),
			ClassDNSSECFailure, SevHigh, "vpn refuses to answer h.corp.example because the DNSSEC signature check fails"},
		{"SERVFAIL stays with CD=1", servfail("vpn", probe.OutcomeServFail), obs("office", 0, A, "10.0.0.1/60"),
			ClassOutcome, SevMedium, "not a DNSSEC validation failure"},
		{"no retry recorded", servfail("vpn", ""), obs("office", 0, A, "10.0.0.1/60"),
			ClassOutcome, SevMedium, "No CD=1 retry was recorded"},
		{"against NXDOMAIN", servfail("vpn", A), obs("office", 0, probe.OutcomeNXDomain),
			ClassDNSSECFailure, SevHigh, "DNSSEC"},
	}
	for _, c := range cases {
		rep := Run([]probe.Result{c.bad, c.other}, nil)
		f := only(t, rep)
		if f.Class != c.want || f.Severity != c.sev {
			t.Errorf("%s: %s/%s, want %s/%s", c.name, f.Class, f.Severity, c.want, c.sev)
		}
		all := f.Summary + " " + strings.Join(f.Interpretation, " ")
		if !strings.Contains(all, c.text) {
			t.Errorf("%s: text lacks %q:\n%s", c.name, c.text, all)
		}
		if c.want == ClassOutcome && !strings.Contains(all, "SERVFAIL means the server tried and failed") {
			t.Errorf("%s: missing the plain-English SERVFAIL line", c.name)
		}
		if !strings.Contains(f.Summary, "SERVFAIL") && c.want == ClassOutcome {
			t.Errorf("%s: summary %q", c.name, f.Summary)
		}
	}
}

func TestServFailOnBothSidesStaysInconclusive(t *testing.T) {
	rep := Run([]probe.Result{servfail("a", A), servfail("b", A)}, nil)
	if f := only(t, rep); f.Class != ClassInconclusive {
		t.Fatalf("%s", f.Class)
	}
}

func TestServFailIsNeverATimeoutOrNXDomain(t *testing.T) {
	if got := outcomeText(probe.Result{Outcome: probe.OutcomeServFail}); got != "SERVFAIL (server failure)" {
		t.Fatalf("%q", got)
	}
	if outcomeText(probe.Result{Outcome: probe.OutcomeServFail}) == outcomeText(probe.Result{Outcome: probe.OutcomeTimeout}) {
		t.Fatal("must differ")
	}
	// A timeout against an answer is still INCONCLUSIVE, not a SERVFAIL story.
	rep := Run([]probe.Result{obs("a", 0, probe.OutcomeTimeout), obs("b", 0, A, "10.0.0.1/60")}, nil)
	if f := only(t, rep); f.Class != ClassInconclusive {
		t.Fatalf("%s", f.Class)
	}
}

func TestDNSSECFailureRendering(t *testing.T) {
	rep := Run([]probe.Result{servfail("vpn", A), obs("office", 0, A, "10.0.0.1/60")}, nil)
	var txt, md, html, js bytes.Buffer
	WriteText(&txt, rep)
	WriteMarkdown(&md, rep)
	WriteHTML(&html, rep)
	WriteJSON(&js, rep)
	for name, s := range map[string]string{"text": txt.String(), "markdown": md.String(), "html": html.String()} {
		for _, want := range []string{"DNSSEC_FAILURE_LIKELY", "CD=1 retry: answer"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	if !strings.Contains(js.String(), `"cd_retry_outcome": "answer"`) || !strings.Contains(js.String(), `"class": "DNSSEC_FAILURE_LIKELY"`) {
		t.Error("json")
	}
	g := strings.Join(ReadingGuide(rep), " ")
	for _, want := range []string{"DNSSEC_FAILURE_LIKELY (HIGH)", "SERVFAIL (server failure) = the server tried and failed"} {
		if !strings.Contains(g, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
	if len(rep.ByLocation) != 1 || rep.ByLocation[0].Vantage != "vpn" {
		t.Errorf("by location: %+v", rep.ByLocation)
	}
}
