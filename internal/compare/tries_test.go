package compare

import (
	"bytes"
	"strings"
	"testing"

	"dnsrel/internal/probe"
)

func timedOut(v string, tries, ms int) probe.Result {
	o := obs(v, 0, probe.OutcomeTimeout)
	o.Tries, o.TimeoutMS = tries, ms
	return o
}

func TestInconclusiveTimeoutSaysTriesAndTimeout(t *testing.T) {
	cases := []struct {
		name string
		bad  probe.Result
		want string
	}{
		{"two tries", timedOut("vpn", 2, 2000), "no reply after 2 tries of 2s each over UDP"},
		{"one try", timedOut("vpn", 0, 500), "no reply after 1 try of 500ms over UDP"},
		{"three tries", timedOut("vpn", 3, 1500), "no reply after 3 tries of 1.5s each over UDP"},
	}
	for _, c := range cases {
		f := only(t, Run([]probe.Result{c.bad, obs("office", 0, A, "10.0.0.1/60")}, nil))
		if f.Class != ClassInconclusive || !strings.Contains(f.Summary, c.want) {
			t.Errorf("%s: %s %q", c.name, f.Class, f.Summary)
		}
	}
	// Observations from before this feature (no timeout_ms) keep the old text.
	f := only(t, Run([]probe.Result{obs("vpn", 0, probe.OutcomeTimeout), obs("office", 0, A, "10.0.0.1/60")}, nil))
	if strings.Contains(f.Summary, "no reply after") {
		t.Errorf("old observation: %q", f.Summary)
	}
}

func TestAnsweredOnSecondTryIsAnAnswerWithALossHint(t *testing.T) {
	late := obs("vpn", 0, A, "10.0.0.1/60")
	late.Tries, late.TimeoutMS = 2, 2000
	rep := Run([]probe.Result{late, obs("office", 0, A, "10.0.0.1/60")}, nil)
	f := only(t, rep)
	if f.Class != ClassMatch {
		t.Fatalf("a late answer is still an answer: %s", f.Class)
	}
	if !strings.Contains(strings.Join(f.Interpretation, " "), "vpn answered only on try 2") {
		t.Errorf("no loss hint: %v", f.Interpretation)
	}
	var txt, md, js bytes.Buffer
	WriteText(&txt, rep)
	WriteMarkdown(&md, rep)
	WriteJSON(&js, rep)
	if !strings.Contains(txt.String(), "answer (answered on try 2)") {
		t.Errorf("text evidence:\n%s", txt.String())
	}
	if !strings.Contains(js.String(), `"tries": 2`) || !strings.Contains(js.String(), `"timeout_ms": 2000`) {
		t.Errorf("json lacks tries / timeout_ms")
	}
}

func TestMissingNameNoAnswerSaysTries(t *testing.T) {
	nx := nxObs("r", 1, probe.OutcomeTimeout, "")
	nx.Tries, nx.TimeoutMS = 2, 2000
	rep := Run([]probe.Result{real("r", 1, A), nx}, nil)
	f := findByClass(rep, ClassMissingNoAnswer, "r")
	if f == nil || !strings.Contains(f.Summary, "no reply after 2 tries of 2s each over UDP") {
		t.Fatalf("%+v", f)
	}
}

func TestNoReplyTextNamesHTTPS(t *testing.T) {
	o := timedOut("vpn", 2, 2000)
	o.Resolver = "https://1.1.1.1/dns-query"
	if got := noReplyText(o); got != "no reply after 2 tries of 2s each over HTTPS" {
		t.Error(got)
	}
}
