//go:build hard

package hard

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func manyRecords(n int) (string, []string) {
	var sb strings.Builder
	var names []string
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&sb, "h%d 30 IN A 10.50.0.%d\n", i, i)
		names = append(names, fmt.Sprintf("h%d.corp.example", i))
	}
	return sb.String(), names
}

// truth maps vantage-independent name -> address from the zone above.
func truthAddr(name string) string {
	var i int
	fmt.Sscanf(name, "h%d.", &i)
	return fmt.Sprintf("10.50.0.%d", i)
}

func TestH4_Loss30PercentNeverBecomesAnAnswerOrNXDOMAIN(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	recs, names := manyRecords(30)
	auth := startAuth(t, b, 1, recs)
	px := StartFaultProxy(t, &FaultProxy{Listen: b.Addr(2), Upstream: auth.Addr, Loss: 0.30, Seed: 7})
	rep, obsf := check(t, CheckOpts{
		Vantages: []string{"good=" + auth.Addr, "lossy=" + b.Addr(2)},
		Names:    names, Count: 1, Timeout: "300ms", Extra: []string{"-tries", "3", "-recheck", "0"},
	})
	var total, answered, timeouts, late int
	for _, o := range readObs(t, obsf) {
		if o.Vantage != "lossy" || o.Mode != "" {
			continue
		}
		total++
		switch o.Outcome {
		case "timeout":
			timeouts++
			if len(o.Answers) != 0 || o.RCode != "" {
				t.Errorf("%s: timeout observation carries data: rcode=%q answers=%v", o.QName, o.RCode, o.Answers)
			}
			if o.Tries != 3 {
				t.Errorf("%s: timeout after %d tries, want 3", o.QName, o.Tries)
			}
		case "answer":
			answered++
			if len(o.Answers) != 1 || o.Answers[0].Data != truthAddr(o.QName) {
				t.Errorf("%s: wrong data under loss: %+v", o.QName, o.Answers)
			}
			if o.Tries > 1 {
				late++
			}
		default:
			t.Errorf("%s: outcome %s under pure loss (only answer or timeout are possible)", o.QName, o.Outcome)
		}
	}
	t.Logf("30%% loss each way, -tries 3: %d names, %d answered (%d on a later try), %d timeouts; proxy saw %d packets, dropped %d", total, answered, late, timeouts, px.QueriesIn.Load(), px.Dropped.Load())
	if total != 30 || answered < 20 {
		t.Errorf("only %d of %d names answered with 3 tries at 30%% loss (expected about 87%%)", answered, total)
	}
	if late == 0 {
		t.Errorf("no answer came on a later try: the loss was not exercised")
	}
	for _, f := range rep.Findings {
		switch f.Class {
		case "UNEXPECTED_DIFFERENCE", "OUTCOME_DIFFERENCE", "SPLIT_HORIZON_POLICY_VIOLATION", "NXDOMAIN_REWRITING":
			t.Errorf("loss produced a false difference: %s %s: %s", f.Class, f.QName, f.Summary)
		}
	}
	if late > 0 {
		txt, _, _ := run(t, time.Minute, "compare", "-format", "text", obsf)
		if !strings.Contains(txt, "answered on try") {
			t.Errorf("text report never says 'answered on try N' although %d answers came late", late)
		}
	}
}

func TestH4_Loss30PercentSingleTry(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	recs, names := manyRecords(30)
	auth := startAuth(t, b, 1, recs)
	StartFaultProxy(t, &FaultProxy{Listen: b.Addr(2), Upstream: auth.Addr, Loss: 0.30, Seed: 11})
	_, obsf := check(t, CheckOpts{
		Vantages: []string{"good=" + auth.Addr, "lossy=" + b.Addr(2)},
		Names:    names, Count: 1, Timeout: "300ms", Extra: []string{"-tries", "1", "-recheck", "0"},
	})
	answered, timeouts := 0, 0
	for _, o := range readObs(t, obsf) {
		if o.Vantage != "lossy" || o.Mode != "" {
			continue
		}
		switch o.Outcome {
		case "answer":
			answered++
			if o.Answers[0].Data != truthAddr(o.QName) {
				t.Errorf("wrong data %v for %s", o.Answers, o.QName)
			}
		case "timeout":
			timeouts++
			if len(o.Answers) != 0 {
				t.Errorf("timeout with answers")
			}
		default:
			t.Errorf("%s: outcome %s", o.QName, o.Outcome)
		}
	}
	t.Logf("-tries 1: %d answered, %d timeouts of 30", answered, timeouts)
	if timeouts == 0 || answered == 0 {
		t.Errorf("30%% loss with one try should give both answers and timeouts, got %d/%d", answered, timeouts)
	}
}

// dnsrel does not retry over TCP when UDP times out. With every UDP packet
// dropped and TCP open, the observation is a timeout, although dig +tcp
// shows the resolver is reachable. This documents the behaviour.
func TestH4_AllUDPDroppedTCPOpenIsTimeoutNoTCPFallback(t *testing.T) {
	need(t, "coredns", "dig")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	StartFaultProxy(t, &FaultProxy{Listen: b.Addr(2), Upstream: auth.Addr, DropAllUDP: true})
	h, p := splitHostPort(b.Addr(2))
	out, _ := runCmd(t, "dig", "@"+h, "-p", p, "mail.corp.example", "A", "+tcp", "+short", "+time=2", "+tries=1")
	if !strings.Contains(out, "10.10.0.80") {
		t.Fatalf("setup: TCP through the proxy should work, dig +tcp said %q", out)
	}
	rep, obsf := check(t, CheckOpts{
		Vantages: []string{"good=" + auth.Addr, "udpdead=" + b.Addr(2)},
		Names:    []string{"mail.corp.example"}, Count: 1, Timeout: "500ms", Extra: []string{"-tries", "2", "-recheck", "0"},
	})
	for _, o := range readObs(t, obsf) {
		if o.Vantage != "udpdead" {
			continue
		}
		if o.Outcome != "timeout" || o.Transport != "udp" || len(o.Answers) != 0 {
			t.Errorf("want timeout over udp, got outcome=%s transport=%s answers=%v", o.Outcome, o.Transport, o.Answers)
		}
	}
	f := wantClass(t, rep, "mail.corp.example", "INCONCLUSIVE", "MEDIUM")
	if f != nil && !strings.Contains(f.Summary+strings.Join(f.Interp, " "), "over UDP") {
		t.Errorf("report does not say the wait was over UDP: %s", f.Summary)
	}
}

func TestH4_DelayVersusTimeout(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	StartFaultProxy(t, &FaultProxy{Listen: b.Addr(2), Upstream: auth.Addr, Delay: 1500 * time.Millisecond})
	run1 := func(timeout string) Obs {
		out := filepath.Join(t.TempDir(), "o.jsonl")
		_, so, code := run(t, 30*time.Second, "probe", "-vantage", "slow", "-resolver", b.Addr(2), "-timeout", timeout, "-tries", "1", "-out", out, "mail.corp.example")
		if code != 0 {
			t.Fatalf("probe exit %d %s", code, so)
		}
		os := readObs(t, out)
		return os[0]
	}
	if o := run1("1s"); o.Outcome != "timeout" || len(o.Answers) != 0 {
		t.Errorf("delay 1.5s, timeout 1s: outcome %s answers %v, want timeout", o.Outcome, o.Answers)
	}
	o := run1("3s")
	if o.Outcome != "answer" || len(o.Answers) != 1 {
		t.Errorf("delay 1.5s, timeout 3s: outcome %s, want answer", o.Outcome)
	}
}

func TestH4_RouterDropsNXDOMAINOnly(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	// TTL 60, not 30: the longer wait for missing names spaces the rounds over
	// 2 s apart, and a source that always says 30 looks like stale serving
	// (see the "non-caching source" note in internal/compare/temporal.go).
	auth := startAuth(t, b, 1, "mail 60 IN A 10.10.0.80\n")
	px := StartFaultProxy(t, &FaultProxy{Listen: b.Addr(2), Upstream: auth.Addr, DropNXDOMAIN: true})
	rep, obsf := check(t, CheckOpts{
		Vantages: []string{"good=" + auth.Addr, "router=" + b.Addr(2)},
		Names:    []string{"mail.corp.example"}, NXZone: "corp.example", Count: 3, Timeout: "400ms",
	})
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	found := false
	for _, f := range rep.Findings {
		if f.Class == "MISSING_NAME_NO_ANSWER" {
			found = true
			if f.VantageA != "router" || f.Severity != "MEDIUM" {
				t.Errorf("on %s severity %s, want router MEDIUM", f.VantageA, f.Severity)
			}
		}
	}
	if !found {
		t.Errorf("no MISSING_NAME_NO_ANSWER; %s", rep.classes())
	}
	t.Logf("proxy dropped %d NXDOMAIN/other packets", px.Dropped.Load())
	oracle(t, obsf, nil)
}

func TestH4_NetemRealQdisc(t *testing.T) {
	need(t, "ip", "tc")
	if _, code := runCmd(t, "sh", "-c", "ip netns add hardprobe && ip netns exec hardprobe sh -c 'ip link set lo up && tc qdisc add dev lo root netem loss 10%'; rc=$?; ip netns del hardprobe 2>/dev/null; exit $rc"); code != 0 {
		t.Skip("WAITING: kernel has no sch_netem here (tc qdisc add ... netem fails with 'Specified qdisc kind is unknown'); runs in CI")
	}
	out, code := runCmd(t, "bash", filepath.Join(repoRoot, "tests", "hard", "netem.sh"), dnsrelBin)
	t.Logf("netem.sh:\n%s", out)
	if code != 0 {
		t.Errorf("netem.sh failed (exit %d)", code)
	}
}
