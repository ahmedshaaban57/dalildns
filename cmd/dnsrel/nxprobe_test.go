package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

func startNXSim(t *testing.T, vantage string, mutate func(*sim.ResolverDef)) string {
	t.Helper()
	def := sim.ResolverDef{Vantage: vantage, Serial: 1, Records: []sim.RecordDef{
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.0.0.1"}}}
	if mutate != nil {
		mutate(&def)
	}
	r, err := sim.NewResolver(def, "corp.example.", sim.NewFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return r.Addr()
}

func runCheck(t *testing.T, extra ...string) string {
	t.Helper()
	args := append([]string{"-count", "2", "-interval", "10ms", "-timeout", "200ms", "-recheck", "0"}, extra...)
	args = append(args, "git.corp.example")
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := cmdCheck(ctx, args, &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestCheckFindsRewritingAndSilentMissingNames(t *testing.T) {
	good := startNXSim(t, "good", nil)
	rewrite := startNXSim(t, "isp", func(d *sim.ResolverDef) { d.NXRewrite = "203.0.113.9" })
	drop := startNXSim(t, "router", func(d *sim.ResolverDef) { d.DropMissing = true })
	s := runCheck(t, "-vantage", "good="+good, "-vantage", "isp="+rewrite, "-vantage", "router="+drop, "-nx-zone", "corp.example")
	for _, want := range []string{
		"NXDOMAIN_REWRITING", "isp returned 203.0.113.9 for a name that does not exist",
		"MISSING_NAME_NO_ANSWER", "router answers real names but does not answer names that don't exist",
		"missing-name check: OK (2 of 2", "missing-name check: REWRITES",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(s, "isp vs )") || strings.Contains(s, "router vs ") || strings.Contains(s, "vs  ") {
		t.Errorf("dangling 'vs' in report")
	}
	// Three vantages answer the real name the same: no pairwise problems.
	if strings.Contains(s, "UNEXPECTED_DIFFERENCE") || strings.Contains(s, "OUTCOME_DIFFERENCE") {
		t.Errorf("nxprobe leaked into pairwise comparison:\n%s", s)
	}
}

func TestCheckWithoutNXProbeAddsNothing(t *testing.T) {
	a := startNXSim(t, "a", nil)
	b := startNXSim(t, "b", func(d *sim.ResolverDef) { d.NXRewrite = "203.0.113.9" })
	s := runCheck(t, "-vantage", "a="+a, "-vantage", "b="+b, "-nx-zone", "corp.example", "-nx-probe=false")
	if strings.Contains(s, "NXDOMAIN_REWRITING") || strings.Contains(s, "missing-name check") || strings.Contains(s, "dnsrel-nx-") {
		t.Errorf("-nx-probe=false must not probe:\n%s", s)
	}
}

// The default zone is com; a lab server that does not serve it answers
// REFUSED, which is "not judged", never a finding.
func TestCheckDefaultZoneAgainstLabServerIsNotJudged(t *testing.T) {
	a := startNXSim(t, "a", nil)
	b := startNXSim(t, "b", nil)
	s := runCheck(t, "-vantage", "a="+a, "-vantage", "b="+b)
	if strings.Contains(s, "NXDOMAIN_REWRITING") || strings.Contains(s, "MISSING_NAME_NO_ANSWER") || !strings.Contains(s, "missing-name check: not judged") {
		t.Errorf("unexpected:\n%s", s)
	}
}

func TestProbeNXProbeFlag(t *testing.T) {
	addr := startNXSim(t, "x", func(d *sim.ResolverDef) { d.NXRewrite = "203.0.113.9" })
	run := func(extra ...string) []probe.Result {
		var out bytes.Buffer
		args := append([]string{"-vantage", "x", "-resolver", addr, "-timeout", "200ms"}, extra...)
		args = append(args, "git.corp.example")
		if err := cmdProbe(context.Background(), args, &out); err != nil {
			t.Fatal(err)
		}
		rs, err := probe.ReadJSONL(&out)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	if rs := run(); len(rs) != 1 || rs[0].Mode != "" {
		t.Fatalf("probe default must not send an nx probe: %+v", rs)
	}
	rs := run("-nx-probe", "-nx-zone", "corp.example")
	if len(rs) != 2 || rs[1].Mode != probe.ModeNXProbe || rs[1].Outcome != probe.OutcomeAnswer || !strings.HasPrefix(rs[1].QName, probe.NXPrefix) {
		t.Fatalf("%+v", rs)
	}
}

// End to end: one resolver validates DNSSEC and the name is broken; the other
// does not validate. check tells that apart from a dead upstream.
func TestCheckSeparatesDNSSECFailureFromBrokenUpstream(t *testing.T) {
	more := func(d *sim.ResolverDef) {
		d.Records = append(d.Records,
			sim.RecordDef{Name: "signed.corp.example", Type: "A", TTL: 60, Data: "10.0.0.2"},
			sim.RecordDef{Name: "dead.corp.example", Type: "A", TTL: 60, Data: "10.0.0.3"})
	}
	ok := startNXSim(t, "office", more)
	validating := startNXSim(t, "vpn", func(d *sim.ResolverDef) {
		more(d)
		d.DNSSECBroken = []string{"signed.corp.example"}
		d.ServFail = []string{"dead.corp.example"}
	})
	args := []string{"-vantage", "office=" + ok, "-vantage", "vpn=" + validating, "-count", "1", "-timeout", "200ms", "-recheck", "0",
		"-nx-probe=false", "signed.corp.example", "dead.corp.example"}
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := cmdCheck(ctx, args, &out); err != nil {
		t.Fatal(err)
	}
	s := strings.Join(strings.Fields(out.String()), " ")
	for _, want := range []string{
		"DNSSEC_FAILURE_LIKELY", "vpn refuses to answer signed.corp.example because the DNSSEC signature check fails",
		"OUTCOME_DIFFERENCE", "vpn gets SERVFAIL (server failure) but office gets 10.0.0.3",
		"not a DNSSEC validation failure", "CD=1 retry: servfail",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	// -cd-retry=false: no hint is possible.
	out.Reset()
	if err := cmdCheck(ctx, append([]string{"-cd-retry=false"}, args...), &out); err != nil {
		t.Fatal(err)
	}
	if o := strings.Join(strings.Fields(out.String()), " "); strings.Contains(o, "refuses to answer") || !strings.Contains(o, "No CD=1 retry was recorded") {
		t.Errorf("-cd-retry=false still gave a DNSSEC verdict:\n%s", out.String())
	}
}

// -tries sets the UDP attempts per query; the observation records them.
func TestProbeTriesFlag(t *testing.T) {
	addr := startNXSim(t, "x", func(d *sim.ResolverDef) { d.Drop = []string{"silent.corp.example"} })
	run := func(extra ...string) (probe.Result, time.Duration) {
		var out bytes.Buffer
		args := append([]string{"-vantage", "x", "-resolver", addr, "-timeout", "150ms", "-edns", "-1"}, extra...)
		args = append(args, "silent.corp.example")
		start := time.Now()
		if err := cmdProbe(context.Background(), args, &out); err != nil {
			t.Fatal(err)
		}
		rs, err := probe.ReadJSONL(&out)
		if err != nil || len(rs) != 1 {
			t.Fatalf("%v %d", err, len(rs))
		}
		return rs[0], time.Since(start)
	}
	r, el := run()
	if r.Outcome != probe.OutcomeTimeout || r.Tries != 2 || r.TimeoutMS != 150 || el < 300*time.Millisecond {
		t.Errorf("default: %s tries=%d timeout_ms=%d after %s", r.Outcome, r.Tries, r.TimeoutMS, el)
	}
	r, el = run("-tries", "1")
	if r.Tries != 0 || el >= 290*time.Millisecond {
		t.Errorf("-tries 1: tries=%d after %s", r.Tries, el)
	}
	r, _ = run("-tries", "3")
	if r.Tries != 3 {
		t.Errorf("-tries 3: %d", r.Tries)
	}
}

// Default flags must not make a check against answering servers slower:
// the extra work is the one missing-name query, sent at the same time as the
// round, and answers on the first try cost nothing extra.
func TestCheckDefaultsDoNotSlowAnsweringServers(t *testing.T) {
	a := startNXSim(t, "a", nil)
	b := startNXSim(t, "b", nil)
	start := time.Now()
	runCheck(t, "-vantage", "a="+a, "-vantage", "b="+b, "-nx-zone", "corp.example", "-count", "1")
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("check against two answering servers took %s", el)
	}
}

func TestCheckReportsEDNSDroppedAndKeepsPairsClean(t *testing.T) {
	good := startNXSim(t, "good", nil)
	old := startNXSim(t, "router", func(d *sim.ResolverDef) { d.DropEDNS = true })
	s := runCheck(t, "-vantage", "good="+good, "-vantage", "router="+old, "-nx-probe=false", "-tries", "1")
	flat := strings.Join(strings.Fields(s), " ")
	for _, want := range []string{"EDNS_DROPPED", "router only answered when dnsrel left out EDNS", "MATCH"} {
		if !strings.Contains(flat, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(s, "INCONCLUSIVE") || strings.Contains(s, "UNEXPECTED") {
		t.Errorf("the fallback answer must count as an answer:\n%s", s)
	}
}
