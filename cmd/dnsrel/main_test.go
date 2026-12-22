package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

// TestCheckCommand runs the one-shot "check" command against two simulators.
func TestCheckCommand(t *testing.T) {
	fx, err := sim.LoadFixture("../../fixtures/demo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	clock := sim.NewFakeClock(fx.Start)
	var args []string
	for _, def := range fx.Resolvers {
		r, err := sim.NewResolver(def, fx.Zone, clock)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
		defer r.Stop()
		args = append(args, "-vantage", def.Vantage+"="+r.Addr())
	}
	args = append(args, "-policy", "../../fixtures/policy.yaml", "-count", "1", "-timeout", "200ms",
		"intranet.corp.example", "git.corp.example", "api.corp.example")
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cmdCheck(ctx, args, &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"UNEXPECTED_DIFFERENCE", "DECLARED_SPLIT_HORIZON", "ORDER_ONLY", "Evidence"} {
		if !strings.Contains(s, want) {
			t.Errorf("report missing %q", want)
		}
	}
}

func TestLoadQueries(t *testing.T) {
	qs, err := loadQueries("", []string{"a.example", "b.example/aaaa", "# skip"}, "A")
	if err != nil || len(qs) != 2 || qs[1].Type != "AAAA" || qs[0].Type != "A" {
		t.Fatalf("%v %+v", err, qs)
	}
}

// Per-vantage EDNS size from the policy: with 4096 the 40-record answer
// fits in one UDP packet (respdiff's choice, REA F8); with -1 (no EDNS, what
// blackbox_exporter sends, REA F7) it is truncated and dnsrel retries over
// TCP; the default 1232 also fits 40 records.
func TestApplyVantageEDNS(t *testing.T) {
	clock := sim.NewFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC))
	var recs []sim.RecordDef
	for i := 1; i <= 40; i++ {
		recs = append(recs, sim.RecordDef{Name: "big.corp.example", Type: "A", TTL: 60, Data: "10.20.0." + strconv.Itoa(i)})
	}
	r, err := sim.NewResolver(sim.ResolverDef{Vantage: "x", Records: recs}, "corp.example.", clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	pol, err := policy.Parse([]byte("vantages:\n  wide: {edns_udp_size: 4096}\n  none: {edns_udp_size: -1}\n  dflt: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	probers := []probe.Prober{{Vantage: "wide", Resolver: r.Addr(), Clock: clock, Timeout: time.Second},
		{Vantage: "none", Resolver: r.Addr(), Clock: clock, Timeout: time.Second},
		{Vantage: "dflt", Resolver: r.Addr(), Clock: clock, Timeout: time.Second}}
	applyVantageSettings(probers, pol)
	want := map[string]bool{"wide": false, "none": true, "dflt": false} // truncated over UDP?
	for _, p := range probers {
		o := p.Query(context.Background(), "big.corp.example", "A")
		if len(o.Answers) != 40 || o.UDPTruncated != want[p.Vantage] {
			t.Errorf("%s (UDPSize %d): %d answers, truncated %v", p.Vantage, p.UDPSize, len(o.Answers), o.UDPTruncated)
		}
	}
	if _, err := policy.Parse([]byte("vantages:\n  bad: {edns_udp_size: 100}\n")); err == nil {
		t.Error("edns_udp_size 100 should be rejected")
	}
}

// TestSelftestCommand runs the first-run check from a folder laid out like
// the Windows zip (fixtures next to the program), without network lookups.
func TestSelftestCommand(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("fixtures", 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"demo.yaml", "policy.yaml"} {
		b, err := os.ReadFile(filepath.Join(repoRoot, "fixtures", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join("fixtures", f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := cmdSelftest(context.Background(), []string{"-lookup", ""}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"PASS  write", "PASS  fixtures", "PASS  demo", "RESULT: all required checks passed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	// Missing fixtures (zip not extracted, or run from the wrong folder) fail clearly.
	os.RemoveAll("fixtures")
	out.Reset()
	if err := cmdSelftest(context.Background(), []string{"-lookup", ""}, &out); err == nil || !strings.Contains(out.String(), "FAIL  fixtures") {
		t.Errorf("expected a fixtures failure, got %v\n%s", err, out.String())
	}
}

func TestWaitHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	if err := cmdWaitHTTP(context.Background(), []string{"-url", srv.URL, "-timeout", "2s"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdWaitHTTP(context.Background(), []string{"-url", "http://127.0.0.1:1/", "-timeout", "500ms"}); err == nil {
		t.Fatal("expected a timeout")
	}
}

var repoRoot = func() string { d, _ := filepath.Abs("../.."); return d }()

// The demo report says up front that its resolvers are simulated and its
// findings planted, so a first-time user does not read them as faults in
// their own network.
func TestDemoReportSaysSimulated(t *testing.T) {
	out := t.TempDir()
	var stdout bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := cmdDemo(ctx, []string{"-fixture", filepath.Join(repoRoot, "fixtures", "demo.yaml"),
		"-policy", filepath.Join(repoRoot, "fixtures", "policy.yaml"), "-out", out}, &stdout); err != nil {
		t.Fatal(err)
	}
	head := stdout.String()[:min(1500, stdout.Len())]
	for _, want := range []string{"WHAT THIS MEANS", "SIMULATED", "planted", "START_DNSREL.bat"} {
		if !strings.Contains(head, want) {
			t.Errorf("top of the demo report lacks %q:\n%s", want, head)
		}
	}
	h, err := os.ReadFile(filepath.Join(out, "report.html"))
	if err != nil || !strings.Contains(string(h), "SIMULATED") || !strings.Contains(string(h), "What this means") {
		t.Errorf("report.html lacks the explanation (%v)", err)
	}
}

func TestCmdGateway(t *testing.T) {
	gs := []probe.Gateway{{IP: "192.168.1.1", Adapter: "Wi-Fi"}, {IP: "192.168.80.2", Adapter: "VMnet8", Note: "virtual adapter, probably not your router"}}
	find := func() ([]probe.Gateway, error) { return gs, nil }
	var b bytes.Buffer
	if err := cmdGateway(nil, &b, find); err != nil || b.String() != "192.168.1.1\n" {
		t.Fatalf("gateway = %q, %v", b.String(), err)
	}
	b.Reset()
	if err := cmdGateway([]string{"-all"}, &b, find); err != nil ||
		b.String() != "192.168.1.1  (Wi-Fi)\n192.168.80.2  (VMnet8, virtual adapter, probably not your router)\n" {
		t.Fatalf("gateway -all = %q, %v", b.String(), err)
	}
	none := func() ([]probe.Gateway, error) { return nil, errors.New("no gateway") }
	if err := cmdGateway(nil, &b, none); err == nil {
		t.Fatal("want error when no gateway")
	}
}
