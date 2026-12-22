package serve

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

func startSim(t *testing.T, def sim.ResolverDef, clock *sim.FakeClock) string {
	t.Helper()
	r, err := sim.NewResolver(def, "corp.example.", clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return r.Addr()
}

func many(prefix string, n int) []sim.RecordDef {
	var out []sim.RecordDef
	for i := 1; i <= n; i++ {
		out = append(out, sim.RecordDef{Name: "huge.corp.example", Type: "A", TTL: 300, Data: fmt.Sprintf("%s.%d", prefix, i)})
	}
	return out
}

// TestServeMetricsAndReport is the acceptance test for `dnsrel serve`. It
// runs three rounds against two simulators and scrapes the HTTP endpoints:
//   - the unexpected git difference is a HIGH finding (worst severity 4);
//   - the declared intranet split is OK;
//   - huge (100 records) is truncated over UDP, so probe_success=1 needs the
//     TCP retry to have delivered all 100 records. blackbox_exporter 0.30.0
//     reports success with 29 or 0 records here (REA finding F7).
//   - observations older than the window are dropped.
func TestServeMetricsAndReport(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	clock := sim.NewFakeClock(t0)
	office := startSim(t, sim.ResolverDef{Vantage: "office", Records: append([]sim.RecordDef{
		{Name: "intranet.corp.example", Type: "A", TTL: 60, Data: "10.10.0.20"},
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.10.0.30"},
	}, many("10.21.0", 100)...)}, clock)
	vpn := startSim(t, sim.ResolverDef{Vantage: "vpn", Records: append([]sim.RecordDef{
		{Name: "intranet.corp.example", Type: "A", TTL: 60, Data: "172.16.0.20"},
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.99.0.30"},
	}, many("10.21.0", 100)...)}, clock)

	pol, err := policy.Parse([]byte(`
vantages:
  office: {}
  vpn: {}
split_horizon:
  - name: intranet.corp.example
    type: A
    reason: VPN users reach the intranet through the tunnel address
    expected:
      office: [10.10.0.20]
      vpn: [172.16.0.20]
`))
	if err != nil {
		t.Fatal(err)
	}
	m := &Monitor{
		Probers: []probe.Prober{
			{Vantage: "office", Resolver: office, Clock: clock, Timeout: time.Second},
			{Vantage: "vpn", Resolver: vpn, Clock: clock, Timeout: time.Second},
		},
		Queries: []sim.Query{{Name: "intranet.corp.example", Type: "A"}, {Name: "git.corp.example", Type: "A"}, {Name: "huge.corp.example", Type: "A"}},
		Policy:  pol,
		Window:  90 * time.Second,
		Now:     clock.Now,
		Intro:   []string{"Both resolvers are SIMULATED on this computer."},
	}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()

	if code, _ := get(t, srv.URL+"/healthz"); code != http.StatusServiceUnavailable {
		t.Fatalf("healthz before first round: %d, want 503", code)
	}
	for i := 0; i < 3; i++ {
		clock.Set(t0.Add(time.Duration(i*30) * time.Second))
		m.Round(context.Background())
	}

	_, metrics := get(t, srv.URL+"/metrics")
	for _, want := range []string{
		`dnsrel_rounds_total 3`,
		`dnsrel_worst_severity 4`,
		`class="UNEXPECTED_DIFFERENCE",severity="HIGH"} 4`,
		`qname="intranet.corp.example.",qtype="A",vantage_a="office",vantage_b="vpn",class="DECLARED_SPLIT_HORIZON",severity="OK"} 0`,
		`dnsrel_findings{class="UNEXPECTED_DIFFERENCE"} 1`,
		`dnsrel_probe_success{vantage="vpn",resolver="` + vpn + `",qname="huge.corp.example.",qtype="A",outcome="answer"} 1`,
		`dnsrel_probe_answers{vantage="office",resolver="` + office + `",qname="huge.corp.example.",qtype="A",outcome="answer"} 100`,
		`dnsrel_probe_udp_truncated{vantage="office",resolver="` + office + `",qname="huge.corp.example.",qtype="A",outcome="answer"} 1`,
		`dnsrel_probe_udp_truncated{vantage="office",resolver="` + office + `",qname="git.corp.example.",qtype="A",outcome="answer"} 0`,
		`# TYPE dnsrel_finding gauge`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	if t.Failed() {
		t.Log(metrics)
	}

	// Window: 3 rounds × 3 names × 2 vantages = 18, all within 90 s of t0+60s.
	if !strings.Contains(metrics, "dnsrel_window_observations 18") {
		t.Errorf("expected 18 observations in window")
	}
	clock.Set(t0.Add(150 * time.Second))
	m.Round(context.Background())
	_, metrics = get(t, srv.URL+"/metrics")
	// Kept: rounds at t0+60s, t0+150s (t0 and t0+30s fall outside 90 s).
	if !strings.Contains(metrics, "dnsrel_window_observations 12") {
		t.Errorf("window pruning: want 12 observations\n%s", grep(metrics, "window"))
	}

	_, report := get(t, srv.URL+"/report")
	if !strings.Contains(report, "UNEXPECTED_DIFFERENCE") || !strings.Contains(report, "git.corp.example.") {
		t.Errorf("text report lacks the git finding:\n%s", report)
	}
	_, page := get(t, srv.URL+"/")
	if !strings.Contains(page, `<span class="sev HIGH">HIGH</span>`) || !strings.Contains(page, "/metrics") {
		t.Errorf("html page lacks the findings table")
	}
	// A beginner sees what the page means, and that the demo is simulated.
	for _, want := range []string{"What this means", "Both resolvers are SIMULATED", "1 HIGH"} {
		if !strings.Contains(page, want) || !strings.Contains(report, strings.ReplaceAll(want, "What this means", "WHAT THIS MEANS")) {
			t.Errorf("page or /report lacks %q", want)
		}
	}
	if code, js := get(t, srv.URL+"/report.json"); code != 200 || !strings.Contains(js, `"class": "DECLARED_SPLIT_HORIZON"`) {
		t.Errorf("report.json: %d %s", code, js[:min(200, len(js))])
	}
	if code, _ := get(t, srv.URL+"/healthz"); code != 200 {
		t.Errorf("healthz after rounds: %d", code)
	}
}

func TestSuccessNeedsDefinitiveAnswer(t *testing.T) {
	for out, want := range map[probe.Outcome]bool{
		probe.OutcomeAnswer: true, probe.OutcomeNoData: true, probe.OutcomeNXDomain: true,
		probe.OutcomeServFail: false, probe.OutcomeRefused: false, probe.OutcomeTimeout: false, probe.OutcomeError: false,
	} {
		if got := Success(probe.Result{Outcome: out}); got != want {
			t.Errorf("%s: got %v want %v", out, got, want)
		}
	}
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func grep(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
