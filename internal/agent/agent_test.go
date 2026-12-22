package agent

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/compare"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/serve"
	"dnsrel/internal/sim"
)

const token = "test-token-0123456789"

func startSim(t *testing.T, def sim.ResolverDef) string {
	t.Helper()
	r, err := sim.NewResolver(def, "corp.example.", sim.NewFakeClock(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return r.Addr()
}

func sites(t *testing.T) (office, vpn string) {
	office = startSim(t, sim.ResolverDef{Vantage: "office", Records: []sim.RecordDef{
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.10.0.30"},
		{Name: "mail.corp.example", Type: "A", TTL: 60, Data: "10.10.0.80"}}})
	vpn = startSim(t, sim.ResolverDef{Vantage: "vpn", Records: []sim.RecordDef{
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.99.0.30"},
		{Name: "mail.corp.example", Type: "A", TTL: 60, Data: "10.10.0.80"}}})
	return
}

var queries = []sim.Query{{Name: "git.corp.example", Type: "A"}, {Name: "mail.corp.example", Type: "A"}}

// Two agents at two "sites" push to one collector over HTTPS (trusting the
// collector's certificate through -ca); the collector compares them.
func TestAgentsPushToCollector(t *testing.T) {
	officeAddr, vpnAddr := sites(t)
	m := &serve.Monitor{Policy: policy.Empty(), IngestToken: token, AllowedVantages: map[string]bool{"office": true, "vpn": true}}
	srv := httptest.NewTLSServer(m.Handler())
	defer srv.Close()

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ca)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct{ v, addr string }{{"office", officeAddr}, {"vpn", vpnAddr}} {
		a := &Agent{Prober: probe.Prober{Vantage: s.v, Resolver: s.addr, Timeout: time.Second}, Queries: queries,
			URL: srv.URL, Token: token, Client: client}
		for i := 0; i < 2; i++ {
			if n, err := a.Round(context.Background()); err != nil || n != 2 {
				t.Fatalf("%s round %d: n=%d err=%v", s.v, i, n, err)
			}
		}
	}
	rep := m.Report()
	got := map[string]compare.Class{}
	for _, f := range rep.Findings {
		got[f.QName] = f.Class
	}
	if got["git.corp.example."] != compare.ClassUnexpected || got["mail.corp.example."] != compare.ClassMatch {
		t.Fatalf("collector findings: %v", got)
	}
	resp, err := client.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{"dnsrel_ingested_observations_total 8", `dnsrel_vantage_last_seen_timestamp_seconds{vantage="vpn",source="agent"}`, "dnsrel_worst_severity 4"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestIngestRejectsBadRequests(t *testing.T) {
	m := &serve.Monitor{Policy: policy.Empty(), IngestToken: token, AllowedVantages: map[string]bool{"office": true}}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()
	good := `{"schema":1,"observed_at":"2026-12-12T09:00:00Z","vantage":"office","resolver":"x","qname":"a.corp.example.","qtype":"A","outcome":"answer","answers":[{"name":"a.corp.example.","type":"A","ttl":60,"data":"10.0.0.1"}]}` + "\n"
	cases := []struct {
		name, auth, body string
		method           string
		want             int
	}{
		{"no token", "", good, "POST", 401},
		{"wrong token", "Bearer nope-nope-nope-nope", good, "POST", 401},
		{"GET", "Bearer " + token, "", "GET", 405},
		{"not JSON", "Bearer " + token, "hello\n", "POST", 400},
		{"vantage not allowed", "Bearer " + token, strings.Replace(good, `"office"`, `"mallory"`, 1), "POST", 400},
		{"missing qname", "Bearer " + token, strings.Replace(good, `"qname":"a.corp.example.",`, "", 1), "POST", 400},
		{"ok", "Bearer " + token, good, "POST", 200},
	}
	for _, c := range cases {
		req, _ := http.NewRequest(c.method, srv.URL+"/ingest", strings.NewReader(c.body))
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
	// Ingest disabled without a token.
	off := httptest.NewServer((&serve.Monitor{Policy: policy.Empty()}).Handler())
	defer off.Close()
	resp, err := http.Post(off.URL+"/ingest", "application/x-ndjson", strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Error("/ingest must be disabled without -ingest-token")
	}
}

// While the collector is down, observations are kept and delivered later.
func TestBacklogSurvivesCollectorOutage(t *testing.T) {
	officeAddr, _ := sites(t)
	m := &serve.Monitor{Policy: policy.Empty(), IngestToken: token}
	h := m.Handler()
	up := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	a := &Agent{Prober: probe.Prober{Vantage: "office", Resolver: officeAddr, Timeout: time.Second}, Queries: queries, URL: srv.URL, Token: token}
	for i := 0; i < 2; i++ {
		if _, err := a.Round(context.Background()); err == nil {
			t.Fatal("push should fail while the collector is down")
		}
	}
	if p, d := a.Pending(); p != 4 || d != 0 {
		t.Fatalf("pending %d dropped %d, want 4 and 0", p, d)
	}
	up = true
	if n, err := a.Round(context.Background()); err != nil || n != 6 {
		t.Fatalf("after recovery: n=%d err=%v, want 6 delivered", n, err)
	}
	if p, _ := a.Pending(); p != 0 {
		t.Errorf("pending %d after delivery", p)
	}
}

// Per-site re-ask: an agent's answer disagrees with the collector's local
// vantage. The collector tells the agent which names to re-ask and re-asks
// them locally at the same time; the comparison pairs both series by time,
// so a remote site gets the same reproduced / intermittent / one-off verdict
// as two local vantages.
func TestAgentPerSiteReask(t *testing.T) {
	rec := func(n, ip string) sim.RecordDef {
		return sim.RecordDef{Name: n + ".corp.example", Type: "A", TTL: 60, Data: ip}
	}
	office := startSim(t, sim.ResolverDef{Vantage: "office", Records: []sim.RecordDef{
		rec("git", "10.10.0.30"), rec("pool", "10.10.0.95"), rec("blip", "10.10.0.96"), rec("mail", "10.10.0.80")}})
	vpn := startSim(t, sim.ResolverDef{Vantage: "vpn", Records: []sim.RecordDef{
		rec("git", "10.99.0.30"), rec("mail", "10.10.0.80")},
		Sequences: []sim.Sequence{
			{Name: "pool.corp.example", Type: "A", TTL: 60, Data: []string{"10.99.0.95", "10.10.0.95"}, Cycle: true},
			{Name: "blip.corp.example", Type: "A", TTL: 60, Data: []string{"10.99.0.96", "10.10.0.96"}}}})
	qs := []sim.Query{{Name: "git.corp.example", Type: "A"}, {Name: "pool.corp.example", Type: "A"},
		{Name: "blip.corp.example", Type: "A"}, {Name: "mail.corp.example", Type: "A"}}
	m := &serve.Monitor{Policy: policy.Empty(), IngestToken: token, Queries: qs, Recheck: 3, RecheckGap: 20 * time.Millisecond,
		Probers: []probe.Prober{{Vantage: "office", Resolver: office, Timeout: time.Second}}}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()
	m.Round(context.Background())

	a := &Agent{Prober: probe.Prober{Vantage: "vpn", Resolver: vpn, Timeout: time.Second}, Queries: qs,
		URL: srv.URL, Token: token, Recheck: 3, RecheckGap: 20 * time.Millisecond}
	n, err := a.Round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m.WaitReasks()
	// 4 names + 3 disagreeing names x 3 re-asks.
	if n != 4+9 {
		t.Errorf("agent pushed %d observations, want 13", n)
	}
	got := map[string]compare.Class{}
	notes := map[string]string{}
	for _, f := range m.Report().Findings {
		got[f.QName] = f.Class
		notes[f.QName] = strings.Join(f.Interpretation, " ")
	}
	want := map[string]compare.Class{
		"git.corp.example.":  compare.ClassUnexpected,
		"pool.corp.example.": compare.ClassIntermittent,
		"blip.corp.example.": compare.ClassTransient,
		"mail.corp.example.": compare.ClassMatch,
	}
	for name, c := range want {
		if got[name] != c {
			t.Errorf("%s: %s, want %s (%s)", name, got[name], c, notes[name])
		}
	}
	if !strings.Contains(notes["git.corp.example."], "reproduced 3/3") {
		t.Errorf("git should be reproduced 3/3: %s", notes["git.corp.example."])
	}
	if !strings.Contains(notes["pool.corp.example."], "reproduced 1/3") {
		t.Errorf("pool should be reproduced 1/3: %s", notes["pool.corp.example."])
	}
}

// With NXZone set, the agent also pushes the missing-name check; the
// collector reports a rewriting site without pairing the random name.
func TestAgentPushesMissingNameCheck(t *testing.T) {
	addr := startSim(t, sim.ResolverDef{Vantage: "isp", NXRewrite: "203.0.113.9", Records: []sim.RecordDef{
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.10.0.30"}}})
	m := &serve.Monitor{Policy: policy.Empty(), IngestToken: token}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()
	a := &Agent{Prober: probe.Prober{Vantage: "isp", Resolver: addr, Timeout: time.Second},
		Queries: []sim.Query{{Name: "git.corp.example", Type: "A"}}, URL: srv.URL, Token: token, NXZone: "corp.example"}
	if n, err := a.Round(context.Background()); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	var got []compare.Finding
	for _, f := range m.Report().Findings {
		if f.Class == compare.ClassNXRewriting {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].VantageA != "isp" || got[0].VantageB != "" {
		t.Fatalf("%+v", m.Report().Findings)
	}
}
