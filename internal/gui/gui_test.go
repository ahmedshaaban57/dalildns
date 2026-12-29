package gui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

func testApp() *App {
	a := New(context.Background())
	a.Port = "9553"
	a.Hosts = nil // the hosts file of the computer running the tests must not matter
	a.Resolvers = func() ([]probe.Candidate, error) { return []probe.Candidate{{Addr: "192.168.1.1:53"}}, nil }
	a.Gateways = func() ([]probe.Gateway, error) { return []probe.Gateway{{IP: "192.168.1.1"}}, nil }
	return a
}

func do(a *App, method, path, host, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = host
	if token != "" {
		r.Header.Set("X-Dnsrel-Token", token)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

func TestSetupShape(t *testing.T) {
	a := testApp()
	w := do(a, "GET", "/api/setup", "127.0.0.1:9553", "", "")
	var s Setup
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || w.Code != 200 {
		t.Fatalf("%d %v %s", w.Code, err, w.Body)
	}
	kinds := map[string]bool{}
	for _, x := range s.Servers {
		kinds[x.Kind] = true
		if x.ID == "" || x.Label == "" || x.Addr == "" {
			t.Errorf("incomplete %+v", x)
		}
	}
	for _, k := range []string{"system", "router", "cloudflare", "google", "doh"} {
		if !kinds[k] {
			t.Errorf("no %s server", k)
		}
	}
	if len(s.CommonNames) != 10 || s.CommonNames[0] != "google.com" {
		t.Errorf("common names %v", s.CommonNames)
	}
	// The router and system DNS are the same address here: not selected twice.
	if len(s.Default) < 2 {
		t.Errorf("default %v", s.Default)
	}
	if s.Default[len(s.Default)-1] != "doh" {
		t.Errorf("the encrypted server is not picked by default: %v", s.Default)
	}
	if s.Servers[0].Label != "This computer's DNS (192.168.1.1)" {
		t.Errorf("label %q", s.Servers[0].Label)
	}
}

func TestSetupDetectionErrorsAreNotes(t *testing.T) {
	a := testApp()
	a.Resolvers = func() ([]probe.Candidate, error) { return nil, errors.New("boom") }
	a.Gateways = func() ([]probe.Gateway, error) { return nil, errors.New("boom") }
	w := do(a, "GET", "/api/setup", "localhost:9553", "", "")
	var s Setup
	json.Unmarshal(w.Body.Bytes(), &s)
	if w.Code != 200 || len(s.Notes) != 2 || len(s.Default) < 2 {
		t.Fatalf("%d %+v", w.Code, s)
	}
}

func TestCheckValidation(t *testing.T) {
	a := testApp()
	tok := a.Token()
	cases := map[string]string{
		"bad name":      `{"names":["bad name!"],"servers":[{"label":"a","addr":"1.1.1.1"},{"label":"b","addr":"8.8.8.8"}],"rounds":1}`,
		"no names":      `{"names":[],"servers":[{"label":"a","addr":"1.1.1.1"},{"label":"b","addr":"8.8.8.8"}],"rounds":1}`,
		"one server":    `{"names":["a.com"],"servers":[{"label":"a","addr":"1.1.1.1"}],"rounds":1}`,
		"bad address":   `{"names":["a.com"],"servers":[{"label":"a","addr":"nope"},{"label":"b","addr":"8.8.8.8"}],"rounds":1}`,
		"hostname addr": `{"names":["a.com"],"servers":[{"label":"a","addr":"dns.example"},{"label":"b","addr":"8.8.8.8"}],"rounds":1}`,
		"bad rounds":    `{"names":["a.com"],"servers":[{"label":"a","addr":"1.1.1.1"},{"label":"b","addr":"8.8.8.8"}],"rounds":9}`,
		"not json":      `x`,
	}
	for n, body := range cases {
		w := do(a, "POST", "/api/check", "127.0.0.1:9553", tok, body)
		if w.Code != 400 {
			t.Errorf("%s: code %d %s", n, w.Code, w.Body)
		}
		var e map[string]string
		json.Unmarshal(w.Body.Bytes(), &e)
		if e["error"] == "" {
			t.Errorf("%s: no plain message", n)
		}
	}
	var names []string
	for i := 0; i < 51; i++ {
		names = append(names, "n"+strings.Repeat("x", i)+".com")
	}
	if _, err := (CheckRequest{Names: names, Servers: []Server{{Label: "a", Addr: "1.1.1.1"}, {Label: "b", Addr: "8.8.8.8"}}, Rounds: 1}).Validate(); err == nil {
		t.Errorf("51 names accepted")
	}
	if _, err := (CheckRequest{Names: names[:50], Servers: []Server{{Label: "a", Addr: "1.1.1.1"}, {Label: "b", Addr: "8.8.8.8"}}, Rounds: 1}).Validate(); err != nil {
		t.Errorf("50 names rejected: %v", err)
	}
}

func TestHostAndTokenChecks(t *testing.T) {
	a := testApp()
	body := `{"names":["a.com"],"servers":[{"label":"a","addr":"nope"},{"label":"b","addr":"8.8.8.8"}],"rounds":1}`
	for _, h := range []string{"evil.example:9553", "127.0.0.1:1", "127.0.0.1", "attacker.com"} {
		if w := do(a, "GET", "/api/setup", h, "", ""); w.Code != 403 {
			t.Errorf("host %q: %d", h, w.Code)
		}
	}
	if w := do(a, "GET", "/", "localhost:9553", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), a.Token()) {
		t.Errorf("page: %d", w.Code)
	}
	if w := do(a, "POST", "/api/check", "127.0.0.1:9553", "", body); w.Code != 403 {
		t.Errorf("no token: %d", w.Code)
	}
	if w := do(a, "POST", "/api/check", "127.0.0.1:9553", "wrong", body); w.Code != 403 {
		t.Errorf("wrong token: %d", w.Code)
	}
	if w := do(a, "POST", "/api/check", "127.0.0.1:9553", a.Token(), body); w.Code != 400 {
		t.Errorf("right token reaches validation: %d", w.Code)
	}
}

func TestPageHasNoInlineHandlersOrExternalFiles(t *testing.T) {
	for _, s := range []string{pageSrc, appJS, i18nJS, styleCSS} {
		for _, bad := range []string{" onclick=", " onload=", " onerror=", "http://", "https://", "innerHTML", "eval("} {
			if strings.Contains(s, bad) {
				t.Errorf("found %q", bad)
			}
		}
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:9553": true, "localhost:1": true, "[::1]:9553": true, "0.0.0.0:9553": false, "192.168.1.5:9553": false, ":9553": false} {
		if IsLoopback(addr) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
	if err := Run(context.Background(), Options{Listen: "0.0.0.0:0"}, io.Discard); err == nil {
		t.Error("non-loopback listen accepted")
	}
}

// Windows can refuse a whole block of ports (Hyper-V, WSL); the page then opens
// on any free one.
func TestListenWhenEveryPortIsRefused(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	p := first.Addr().(*net.TCPAddr).Port
	for i := 1; i <= 10; i++ {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p+i)); err == nil {
			defer l.Close()
		} // else someone else holds it, which is just as good
	}
	opened := make(chan string, 1)
	old := OpenBrowser
	OpenBrowser = func(u string) error { opened <- u; return nil }
	defer func() { OpenBrowser = old }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() { done <- Run(ctx, Options{Listen: first.Addr().String(), Open: true}, &out) }()
	var u string
	select {
	case u = <-opened:
	case err := <-done:
		t.Fatalf("did not start: %v", err)
	}
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cancel()
	<-done
	if resp.StatusCode != 200 || !strings.Contains(out.String(), u) {
		t.Errorf("%s: status %d, printed %q", u, resp.StatusCode, out.String())
	}
}

func TestListenSkipsBusyPort(t *testing.T) {
	l1, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Close()
	l2, err := Listen(l1.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if l1.Addr().String() == l2.Addr().String() {
		t.Error("same port twice")
	}
}

func startSim(t *testing.T, vantage string, recs []sim.RecordDef) string {
	t.Helper()
	r, err := sim.NewResolver(sim.ResolverDef{Vantage: vantage, Records: recs}, "corp.example.", sim.NewFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return r.Addr()
}

func TestFullJobAgainstSimulators(t *testing.T) {
	office := startSim(t, "office", []sim.RecordDef{
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.10.0.30"},
		{Name: "mail.corp.example", Type: "A", TTL: 60, Data: "10.10.0.80"}})
	vpn := startSim(t, "vpn", []sim.RecordDef{
		{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.99.0.30"},
		{Name: "mail.corp.example", Type: "A", TTL: 60, Data: "10.10.0.80"}})
	a := testApp()
	a.Interval, a.Timeout, a.Tries, a.RecheckGap, a.NXZone = 10*time.Millisecond, 300*time.Millisecond, 1, time.Millisecond, "corp.example"
	ts := httptest.NewServer(a.Handler())
	defer ts.Close()
	a.Port = strings.TrimPrefix(ts.URL, "http://127.0.0.1:")

	body := `{"names":["git.corp.example","mail.corp.example"],"servers":[{"label":"Office","addr":"` + office + `"},{"label":"VPN","addr":"` + vpn + `"}],"rounds":2}`
	req, _ := http.NewRequest("POST", ts.URL+"/api/check", strings.NewReader(body))
	req.Header.Set("X-Dnsrel-Token", a.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var started map[string]string
	json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()
	if resp.StatusCode != 200 || started["job"] == "" {
		t.Fatalf("start: %d %v", resp.StatusCode, started)
	}
	var out struct {
		State   string
		Verdict Verdict
		Rows    []Row
		Report  struct{ Findings []struct{ Class string } }
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		r, err := http.Get(ts.URL + "/api/job/" + started["job"])
		if err != nil {
			t.Fatal(err)
		}
		out.State = ""
		json.NewDecoder(r.Body).Decode(&out)
		r.Body.Close()
		if out.State != "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if out.State != "done" {
		t.Fatalf("state %q", out.State)
	}
	if out.Verdict.Color != "red" || len(out.Verdict.Problems) == 0 || !strings.Contains(out.Verdict.Problems[0].Text, "git.corp.example") {
		t.Errorf("verdict %+v", out.Verdict)
	}
	if len(out.Rows) != 4 {
		t.Errorf("rows %+v", out.Rows)
	}
	for _, f := range []string{"report.html", "report.md", "report.json"} {
		r, err := http.Get(ts.URL + "/api/job/" + started["job"] + "/" + f)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 200 || len(b) < 100 {
			t.Errorf("%s: %d", f, r.StatusCode)
		}
	}
	// A second check right after is fine; a concurrent one gets 409.
	a.mu.Lock()
	a.jobs["99"] = &job{ID: "99", State: "running"}
	a.mu.Unlock()
	if w := do(a, "POST", "/api/check", "127.0.0.1:"+a.Port, a.Token(), body); w.Code != 409 {
		t.Errorf("concurrent: %d %s", w.Code, w.Body)
	}
}

// Both languages must have the same sentences, and every key the page uses.
func TestTranslationsAreComplete(t *testing.T) {
	en, ar, ok := strings.Cut(i18nJS, "\n    ar: {")
	if !ok {
		t.Fatal("no Arabic block")
	}
	ar, _, _ = strings.Cut(ar, "\n    }\n")
	keyRE := regexp.MustCompile(`(?:^|[{,]\s+)"?([A-Za-z][\w-]*)"?: "`)
	keys := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, l := range strings.Split(s, "\n") {
			for _, x := range keyRE.FindAllStringSubmatch(strings.TrimSpace(l), -1) {
				m[x[1]] = true
			}
		}
		return m
	}
	e, a := keys(en), keys(ar)
	if len(e) < 100 {
		t.Fatalf("only %d English keys found", len(e))
	}
	for k := range e {
		if !a[k] {
			t.Errorf("%s has no Arabic text", k)
		}
	}
	for k := range a {
		if !e[k] {
			t.Errorf("%s has no English text", k)
		}
	}
	for _, m := range regexp.MustCompile(`data-t="([^"]+)"|\bt\("([\w-]+)"\s*[,)]`).FindAllStringSubmatch(pageSrc+appJS, -1) {
		if k := m[1] + m[2]; !e[k] {
			t.Errorf("the page uses %q, which has no text", k)
		}
	}
}

func startJob(t *testing.T, a *App, body string) string {
	t.Helper()
	w := do(a, "POST", "/api/check", "127.0.0.1:9553", a.Token(), body)
	var s map[string]string
	json.Unmarshal(w.Body.Bytes(), &s)
	if w.Code != 200 || s["job"] == "" {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	return s["job"]
}

type jobView struct {
	State, Error string
	Practice     bool
	Asked, Total int
	Live         []Row
	Verdict      Verdict
}

func waitJob(t *testing.T, a *App, id string, until func(jobView) bool) jobView {
	t.Helper()
	for end := time.Now().Add(jobLimit); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		var v jobView
		json.Unmarshal(do(a, "GET", "/api/job/"+id, "127.0.0.1:9553", "", "").Body.Bytes(), &v)
		if until(v) {
			return v
		}
	}
	t.Fatal("timed out")
	return jobView{}
}

func TestPracticeCheckShowsThePlantedProblems(t *testing.T) {
	a := testApp()
	v := waitJob(t, a, startJob(t, a, `{"practice":true}`), func(v jobView) bool { return v.State != "running" })
	if v.State != "done" || !v.Practice || v.Asked != v.Total {
		t.Fatalf("%+v", v)
	}
	want := []string{
		practiceCafe + " gives a different address for bank.example than the other 2 servers",
		practiceCafe + " sends you to an address for names that don't exist",
		practiceHome + " did not answer school.example",
	}
	if v.Verdict.Color != "red" || len(v.Verdict.Problems) != len(want) {
		t.Fatalf("%+v", v.Verdict)
	}
	for _, w := range want {
		found := false
		for _, p := range v.Verdict.Problems {
			found = found || strings.HasPrefix(p.Text, w)
		}
		if !found {
			t.Errorf("missing %q in %+v", w, v.Verdict.Problems)
		}
	}
}

func TestLiveProgressAndStop(t *testing.T) {
	a := testApp()
	a.Interval, a.Timeout, a.Tries = time.Minute, 200*time.Millisecond, 1
	recs := []sim.RecordDef{{Name: "git.corp.example", Type: "A", TTL: 60, Data: "10.10.0.30"}}
	a.NXZone = "corp.example"
	id := startJob(t, a, `{"names":["git.corp.example"],"servers":[{"label":"A","addr":"`+startSim(t, "a", recs)+`"},{"label":"B","addr":"`+startSim(t, "b", recs)+`"}],"rounds":3}`)
	v := waitJob(t, a, id, func(v jobView) bool { return v.Asked == 2 })
	if v.State != "running" || v.Total != 6 || len(v.Live) != 2 || v.Live[0].State != "answer" || v.Live[0].Addresses[0] != "10.10.0.30" {
		t.Errorf("live view: %+v", v)
	}
	if w := do(a, "GET", "/api/job/"+id+"/cancel", "127.0.0.1:9553", "", ""); w.Code != 405 {
		t.Errorf("GET cancel: %d", w.Code)
	}
	if w := do(a, "POST", "/api/job/"+id+"/cancel", "127.0.0.1:9553", "", ""); w.Code != 403 {
		t.Errorf("cancel without token: %d", w.Code)
	}
	if w := do(a, "POST", "/api/job/"+id+"/cancel", "127.0.0.1:9553", a.Token(), ""); w.Code != 200 {
		t.Errorf("cancel: %d", w.Code)
	}
	if v = waitJob(t, a, id, func(v jobView) bool { return v.State != "running" }); v.State != "failed" || v.Error != "Stopped." {
		t.Errorf("after stop: %+v", v)
	}
}

func TestBadInputNamesThePageText(t *testing.T) {
	a := testApp()
	i18n, err := os.ReadFile("i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	ok := `{"label":"b","addr":"8.8.8.8"}`
	for _, c := range []struct{ body, key, value string }{
		{`{"names":["a.com"],"servers":[{"label":"a","addr":"999.1.1.1"},` + ok + `],"rounds":1}`, "eAddr", "999.1.1.1"},
		{`{"names":["a.com"],"servers":[{"label":"a","addr":"0.0.0.0"},` + ok + `],"rounds":1}`, "eAddr", "0.0.0.0"},
		{`{"names":["a.com"],"servers":[{"label":"a","addr":"1.1.1.1:0"},` + ok + `],"rounds":1}`, "eAddr", "1.1.1.1:0"},
		{`{"names":["bad name!"],"servers":[` + ok + `],"rounds":1}`, "eName", "bad name!"},
		{`{"names":[],"servers":[` + ok + `],"rounds":1}`, "eNames", ""},
		{`{"names":["a.com"],"servers":[` + ok + `],"rounds":1}`, "eServers", ""},
	} {
		w := do(a, "POST", "/api/check", "127.0.0.1:9553", a.Token(), c.body)
		var e map[string]string
		json.Unmarshal(w.Body.Bytes(), &e)
		if w.Code != 400 || e["key"] != c.key || e["value"] != c.value {
			t.Errorf("%s: code %d, reply %v", c.body, w.Code, e)
		}
		if n := strings.Count(string(i18n), " "+c.key+": "); n != 2 {
			t.Errorf("%s has %d texts in i18n.js, want English and Arabic", c.key, n)
		}
	}
	for in, want := range map[string]string{"9.9.9.9": "9.9.9.9:53", "192.168.1.1:5353": "192.168.1.1:5353", "::1": "[::1]:53", "[2620:fe::fe]": "[2620:fe::fe]:53", "[fe80::1%eth0]:5353": "[fe80::1%eth0]:5353"} {
		if got, err := normAddr(in); err != nil || got != want {
			t.Errorf("normAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
