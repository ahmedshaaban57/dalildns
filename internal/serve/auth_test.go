package serve

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/history"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// With -view-token every page needs the token (Bearer for Prometheus,
// Basic password for a browser); /healthz stays open and /ingest keeps
// its own token.
func TestViewTokenProtectsPages(t *testing.T) {
	const view, ingest = "view-token-0123456789", "ingest-token-0123456789"
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	m := &Monitor{Policy: policy.Empty(), ViewToken: view, IngestToken: ingest,
		Now: func() time.Time { return t0 }, History: history.New(nil)}
	m.Add([]probe.Result{obsAt("office", "10.10.0.30", t0), obsAt("vpn", "10.99.0.30", t0)}, t0)
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()

	do := func(method, path string, set func(*http.Request), body string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if set != nil {
			set(req)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	bearer := func(tok string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
	}
	basic := func(pass string) func(*http.Request) {
		return func(r *http.Request) { r.SetBasicAuth("ahmed", pass) }
	}

	for _, p := range []string{"/", "/metrics", "/report", "/report.json", "/history.json"} {
		res := do("GET", p, nil, "")
		if res.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Basic") {
			t.Errorf("%s without token: %d %q, want 401 with a Basic challenge", p, res.StatusCode, res.Header.Get("WWW-Authenticate"))
		}
		for name, set := range map[string]func(*http.Request){
			"wrong bearer": bearer("nope"), "wrong basic": basic("nope"), "ingest token": bearer(ingest),
		} {
			if res := do("GET", p, set, ""); res.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s with %s: %d, want 401", p, name, res.StatusCode)
			}
		}
		for name, set := range map[string]func(*http.Request){"bearer": bearer(view), "basic": basic(view)} {
			if res := do("GET", p, set, ""); res.StatusCode != http.StatusOK {
				t.Errorf("%s with %s: %d, want 200", p, name, res.StatusCode)
			}
		}
	}
	if res := do("GET", "/healthz", nil, ""); res.StatusCode != http.StatusOK {
		t.Errorf("/healthz: %d, want 200 without a token", res.StatusCode)
	}
	line := `{"schema":1,"observed_at":"2026-12-12T09:00:00Z","vantage":"branch","resolver":"10.0.0.53:53","qname":"git.corp.example.","qtype":"A","outcome":"answer","rcode":"NOERROR","answers":[{"name":"git.corp.example.","type":"A","ttl":60,"data":"10.10.0.30"}]}` + "\n"
	if res := do("POST", "/ingest", bearer(ingest), line); res.StatusCode != http.StatusOK {
		t.Errorf("/ingest with the ingest token: %d, want 200", res.StatusCode)
	}
	if res := do("POST", "/ingest", bearer(view), line); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/ingest with the view token: %d, want 401", res.StatusCode)
	}

	// Without a view token the pages stay open, as before.
	open := httptest.NewServer((&Monitor{Policy: policy.Empty()}).Handler())
	defer open.Close()
	if res, err := open.Client().Get(open.URL + "/metrics"); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("open /metrics: %v %v", res, err)
	}
}
