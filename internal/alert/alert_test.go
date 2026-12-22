package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsrel/internal/history"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/serve"
)

// A finding that opens and later closes in dnsrel serve reaches the webhook
// twice; a LOW finding below -alert-min MEDIUM does not.
func TestServeAlertsOnOpenAndClose(t *testing.T) {
	var mu sync.Mutex
	var got []Payload
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p Payload
		if err := json.Unmarshal(b, &p); err != nil {
			t.Errorf("bad payload %s", b)
		}
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}))
	defer hook.Close()
	wh := &Webhook{URL: hook.URL, MinSeverity: "MEDIUM"}
	var wg sync.WaitGroup
	t0 := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	now := t0
	m := &serve.Monitor{Policy: policy.Empty(), History: history.New(io.Discard), Now: func() time.Time { return now },
		Alert: func(evs []history.Event) { defer wg.Done(); wh.Send(context.Background(), evs) }}
	obs := func(at time.Time, v, ip string) probe.Result {
		return probe.Result{Schema: 1, ObservedAt: at, Vantage: v, Resolver: v + ":53", QName: "git.corp.example.", QType: "A",
			Outcome: probe.OutcomeAnswer, RCode: "NOERROR", Answers: []probe.Record{{Name: "git.corp.example.", Type: "A", TTL: 60, Data: ip}}}
	}
	wg.Add(1)
	m.Add([]probe.Result{obs(t0, "office", "10.10.0.30"), obs(t0, "vpn", "10.99.0.30")}, t0)
	wg.Wait()
	// Window moves on: only agreeing observations remain, the finding closes.
	m.Window = time.Minute
	now = t0.Add(5 * time.Minute)
	wg.Add(1)
	m.Add([]probe.Result{obs(now, "office", "10.10.0.30"), obs(now, "vpn", "10.10.0.30")}, now)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("%d webhook posts, want 2: %+v", len(got), got)
	}
	if got[0].Events[0].Event != "open" || !strings.Contains(got[0].Text, "UNEXPECTED_DIFFERENCE git.corp.example.") {
		t.Errorf("first post: %+v", got[0])
	}
	if got[1].Events[0].Event != "close" || !strings.Contains(got[1].Text, "resolved after 0s") {
		t.Errorf("second post: %+v", got[1])
	}
}

func TestFilterAndRetry(t *testing.T) {
	evs := []history.Event{{Event: "open", Severity: "LOW"}, {Event: "open", Severity: "HIGH"}}
	if n := len((&Webhook{MinSeverity: "medium"}).Filter(evs)); n != 1 {
		t.Errorf("MEDIUM filter kept %d", n)
	}
	if n := len((&Webhook{}).Filter(evs)); n != 2 {
		t.Errorf("default LOW filter kept %d", n)
	}
	if !ValidSeverity("high") || ValidSeverity("urgent") {
		t.Error("ValidSeverity")
	}
	calls := 0
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}
	}))
	defer hook.Close()
	if err := (&Webhook{URL: hook.URL}).Send(context.Background(), evs); err != nil || calls != 2 {
		t.Errorf("retry: err=%v calls=%d", err, calls)
	}
}

func TestTextSingleVantageHasNoVs(t *testing.T) {
	s := Text([]history.Event{{Event: "open", QName: "dnsrel-nx-*.com.", QType: "A", VantageA: "router", Class: "NXDOMAIN_REWRITING", Severity: "HIGH", Summary: "x"}})
	if !strings.Contains(s, "(router)") || strings.Contains(s, " vs ") {
		t.Errorf("%q", s)
	}
}
