package serve

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/history"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func obsAt(v, ip string, at time.Time) probe.Result {
	return probe.Result{Schema: 1, ObservedAt: at, Vantage: v, Resolver: v + "-resolver",
		QName: "git.corp.example.", QType: "A", Outcome: probe.OutcomeAnswer, RCode: "NOERROR",
		Answers: []probe.Record{{Name: "git.corp.example.", Type: "A", TTL: 60, Data: ip}}}
}

// With -history, serve records when the git difference started and when
// it ended (once the disagreeing observations left the window), shows the
// start time on the page and in /metrics, and lists the episode in
// /history.json.
func TestServeHistory(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	now := t0
	var file bytes.Buffer
	m := &Monitor{Policy: policy.Empty(), Window: 2 * time.Minute, Now: func() time.Time { return now },
		History: history.New(&file)}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()
	get := func(path string) string {
		res, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}

	for i := 0; i < 3; i++ {
		now = t0.Add(time.Duration(i) * 30 * time.Second)
		m.Add([]probe.Result{obsAt("office", "10.10.0.30", now), obsAt("vpn", "10.99.0.30", now)}, now)
	}
	if s, ok := m.History.Since("git.corp.example.", "A", "office", "vpn"); !ok || !s.Equal(t0) {
		t.Fatalf("since %s %v, want %s", s, ok, t0)
	}
	if body := get("/metrics"); !strings.Contains(body, `dnsrel_finding_first_seen_timestamp_seconds{qname="git.corp.example.",qtype="A",vantage_a="office",vantage_b="vpn"} `+itoa(t0.Unix())) {
		t.Fatalf("first-seen metric missing:\n%s", body)
	}
	if body := get("/"); !strings.Contains(body, "2026-12-12T09:00:00Z") {
		t.Fatal("page does not show when the finding started")
	}

	// The resolvers agree from 09:05; the old observations leave the
	// two-minute window and the episode closes.
	for i := 0; i < 3; i++ {
		now = t0.Add(5*time.Minute + time.Duration(i)*30*time.Second)
		m.Add([]probe.Result{obsAt("office", "10.10.0.30", now), obsAt("vpn", "10.10.0.30", now)}, now)
	}
	var hj struct {
		Open   []history.Episode `json:"open"`
		Closed []history.Episode `json:"closed"`
	}
	if err := json.Unmarshal([]byte(get("/history.json")), &hj); err != nil {
		t.Fatal(err)
	}
	if len(hj.Open) != 0 || len(hj.Closed) != 1 {
		t.Fatalf("open %d closed %d, want 0 and 1", len(hj.Open), len(hj.Closed))
	}
	e := hj.Closed[0]
	if e.Class != "UNEXPECTED_DIFFERENCE" || !e.FirstSeen.Equal(t0) || !e.LastSeen.Equal(t0.Add(time.Minute)) {
		t.Fatalf("episode %+v", e)
	}
	if !strings.Contains(get("/"), "Recently resolved") {
		t.Fatal("page has no resolved section")
	}
	if n := strings.Count(file.String(), "\n"); n != 2 {
		t.Fatalf("history file has %d events, want open and close:\n%s", n, file.String())
	}
	if m.HistoryError() != nil {
		t.Fatal(m.HistoryError())
	}
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
