package history

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/compare"
)

var t0 = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

func finding(name string, c compare.Class, sev compare.Severity) compare.Finding {
	return compare.Finding{QName: name, QType: "A", VantageA: "office", VantageB: "vpn", Class: c, Severity: sev, Summary: string(c) + " on " + name}
}

func rep(fs ...compare.Finding) compare.Report { return compare.Report{Findings: fs} }

func events(evs []Event) string {
	var s []string
	for _, e := range evs {
		s = append(s, e.Event+":"+e.QName+":"+e.Class)
	}
	return strings.Join(s, ",")
}

// A difference opens an episode, a class change is logged, and the first
// report without it closes the episode with the right first and last seen.
// Matches, order-only and declared split horizon never open one.
func TestEpisodeLifecycle(t *testing.T) {
	var buf bytes.Buffer
	h := New(&buf)
	quiet := []compare.Finding{
		finding("mail.corp.example.", compare.ClassMatch, compare.SevOK),
		finding("www.corp.example.", compare.ClassOrderOnly, compare.SevInfo),
		finding("intranet.corp.example.", compare.ClassDeclared, compare.SevOK),
	}
	steps := []struct {
		at   time.Duration
		rep  compare.Report
		want string
	}{
		{0, rep(append(quiet, finding("git.corp.example.", compare.ClassUnexpected, compare.SevHigh))...), "open:git.corp.example.:UNEXPECTED_DIFFERENCE"},
		{30 * time.Second, rep(append(quiet, finding("git.corp.example.", compare.ClassUnexpected, compare.SevHigh))...), ""},
		{60 * time.Second, rep(append(quiet, finding("git.corp.example.", compare.ClassIntermittent, compare.SevMedium))...), "change:git.corp.example.:INTERMITTENT_DIFFERENCE"},
		{90 * time.Second, rep(quiet...), "close:git.corp.example.:INTERMITTENT_DIFFERENCE"},
		{120 * time.Second, rep(quiet...), ""},
	}
	for i, s := range steps {
		evs, err := h.Update(s.rep, t0.Add(s.at))
		if err != nil {
			t.Fatal(err)
		}
		if got := events(evs); got != s.want {
			t.Fatalf("step %d: events %q, want %q", i, got, s.want)
		}
	}
	if n := len(h.Open()); n != 0 {
		t.Fatalf("%d open episodes, want 0", n)
	}
	closed := h.Closed()
	if len(closed) != 1 {
		t.Fatalf("%d closed episodes, want 1", len(closed))
	}
	e := closed[0]
	if !e.FirstSeen.Equal(t0) || !e.LastSeen.Equal(t0.Add(60*time.Second)) || !e.ClosedAt.Equal(t0.Add(90*time.Second)) {
		t.Fatalf("first %s last %s closed %s", e.FirstSeen, e.LastSeen, e.ClosedAt)
	}
	if strings.Join(e.Classes, ",") != "UNEXPECTED_DIFFERENCE,INTERMITTENT_DIFFERENCE" {
		t.Fatalf("classes %v", e.Classes)
	}
	if lines := strings.Count(buf.String(), "\n"); lines != 3 {
		t.Fatalf("history file has %d lines, want 3 (open, change, close):\n%s", lines, buf.String())
	}

	// Replaying the file gives the same closed episode.
	h2, err := Load(strings.NewReader(buf.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := h2.Closed()
	if len(r) != 1 || !r[0].FirstSeen.Equal(e.FirstSeen) || !r[0].LastSeen.Equal(e.LastSeen) || len(r[0].Classes) != 2 {
		t.Fatalf("replayed %+v, want %+v", r, e)
	}
}

// After a restart an episode that was open keeps its original first-seen
// time instead of starting again, and the next report closes it normally.
func TestRestartKeepsFirstSeen(t *testing.T) {
	var buf bytes.Buffer
	h := New(&buf)
	git := finding("git.corp.example.", compare.ClassUnexpected, compare.SevHigh)
	h.Update(rep(git), t0)
	h.Update(rep(git), t0.Add(time.Minute))

	h2, err := Load(bytes.NewReader(buf.Bytes()), &buf)
	if err != nil {
		t.Fatal(err)
	}
	since, ok := h2.Since("GIT.corp.example", "a", "office", "vpn")
	if !ok || !since.Equal(t0) {
		t.Fatalf("since %s %v, want %s", since, ok, t0)
	}
	evs, _ := h2.Update(rep(git), t0.Add(2*time.Hour))
	if len(evs) != 0 {
		t.Fatalf("restart re-opened the episode: %v", events(evs))
	}
	evs, _ = h2.Update(rep(), t0.Add(3*time.Hour))
	if events(evs) != "close:git.corp.example.:UNEXPECTED_DIFFERENCE" {
		t.Fatalf("events %s", events(evs))
	}
	if d := h2.Closed()[0].Duration(); d != 2*time.Hour {
		t.Fatalf("duration %s, want 2h", d)
	}
}

// A crash can cut the last line short; that line is skipped. A bad line
// in the middle is an error, so corruption is not silently ignored.
func TestLoadDamagedFile(t *testing.T) {
	var buf bytes.Buffer
	h := New(&buf)
	h.Update(rep(finding("git.corp.example.", compare.ClassUnexpected, compare.SevHigh)), t0)
	good := buf.String()
	if _, err := Load(strings.NewReader(good+`{"time":"2026-12-12T09:0`), nil); err != nil {
		t.Fatalf("truncated last line: %v", err)
	}
	if _, err := Load(strings.NewReader(`{"time":`+"\n"+good), nil); err == nil {
		t.Fatal("corrupt middle line was accepted")
	}
	if _, err := Load(strings.NewReader(`{"event":"reopen"}`+"\n"), nil); err == nil {
		t.Fatal("unknown event was accepted")
	}
}

func TestSingleVantageEpisodePrintsWithoutVs(t *testing.T) {
	h := New(&bytes.Buffer{})
	r := compare.Report{Findings: []compare.Finding{{QName: "dnsrel-nx-*.com.", QType: "A", VantageA: "router",
		Class: compare.ClassNXRewriting, Severity: compare.SevHigh, Summary: "s"}}}
	if _, err := h.Update(r, t0); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	WriteText(&b, h)
	if !strings.Contains(b.String(), "A, router: NXDOMAIN_REWRITING since") || strings.Contains(b.String(), "vs") {
		t.Errorf("%s", b.String())
	}
}
