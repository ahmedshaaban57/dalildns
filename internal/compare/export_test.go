package compare

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func exportReport() Report {
	t0 := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	mk := func(v, ip string) probe.Result {
		return probe.Result{Schema: 1, ObservedAt: t0, Vantage: v, Resolver: v + ":53", QName: "git.corp.example.", QType: "A",
			Outcome: probe.OutcomeAnswer, RCode: "NOERROR", Answers: []probe.Record{{Name: "git.corp.example.", Type: "A", TTL: 60, Data: ip}}}
	}
	evil := mk("office", "10.10.0.30")
	evil.Vantage = "office<script>|x"
	return Run([]probe.Result{evil, mk("vpn", "10.99.0.30")}, policy.Empty())
}

func TestWriteMarkdown(t *testing.T) {
	var b bytes.Buffer
	if err := WriteMarkdown(&b, exportReport()); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, want := range []string{"# DNS resolution comparison report", "| 1 | HIGH | UNEXPECTED_DIFFERENCE | `git.corp.example.` | A |",
		"10.99.0.30 (60)", `office&lt;script&gt;\|x`} {
		if !strings.Contains(s, want) {
			t.Errorf("markdown lacks %q:\n%s", want, s)
		}
	}
}

func TestWriteHTMLEscapes(t *testing.T) {
	var b bytes.Buffer
	if err := WriteHTML(&b, exportReport()); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	if strings.Contains(s, "<script>") {
		t.Fatal("vantage name was not escaped")
	}
	for _, want := range []string{"<!DOCTYPE html>", "UNEXPECTED_DIFFERENCE", "10.99.0.30 (60)", "office&lt;script&gt;|x"} {
		if !strings.Contains(s, want) {
			t.Errorf("html lacks %q", want)
		}
	}
}

// Every format opens with a plain-English guide: the caller's intro, what
// the severities mean and what this run found.
func TestReadingGuideInEveryFormat(t *testing.T) {
	r := exportReport()
	r.Intro = []string{"This is the offline DEMO with SIMULATED resolvers."}
	var txt, md, h bytes.Buffer
	WriteText(&txt, r)
	if err := WriteMarkdown(&md, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(&h, r); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"text": txt.String(), "markdown": md.String(), "html": h.String()} {
		for _, want := range []string{"SIMULATED resolvers", "Severity: HIGH", "1 finding(s), 1 HIGH and 0 MEDIUM"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	if i, j := strings.Index(txt.String(), "WHAT THIS MEANS"), strings.Index(txt.String(), "SUMMARY"); i < 0 || i > j {
		t.Errorf("text guide must come before the summary")
	}
	quiet := Run(nil, nil)
	if g := ReadingGuide(quiet); !strings.Contains(g[len(g)-1], "NOTHING WAS COMPARED") {
		t.Errorf("empty report guide: %q", g)
	}
}
