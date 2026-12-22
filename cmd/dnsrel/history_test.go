package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/compare"
)

// serve -history appends to the file across restarts, and "dnsrel history"
// reads it back for the operator.
func TestHistoryFileAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.jsonl")
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	git := compare.Report{Findings: []compare.Finding{{QName: "git.corp.example.", QType: "A",
		VantageA: "office", VantageB: "vpn", Class: compare.ClassUnexpected, Severity: compare.SevHigh}}}

	h, f, err := openHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Update(git, t0); err != nil {
		t.Fatal(err)
	}
	f.Close()

	h, f, err = openHistory(path) // restart
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Open()) != 1 {
		t.Fatalf("open episodes after restart: %d", len(h.Open()))
	}
	h.Update(git, t0.Add(10*time.Minute))
	h.Update(compare.Report{}, t0.Add(11*time.Minute))
	f.Close()

	var out bytes.Buffer
	if err := cmdHistory([]string{path}, &out); err != nil {
		t.Fatal(err)
	}
	want := "HIGH   git.corp.example. A, office vs vpn: UNEXPECTED_DIFFERENCE from 2026-12-12T09:00:00Z to 2026-12-12T09:10:00Z (10m0s)"
	if !strings.Contains(out.String(), "Open (0)") || !strings.Contains(out.String(), want) {
		t.Fatalf("history output:\n%s\nwant line:\n%s", out.String(), want)
	}
}
