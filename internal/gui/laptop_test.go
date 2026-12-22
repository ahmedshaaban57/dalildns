package gui

import (
	"strings"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

func TestLaptopVerdicts(t *testing.T) {
	obs, err := probe.ReadFiles("../compare/testdata/laptop-router-drops-cname.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	v := Summarize(compare.Run(obs, nil), nil)
	if v.Color != "yellow" || v.Headline != "1 problem: router doesn't answer names that don't exist" {
		t.Errorf("router: %+v", v)
	}
	if obs, err = probe.ReadFiles("../compare/testdata/laptop-vpndns-servfail.jsonl"); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range Summarize(compare.Run(obs, nil), nil).Problems {
		found = found || strings.HasPrefix(p.Text, "vpndns replies with an error for names that don't exist")
	}
	if !found {
		t.Error("vpndns: the error reply is not described")
	}
}

func TestSkippedComparisonIsNotGreen(t *testing.T) {
	rep := compare.Report{NotCompared: []compare.NotCompared{{QName: "a.example.", QType: "A", VantageA: "x", VantageB: "y"}}}
	if v := Summarize(rep, nil); v.Color == "green" || !strings.Contains(v.Headline, "Could not compare x and y for a.example") {
		t.Errorf("%+v", v)
	}
	if v := Summarize(compare.Report{}, nil); v.Color == "green" {
		t.Errorf("empty report: %+v", v)
	}
}
