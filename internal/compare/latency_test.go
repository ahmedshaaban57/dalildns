package compare

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// Router vs public resolver: the report shows each vantage's median and
// slowest answer time, counting only queries that were answered.
func TestVantageLatency(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	mk := func(v string, ms float64, out probe.Outcome) probe.Result {
		r := probe.Result{Schema: 1, ObservedAt: t0, Vantage: v, Resolver: v + ":53", QName: "example.com.", QType: "A",
			Outcome: out, LatencyMS: ms}
		if out == probe.OutcomeAnswer {
			r.RCode = "NOERROR"
			r.Answers = []probe.Record{{Name: "example.com.", Type: "A", TTL: 60, Data: "192.0.2.1"}}
		}
		return r
	}
	obs := []probe.Result{
		mk("router", 4, probe.OutcomeAnswer), mk("router", 10, probe.OutcomeAnswer), mk("router", 2000, probe.OutcomeTimeout),
		mk("cloudflare", 20, probe.OutcomeAnswer), mk("cloudflare", 30, probe.OutcomeAnswer), mk("cloudflare", 70, probe.OutcomeAnswer),
	}
	rep := Run(obs, nil)
	got := map[string][2]float64{}
	for _, v := range rep.Vantages {
		got[v.Name] = [2]float64{v.MedianMS, v.MaxMS}
	}
	if got["router"] != [2]float64{7, 10} || got["cloudflare"] != [2]float64{30, 70} {
		t.Fatalf("latency = %v", got)
	}
	var b bytes.Buffer
	WriteText(&b, rep)
	if !strings.Contains(b.String(), "answers in 7.0ms median (slowest 10.0ms)") {
		t.Fatalf("text report lacks latency:\n%s", b.String())
	}
	b.Reset()
	if err := WriteHTML(&b, rep); err != nil || !strings.Contains(b.String(), "<td>30.0 ms</td><td>70.0 ms</td>") {
		t.Fatalf("html report lacks latency (err %v)", err)
	}
	if m, x := latencyStats(nil); m != 0 || x != 0 {
		t.Fatal("empty latency should be 0")
	}
}

// One lost packet and its 2 s retry are not a slow server; a server that needs
// a second try most of the time is.
func TestWaitingForLostPacketsIsNoSpeed(t *testing.T) {
	quick := func(o *probe.Result) { o.LatencyMS = 20 }
	retried := func(o *probe.Result) { o.Tries, o.TimeoutMS, o.LatencyMS = 2, 2000, 2020 }
	plain := func(o *probe.Result) { o.Tries, o.TimeoutMS, o.LatencyMS, o.EDNSFallback = 2, 2000, 4020, true }
	slow := func(o *probe.Result) { o.LatencyMS = 900 }
	type kind = func(*probe.Result)
	for name, c := range map[string]struct {
		kinds  []kind
		median float64
	}{
		"one of two":        {[]kind{quick, retried}, 20},
		"both of two":       {[]kind{retried, retried}, 20},
		"plain DNS of two":  {[]kind{quick, plain}, 20},
		"half of four":      {[]kind{quick, quick, retried, retried}, 20},
		"three of four":     {[]kind{quick, retried, retried, retried}, 2020},
		"all without EDNS":  {[]kind{plain, plain, plain, plain}, 4020},
		"really slow":       {[]kind{slow, slow}, 900},
		"slow and one lost": {[]kind{slow, slow, retried}, 900},
	} {
		var rs []probe.Result
		for i, k := range c.kinds {
			o := roundObs("r", i+1, time.Duration(i)*time.Second, "10.0.0.1")
			k(&o)
			rs = append(rs, o)
		}
		rep := Run(rs, policy.Empty())
		if got := rep.Vantages[0].MedianMS; got != c.median {
			t.Errorf("%s: median %v, want %v", name, got, c.median)
		}
	}
}
