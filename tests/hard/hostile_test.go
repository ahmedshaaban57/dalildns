//go:build hard

package hard

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"dnsrel/internal/probe"
)

func readable(s string) bool {
	return len(s) >= 8 && len(s) < 400 && utf8.ValidString(s) && !strings.ContainsAny(s, "\n\r\x00") &&
		!strings.Contains(strings.ToLower(s), "panic") && strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz")
}

func TestH5_HostileServerProberQuery(t *testing.T) {
	b := newBlock()
	for i, hc := range HostileCases {
		hc := hc
		addr := b.Addr(10 + i)
		t.Run(hc.Name, func(t *testing.T) {
			StartHostile(t, addr, hc)
			p := probe.Prober{Vantage: "h", Resolver: addr, Timeout: 500 * time.Millisecond, Tries: 1, CDRetry: true}
			var res probe.Result
			start := time.Now()
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("PANIC in Prober.Query: %v", r)
					}
				}()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				res = p.Query(ctx, "victim.corp.example", "A")
			}()
			el := time.Since(start)
			t.Logf("outcome=%s rcode=%q answers=%d transport=%s elapsed=%v error=%q", res.Outcome, res.RCode, len(res.Answers), res.Transport, el.Round(time.Millisecond), res.Error)
			if el > 3*time.Second {
				t.Errorf("took %v (budget 3s for a 500ms timeout)", el)
			}
			if res.Outcome != probe.OutcomeError && res.Outcome != probe.OutcomeTimeout {
				t.Errorf("outcome %q with %d answers for a malformed reply; want error or timeout", res.Outcome, len(res.Answers))
			}
			if len(res.Answers) != 0 && (res.Outcome == probe.OutcomeError || res.Outcome == probe.OutcomeTimeout) {
				t.Errorf("error/timeout observation carries answers: %v", res.Answers)
			}
			if !readable(res.Error) {
				t.Errorf("Error is not a readable sentence: %q", res.Error)
			}
		})
	}
}

func TestH5_HostileServerCheckCommand(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	for i, hc := range HostileCases {
		hc := hc
		addr := b.Addr(10 + i)
		t.Run(hc.Name, func(t *testing.T) {
			StartHostile(t, addr, hc)
			out := filepath.Join(t.TempDir(), "o.jsonl")
			so, se, code := run(t, 40*time.Second, "check", "-format", "text", "-out", out, "-count", "1", "-timeout", "300ms", "-tries", "1",
				"-recheck", "0", "-nx-probe=false", "-vantage", "good="+auth.Addr, "-vantage", "evil="+addr, "mail.corp.example")
			if strings.Contains(se, "panic") || strings.Contains(se, "goroutine ") {
				t.Fatalf("dnsrel panicked:\n%s", se)
			}
			if code != 0 {
				t.Errorf("exit status %d, want 0 (a bad server is a finding, not a crash)\nstderr: %s", code, se)
			}
			for _, o := range readObs(t, out) {
				if o.Vantage == "evil" && o.Outcome != "error" && o.Outcome != "timeout" {
					t.Errorf("evil recorded as %s %v", o.Outcome, o.Answers)
				}
			}
			if !strings.Contains(so, "INCONCLUSIVE") || !strings.Contains(so, "evil") {
				t.Errorf("report has no clear INCONCLUSIVE line naming evil:\n%s", so)
			}
			if strings.Contains(so, "UNEXPECTED_DIFFERENCE") || strings.Contains(so, "MATCH ") && false {
				t.Errorf("report claims a data difference from a malformed reply:\n%s", so)
			}
		})
	}
}

var _ = fmt.Sprint
