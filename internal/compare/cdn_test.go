package compare

import (
	"strings"
	"testing"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

// named returns the observations with every record and the question renamed.
func named(name string, rs ...probe.Result) []probe.Result {
	for i := range rs {
		rs[i].QName = name
		for j := range rs[i].Answers {
			rs[i].Answers[j].Name = name
		}
	}
	return rs
}

func TestCDNClassification(t *testing.T) {
	pol := compiled(t, &policy.Policy{CDN: []policy.CDN{{Name: "cdn.example"}, {Name: "*.edge.example"}}})
	tests := []struct {
		name  string
		rs    []probe.Result
		class Class
		sev   Severity
		text  string // must appear in summary or interpretation
	}{
		{"different public addresses", named("cdn.example.", obs("a", 0, A, "142.250.1.1/60"), obs("b", 0, A, "172.217.9.9/60")),
			ClassCDN, SevOK, "different addresses for cdn.example; this site is served from many places (CDN), so that is normal."},
		{"wildcard match", named("x1.edge.example.", obs("a", 0, A, "8.8.8.8/60"), obs("b", 0, A, "1.1.1.1/60")),
			ClassCDN, SevOK, "CDN"},
		{"private address on one side", named("cdn.example.", obs("a", 0, A, "142.250.1.1/60"), obs("b", 0, A, "192.168.1.1/60")),
			ClassUnexpected, SevHigh, "b returned 192.168.1.1, a private or reserved address; a CDN never does that, so this looks like blocking or rewriting."},
		{"CGNAT address", named("cdn.example.", obs("a", 0, A, "142.250.1.1/60"), obs("b", 0, A, "100.64.1.1/60")),
			ClassUnexpected, SevHigh, "private or reserved"},
		{"nxdomain on one side", named("cdn.example.", obs("a", 0, A, "142.250.1.1/60"), obs("b", 0, probe.OutcomeNXDomain)),
			ClassOutcome, SevMedium, ""},
		{"timeout on one side", named("cdn.example.", obs("a", 0, A, "142.250.1.1/60"), obs("b", 0, probe.OutcomeTimeout)),
			ClassInconclusive, SevMedium, ""},
		{"not a cdn name", named("other.example.", obs("a", 0, A, "142.250.1.1/60"), obs("b", 0, A, "172.217.9.9/60")),
			ClassUnexpected, SevHigh, "no split-horizon declaration"},
		{"same answers", named("cdn.example.", obs("a", 0, A, "142.250.1.1/60"), obs("b", 0, A, "142.250.1.1/60")),
			ClassMatch, SevOK, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := only(t, Run(tc.rs, pol))
			if f.Class != tc.class || f.Severity != tc.sev {
				t.Fatalf("got %s/%s, want %s/%s", f.Class, f.Severity, tc.class, tc.sev)
			}
			all := f.Summary + " " + strings.Join(f.Interpretation, " ")
			if !strings.Contains(all, tc.text) {
				t.Fatalf("missing %q in: %s", tc.text, all)
			}
			if tc.class != ClassUnexpected && strings.Contains(all, "private or reserved") {
				t.Fatalf("unexpected private-address line: %s", all)
			}
		})
	}
}

func TestPublicUnicast(t *testing.T) {
	tests := map[string]bool{
		"8.8.8.8": true, "142.250.1.1": true, "2606:4700::1111": true, "2a00:1450:4001::200e": true,
		"10.1.2.3": false, "172.16.0.1": false, "172.31.255.255": false, "192.168.1.1": false,
		"127.0.0.1": false, "169.254.1.1": false, "100.64.0.1": false, "100.127.255.255": false,
		"0.0.0.0": false, "0.1.2.3": false, "224.0.0.1": false, "255.255.255.255": false,
		"192.0.2.1": false, "198.51.100.7": false, "203.0.113.9": false,
		"::": false, "::1": false, "fd00::1": false, "fe80::1": false, "ff02::1": false, "2001:db8::1": false,
		"::ffff:192.168.1.1": false, "not-an-ip": false,
		"172.32.0.1": true, "100.128.0.1": true, // just outside the private ranges
	}
	for a, want := range tests {
		if got := publicUnicast(a); got != want {
			t.Errorf("publicUnicast(%q) = %v, want %v", a, got, want)
		}
	}
}
