package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "p.yaml")
	os.WriteFile(p, []byte(s), 0o644)
	return p
}

func TestCheck(t *testing.T) {
	p, err := Load(write(t, `
split_horizon:
  - name: Intranet.corp.example
    expected:
      office: [10.10.0.0/24]
      vpn: [172.16.0.20]
`))
	if err != nil {
		t.Fatal(err)
	}
	s := p.Find("intranet.corp.example.", "a")
	if s == nil {
		t.Fatal("declaration not found (name/type should be case-insensitive, type defaults to A)")
	}
	if ok, why := s.Check("office", []string{"10.10.0.20"}); !ok {
		t.Fatal(why)
	}
	if ok, _ := s.Check("office", []string{"10.10.0.20", "10.10.1.5"}); ok {
		t.Fatal("address outside prefix accepted")
	}
	if ok, _ := s.Check("vpn", nil); ok {
		t.Fatal("empty answer accepted")
	}
	if ok, _ := s.Check("branch", []string{"10.10.0.20"}); ok {
		t.Fatal("undeclared vantage accepted")
	}
}

func TestRejectsUnknownKeysAndBadAddresses(t *testing.T) {
	if _, err := Load(write(t, "split_horizen: []\n")); err == nil {
		t.Fatal("typo in key accepted")
	}
	if _, err := Load(write(t, "split_horizon:\n  - name: a.example\n    expected: {office: [not-an-ip], vpn: [10.0.0.1]}\n")); err == nil {
		t.Fatal("bad address accepted")
	}
	if _, err := Load(write(t, "split_horizon:\n  - name: a.example\n    expected: {office: [10.0.0.1]}\n")); err == nil {
		t.Fatal("split horizon with one vantage accepted")
	}
}

func TestCDNParseAndMatch(t *testing.T) {
	p, err := Parse([]byte(`
cdn:
  - name: Google.com
  - name: "*.akamaiedge.net"
    reason: akamai
  - name: "*.a.akamaiedge.net"
    reason: longer
  - name: v6.example
    type: aaaa
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.CDN) != 4 {
		t.Fatalf("parsed %d cdn entries, want 4", len(p.CDN))
	}
	tests := []struct {
		name, typ, wantReason string
		found                 bool
	}{
		{"google.com", "A", "", true},
		{"GOOGLE.com.", "a", "", true},
		{"www.google.com", "A", "", false}, // exact entry does not cover subdomains
		{"e1.akamaiedge.net", "A", "akamai", true},
		{"akamaiedge.net", "A", "", false},          // a wildcard needs at least one label
		{"x.a.akamaiedge.net", "A", "longer", true}, // longest suffix wins
		{"google.com", "AAAA", "", false},           // type defaults to A
		{"v6.example", "AAAA", "", true},
		{"v6.example", "A", "", false},
		{"other.example", "A", "", false},
	}
	for _, tc := range tests {
		c := p.FindCDN(tc.name, tc.typ)
		if (c != nil) != tc.found {
			t.Errorf("FindCDN(%q,%q) found=%v, want %v", tc.name, tc.typ, c != nil, tc.found)
			continue
		}
		if c != nil && c.Reason != tc.wantReason {
			t.Errorf("FindCDN(%q,%q) reason %q, want %q", tc.name, tc.typ, c.Reason, tc.wantReason)
		}
	}
}

func TestCDNValidation(t *testing.T) {
	tests := []struct {
		name, yaml string
	}{
		{"unknown key", "cdn:\n  - name: a.example\n    bogus: 1\n"},
		{"missing name", "cdn:\n  - reason: x\n"},
		{"bad type", "cdn:\n  - name: a.example\n    type: MX\n"},
		{"bad wildcard", "cdn:\n  - name: a.*.example\n"},
		{"in both lists", "cdn:\n  - name: a.example\nsplit_horizon:\n  - name: a.example\n    expected: {office: [10.0.0.1], vpn: [10.0.0.2]}\n"},
		{"top-level typo", "cdns: []\n"},
	}
	for _, tc := range tests {
		if _, err := Parse([]byte(tc.yaml)); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestRouterVsCloudflareFixtureUsesCDN(t *testing.T) {
	p, err := Load("../../fixtures/router-vs-cloudflare.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.CDN) != 9 || len(p.SplitHorizon) != 0 {
		t.Fatalf("fixture has %d cdn and %d split_horizon entries, want 9 and 0", len(p.CDN), len(p.SplitHorizon))
	}
	if p.FindCDN("google.com", "A") == nil || p.FindCDN("example.com.", "a") == nil {
		t.Fatal("fixture names not found")
	}
}
