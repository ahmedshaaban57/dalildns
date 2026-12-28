package acceptance

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// REA finding F24: on a company VPN dnsmasq sends the company's own records with
// TTL 0, and a question to 1.1.1.1 can be answered inside (lab/vpn-lab.sh).
func TestREA_F24_LocalNamesOnAVPN(t *testing.T) {
	var rea struct {
		Calls []struct {
			IsError bool `json:"is_error"`
		} `json:"calls"`
		Findings struct {
			VPN struct {
				Answers map[string]map[string][]struct {
					Addresses []string `json:"addresses"`
					TTL       int      `json:"ttl"`
				} `json:"answers"`
			} `json:"inside_the_vpn"`
			Line struct {
				WireGuard int      `json:"wireguard_packets"`
				Names     []string `json:"names_in_plain_dns"`
			} `json:"internet_line"`
		} `json:"findings"`
	}
	b, err := os.ReadFile("../../docs/evidence/rea-vpn/vpn-findings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rea); err != nil {
		t.Fatal(err)
	}
	if len(rea.Calls) != 5 {
		t.Fatalf("%d REA calls", len(rea.Calls))
	}
	for _, c := range rea.Calls {
		if c.IsError {
			t.Fatal("a REA call failed")
		}
	}
	for _, name := range []string{"intranet.acme.example", "portal.acme.example"} {
		for _, server := range []string{"answered as 10.20.0.53", "answered as 1.1.1.1"} {
			rs := rea.Findings.VPN.Answers[name][server]
			if len(rs) != 1 || rs[0].TTL != 0 || !slices.Equal(rs[0].Addresses, []string{"10.20.0.80"}) {
				t.Errorf("%s %s: %+v", name, server, rs)
			}
		}
	}
	if rea.Findings.Line.WireGuard == 0 || slices.ContainsFunc(rea.Findings.Line.Names, func(n string) bool { return strings.HasSuffix(n, "acme.example") }) {
		t.Errorf("internet line: %+v", rea.Findings.Line)
	}
}
