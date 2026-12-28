package gui

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

func TestOutsideServers(t *testing.T) {
	cf, doh := Server{Label: "cf", Addr: "1.1.1.1:53", Kind: "cloudflare"}, Server{Label: "doh", Addr: "https://1.1.1.1/dns-query", Kind: "doh"}
	router := Server{Label: "router", Addr: "192.168.1.1:53", Kind: "router"}
	for _, c := range []struct {
		name string
		in   []Server
		want map[string]bool
	}{
		{"VPN", []Server{{Label: "pc", Addr: "10.20.0.53:53", Kind: "system"}, router, cf, doh}, map[string]bool{"router": true, "cf": true, "doh": true}},
		{"VPN with shared addresses", []Server{{Label: "pc", Addr: "100.100.100.100:53", Kind: "system"}, router}, map[string]bool{"router": true}},
		{"home, the router is the DNS server", []Server{{Label: "pc", Addr: "192.168.1.1:53", Kind: "system", gateway: true}, router, cf}, map[string]bool{"router": true, "pc": true, "cf": true}},
		{"hotspot as system DNS", []Server{{Label: "pc", Addr: "192.168.43.1:53", Kind: "system", gateway: true}, {Label: "ts", Addr: "100.100.100.100:53", Kind: "custom"}}, map[string]bool{"pc": true}},
		{"two company servers", []Server{{Label: "pc", Addr: "10.20.0.53:53", Kind: "system"}, {Label: "second", Addr: "10.20.0.54:53", Kind: "custom"}}, map[string]bool{}},
	} {
		if got := outsideServers(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCompanyNamesOnAVPN(t *testing.T) {
	inside := zone{"google.com.": "8.8.4.4", "intranet.corp.example.": "10.20.0.80", "portal.corp.example.": "10.20.0.80"}
	outside := zone{"google.com.": "8.8.4.4", "portal.corp.example.": "9.9.9.10"}
	names := []string{"google.com", "intranet.corp.example", "portal.corp.example"}
	run := func(ok ...string) Verdict {
		a := quickApp()
		a.CheckSite = func(_ context.Context, name, addr string) probe.SiteCheck {
			for _, x := range ok {
				if x == addr || x == name+"@"+addr {
					return probe.SiteOK
				}
			}
			return probe.SiteUnknown
		}
		return check(t, a, names, "vpn="+inside.plain(t), "enc="+outside.encrypted(t, a))
	}

	v := run("portal.corp.example@10.20.0.80:443")
	wantVerdict(t, v, "green", 0, "")
	if len(v.Notes) != 1 || !strings.Contains(v.Notes[0].Text, "2 names (intranet.corp.example, portal.corp.example)") || v.Notes[0].TextAR == "" || v.Notes[0].AdviceAR == "" {
		t.Errorf("notes %+v", v.Notes)
	}

	// Nothing proves the inside address: a warning, and the other name stays normal.
	// Only one ordinary server was asked and it is not a public one, so this is
	// not "changed on the way".
	v = run()
	wantVerdict(t, v, "yellow", 1, "gives an address inside your network for portal.corp.example")
	if len(v.Notes) != 1 || !strings.Contains(v.Notes[0].Text, "intranet.corp.example") || strings.Contains(v.Notes[0].Text, "portal") {
		t.Errorf("notes %+v", v.Notes)
	}

	// Something at the inside address proves every name, a made-up one too.
	wantVerdict(t, run("10.20.0.80:443"), "yellow", 1, "gives an address inside your network for portal.corp.example")
}

func TestSilentServersAroundAVPN(t *testing.T) {
	pc := Server{Label: "This computer's DNS (10.20.0.53)", Addr: "10.20.0.53:53", Kind: "system"}
	silent := func(quiet, works Server) Problem {
		v := Summarize(compare.Report{Vantages: []compare.VantageInfo{{Name: quiet.Label, Count: 2, NoReply: 2}, {Name: works.Label, Count: 2}}}, []Server{quiet, works})
		return v.Problems[0]
	}
	if p := silent(pc, two[1]); p.Severity != compare.SevMedium || !strings.Contains(p.Advice, "work VPN, connect it again") || !strings.Contains(p.AdviceAR, "VPN") {
		t.Errorf("own DNS silent: %+v", p)
	}
	for _, s := range two {
		if p := silent(s, pc); p.Severity != compare.SevLow || !strings.Contains(p.Advice, "often block other DNS servers") || !strings.Contains(p.AdviceAR, "VPN") {
			t.Errorf("%s silent: %+v", s.Label, p)
		}
	}
}

// On a VPN the router is often this computer's second DNS server. It is still picked.
func TestRouterIsPickedNextToAVPN(t *testing.T) {
	a := quickApp()
	a.Resolvers = func() ([]probe.Candidate, error) {
		return []probe.Candidate{{Addr: "10.20.0.53:53"}, {Addr: "192.168.1.1:53"}}, nil
	}
	a.Gateways = func() ([]probe.Gateway, error) { return []probe.Gateway{{IP: "192.168.1.1"}}, nil }
	if got := a.setup().Default; !reflect.DeepEqual(got, []string{"system-1", "router", "cloudflare", "doh"}) {
		t.Errorf("picked %v", got)
	}
}

// Real answers from a laptop: Tailscale's server knows one name of its network
// and sends SERVFAIL for the rest; the router never says "not found".
func TestTailscaleNextToTheRouter(t *testing.T) {
	obs, err := probe.ReadFiles("../compare/testdata/laptop-vpndns-servfail.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	servers := []Server{{Label: "router", Addr: "192.168.1.1:53", Kind: "system"}, {Label: "cloudflare", Addr: "1.1.1.1:53", Kind: "cloudflare"},
		{Label: "vpndns", Addr: "100.100.100.100:53", Kind: "custom"}}
	markGateways(servers, []probe.Gateway{{IP: "192.168.1.1"}})
	v := Summarize(compare.RunWith(obs, nil, compare.Options{Outside: outsideServers(servers)}), servers)
	wantVerdict(t, v, "yellow", 1, "router doesn't answer names that don't exist")
	if len(v.Notes) != 2 || !strings.Contains(v.Notes[0].Text, "laptop.tailnet") || !strings.Contains(v.Notes[1].Text, "vpndns only answers names of its own network") {
		t.Errorf("notes %+v", v.Notes)
	}

	// The same errors from this computer's own DNS server stay a problem.
	servers[0].Kind, servers[2].Kind = "router", "system"
	v = Summarize(compare.RunWith(obs, nil, compare.Options{Outside: outsideServers(servers)}), servers)
	wantVerdict(t, v, "yellow", 2, "vpndns replied with an error for 2 names")
}
