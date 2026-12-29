package gui

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"

	"github.com/miekg/dns"
)

// typed maps "name TYPE" to an address, or to a word: "drop", "nx", "servfail".
// Anything else is an empty answer.
type typed map[string]string

func (z typed) plain(t *testing.T) string {
	return plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		n, typ := q.Question[0].Name, dns.TypeToString[q.Question[0].Qtype]
		if strings.HasPrefix(n, probe.NXPrefix) {
			m.Rcode = dns.RcodeNameError
			w.WriteMsg(m)
			return
		}
		switch v := z[strings.TrimSuffix(n, ".")+" "+typ]; v {
		case "":
		case "drop":
			return
		case "nx":
			m.Rcode = dns.RcodeNameError
		case "servfail":
			m.Rcode = dns.RcodeServerFailure
		default:
			rr, _ := dns.NewRR(n + " 60 IN " + typ + " " + v)
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
}

// sites makes CheckSite answer from a list of "address=result"; made-up names
// never pass unless the address is listed with "any".
func sites(a *App, list map[string]string) {
	a.CheckSite = func(_ context.Context, name, at string) probe.SiteCheck {
		ip, _, _ := net.SplitHostPort(at)
		v := list[ip]
		if v == "any" {
			return probe.SiteOK
		}
		if strings.HasPrefix(name, probe.NXPrefix) {
			return probe.SiteBad
		}
		return probe.SiteCheck(v)
	}
}

func has(ps []Problem, part string) *Problem {
	for i := range ps {
		if strings.Contains(ps[i].Text, part) {
			return &ps[i]
		}
	}
	return nil
}

const v4, v6 = "93.184.216.34", "2606:2800:220:1::1"

func TestHostsFile(t *testing.T) {
	srv := typed{"bank.com A": v4, "bank.com AAAA": v6}
	for name, c := range map[string]struct {
		site  string
		hosts []string
		certs map[string]string
		color string
		text  string // "" = nothing about the hosts file
	}{
		"not in the file":            {"bank.com", nil, nil, "green", ""},
		"another site":               {"bank.com", []string{"6.6.6.6"}, map[string]string{"6.6.6.6": "bad", v4: "ok"}, "red", "not the real bank.com"},
		"private and another site":   {"bank.com", []string{"192.168.1.66"}, map[string]string{"192.168.1.66": "bad", v4: "ok"}, "red", "not the real bank.com"},
		"unproven":                   {"bank.com", []string{"6.6.6.6"}, nil, "yellow", "has its own address for bank.com"},
		"bad, but nothing is proven": {"bank.com", []string{"6.6.6.6"}, map[string]string{"6.6.6.6": "bad", v4: "bad"}, "yellow", "has its own address for bank.com"},
		"signs whatever is asked":    {"bank.com", []string{"6.6.6.6"}, map[string]string{"6.6.6.6": "any", v4: "ok"}, "yellow", "has its own address for bank.com"},
		"another copy of the site":   {"bank.com", []string{"6.6.6.6"}, map[string]string{"6.6.6.6": "ok"}, "green", "fixed address for bank.com"},
		"one good, one bad":          {"bank.com", []string{"6.6.6.6", "7.7.7.7"}, map[string]string{"6.6.6.6": "ok", "7.7.7.7": "bad", v4: "ok"}, "red", "not the real bank.com"},
		"same address":               {"bank.com", []string{v4}, nil, "green", "fixed address for bank.com"},
		"blocked":                    {"bank.com", []string{"0.0.0.0", "::"}, nil, "yellow", "blocks bank.com"},
		"blocked on loopback":        {"bank.com", []string{"127.0.0.1"}, nil, "yellow", "blocks bank.com"},
		"own name":                   {"my.test", []string{"127.0.0.1"}, nil, "green", "Only the hosts file on this computer knows my.test"},
		"well-known site lost":       {"google.com", []string{"142.250.1.1"}, nil, "red", ""},
	} {
		a := quickApp()
		sites(a, c.certs)
		a.Hosts = func(names []string) (map[string][]string, error) {
			return map[string][]string{probe.CanonicalName(names[0]): c.hosts}, nil
		}
		v := check(t, a, []string{c.site}, "a="+srv.plain(t), "b="+srv.plain(t))
		all := append(append([]Problem{}, v.Problems...), v.Notes...)
		if v.Color != c.color || c.text != "" && has(all, c.text) == nil || c.text == "" && has(all, "Only the hosts file") == nil && has(all, "hosts file") != nil {
			t.Errorf("%s: %s %+v, want %s %q", name, v.Color, all, c.color, c.text)
		}
		for _, p := range all {
			if strings.Contains(p.Text, "hosts") && (!strings.Contains(p.TextAR, "hosts") || p.AdviceAR == "" || p.Advice == "") {
				t.Errorf("%s: missing Arabic: %+v", name, p)
			}
		}
	}
	a := quickApp()
	a.Hosts = func([]string) (map[string][]string, error) { return nil, errors.New("denied") }
	if v := check(t, a, []string{"bank.com"}, "a="+srv.plain(t), "b="+srv.plain(t)); v.Color != "green" {
		t.Errorf("an unreadable hosts file is no DNS problem: %+v", v)
	}
}

func TestIPv6(t *testing.T) {
	good := typed{"bank.com A": v4, "bank.com AAAA": v6, "shop.com A": "93.184.216.35"}
	with := func(kv ...string) typed {
		z := typed{}
		for k, v := range good {
			z[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			z[kv[i]] = kv[i+1]
		}
		return z
	}
	for name, c := range map[string]struct {
		bad   typed
		certs map[string]string
		color string
		text  string
	}{
		"same":                                    {good, nil, "green", ""},
		"other address, no proof (no IPv6 here)":  {with("bank.com AAAA", "2001:4860::9"), nil, "green", ""},
		"other address, another site":             {with("bank.com AAAA", "2001:4860::9"), map[string]string{"2001:4860::9": "bad", v6: "ok"}, "red", "IPv6 address that is not the real bank.com"},
		"other address, only IPv4 proves":         {with("bank.com AAAA", "2001:4860::9"), map[string]string{"2001:4860::9": "bad", v4: "ok"}, "red", "IPv6 address that is not the real bank.com"},
		"other address, nothing proves the site":  {with("bank.com AAAA", "2001:4860::9"), map[string]string{"2001:4860::9": "bad"}, "green", ""},
		"another copy":                            {with("bank.com AAAA", "2001:4860::9"), map[string]string{"2001:4860::9": "ok", v6: "ok"}, "green", ""},
		"address where the site has none (NAT64)": {with("shop.com AAAA", "64:ff9b::5db8:d823"), nil, "green", ""},
		"inside address":                          {with("bank.com AAAA", "fd00::9"), nil, "yellow", "IPv6 address inside your network for bank.com"},
		"blocked in IPv6 only":                    {with("bank.com AAAA", "::"), nil, "green", ""},
		"left out by the server":                  {with("bank.com AAAA", ""), nil, "green", ""},
		"never answers":                           {with("bank.com AAAA", "drop", "shop.com AAAA", "drop"), nil, "yellow", "does not answer questions about IPv6"},
		"silent for one name":                     {with("bank.com AAAA", "drop"), nil, "green", ""},
		"says does not exist":                     {with("bank.com AAAA", "nx"), nil, "yellow", "wrongly says \"does not exist\""},
		"errors":                                  {with("bank.com AAAA", "servfail", "shop.com AAAA", "servfail"), nil, "yellow", "replies with an error to questions about IPv6"},
	} {
		a := quickApp()
		sites(a, c.certs)
		v := check(t, a, []string{"bank.com", "shop.com"}, "a="+good.plain(t), "odd="+c.bad.plain(t))
		p := has(v.Problems, c.text)
		if v.Color != c.color || c.text != "" && (p == nil || len(p.Servers) != 1 || p.Servers[0] != "odd" || !strings.Contains(p.TextAR, "IPv6")) {
			t.Errorf("%s: %s %+v, want %s %q", name, v.Color, v.Problems, c.color, c.text)
		}
	}
}

func TestIPv6OnlySiteIsNotMissing(t *testing.T) {
	z := typed{"six.com AAAA": v6}
	v := check(t, quickApp(), []string{"six.com"}, "a="+z.plain(t), "b="+z.plain(t))
	if has(v.Problems, "Only an IPv6 address exists for six.com") == nil || len(v.Problems) != 1 {
		t.Errorf("%+v", v.Problems)
	}
}

// A server that ignores IPv6 questions must not hold up a check of many sites.
func TestIPv6SilenceIsCheap(t *testing.T) {
	good, mute := typed{}, typed{}
	var names []string
	for _, c := range "abcdefghijklmnopqrstuvwxyz" {
		n := string(c) + "x.com"
		names = append(names, n)
		good[n+" A"], good[n+" AAAA"], mute[n+" A"], mute[n+" AAAA"] = v4, v6, v4, "drop"
	}
	start := time.Now()
	v := check(t, quickApp(), names, "a="+good.plain(t), "odd="+mute.plain(t))
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s", d)
	}
	if has(v.Problems, "does not answer questions about IPv6") == nil {
		t.Errorf("%+v", v.Problems)
	}
}

// A server that dies after the IPv4 round is not one that ignores IPv6.
func TestIPv6ServerGoneIsNotBlamed(t *testing.T) {
	good := typed{"bank.com A": v4, "bank.com AAAA": v6}
	var gone atomic.Bool
	dying := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Qtype == dns.TypeAAAA {
			gone.Store(true)
		}
		if gone.Load() {
			return
		}
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Name != "bank.com." {
			m.Rcode = dns.RcodeNameError
		} else {
			rr, _ := dns.NewRR("bank.com. 60 IN A " + v4)
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
	if v := check(t, quickApp(), []string{"bank.com"}, "a="+good.plain(t), "odd="+dying); has(v.Problems, "IPv6") != nil {
		t.Errorf("%+v", v.Problems)
	}
}

func TestLateServerIsNotCalledSilent(t *testing.T) {
	slow := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Rcode = dns.RcodeNameError
		time.Sleep(300 * time.Millisecond)
		w.WriteMsg(m)
	})
	v := check(t, quickApp(), []string{"typo.example"}, "a="+zone{}.plain(t), "slow="+slow)
	if len(v.Late) != 1 || v.Late[0] != "slow" {
		t.Errorf("late %v, %+v", v.Late, v.Problems)
	}
	if v = check(t, quickApp(), []string{"typo.example"}, "a="+zone{}.plain(t), "b="+zone{}.plain(t)); v.Late == nil || len(v.Late) != 0 {
		t.Errorf("late %v", v.Late)
	}
}

func TestBlockedByReasonOnPage(t *testing.T) {
	good := zone{"ads.com.": v4}
	filter := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Rcode = dns.RcodeNameError
		if q.Question[0].Name == "ads.com." {
			m.SetEdns0(1232, false)
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: 15, ExtraText: "on a list"})
		}
		w.WriteMsg(m)
	})
	v := check(t, quickApp(), []string{"ads.com"}, "a="+good.plain(t), "filter="+filter)
	if p := has(v.Problems, "filter blocks ads.com"); p == nil || p.Class != compare.ClassBlocked || len(v.Problems) != 1 {
		t.Errorf("%+v", v.Problems)
	}
}

// Cases that scripts/mutate.py showed no test was watching.
func TestIPv6SaysNothingWithoutGrounds(t *testing.T) {
	base := typed{"bank.com A": v4, "bank.com AAAA": v6, "shop.com A": "93.184.216.35"}
	fail := typed{"bank.com A": v4, "bank.com AAAA": "servfail", "shop.com A": "93.184.216.35", "shop.com AAAA": "servfail"}
	for name, c := range map[string]struct{ x, y typed }{
		"every server fails": {fail, fail},
		"one name fails":     {base, typed{"bank.com A": v4, "bank.com AAAA": "servfail", "shop.com A": "93.184.216.35"}},
		"both kinds of address are inside": {
			typed{"bank.com A": "10.1.1.1", "bank.com AAAA": "fd00::1", "shop.com A": "93.184.216.35"},
			typed{"bank.com A": "10.1.1.1", "bank.com AAAA": "fd00::2", "shop.com A": "93.184.216.35"}},
	} {
		v := check(t, quickApp(), []string{"bank.com", "shop.com"}, "a="+c.x.plain(t), "odd="+c.y.plain(t))
		if p := has(append(v.Problems, v.Notes...), "IPv6"); p != nil {
			t.Errorf("%s: %+v", name, p)
		}
	}
	// One name is enough when that is all there is.
	one := typed{"bank.com A": v4, "bank.com AAAA": "servfail"}
	if v := check(t, quickApp(), []string{"bank.com"}, "a="+base.plain(t), "odd="+one.plain(t)); has(v.Problems, "replies with an error to questions about IPv6") == nil {
		t.Errorf("%+v", v.Problems)
	}
	one = typed{"bank.com A": v4, "bank.com AAAA": "drop"} // a new one: the old server still reads the other
	if v := check(t, quickApp(), []string{"bank.com"}, "a="+base.plain(t), "odd="+one.plain(t)); has(v.Problems, "does not answer questions about IPv6") == nil {
		t.Errorf("%+v", v.Problems)
	}
}

func TestHostsFileOfSeveralNames(t *testing.T) {
	srv := typed{"aaa.com A": v4, "bank.com A": v4, "shop.com A": v4}
	a := quickApp()
	a.Hosts = func([]string) (map[string][]string, error) {
		return map[string][]string{"bank.com.": {"0.0.0.0"}, "shop.com.": {v4}}, nil
	}
	v := check(t, a, []string{"aaa.com", "bank.com", "shop.com"}, "a="+srv.plain(t), "b="+srv.plain(t))
	if has(v.Problems, "blocks bank.com") == nil || has(v.Notes, "fixed address for shop.com") == nil {
		t.Errorf("%+v %+v", v.Problems, v.Notes)
	}
}
