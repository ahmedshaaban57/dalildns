package gui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dnsrel/internal/probe"

	"github.com/miekg/dns"
)

// zone maps a name to its address; "" means "does not exist", a missing name
// too, and "-" that the name exists without an address.
type zone map[string]string

func (z zone) reply(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	if a := z[q.Question[0].Name]; a == "-" {
		return m
	} else if a != "" {
		rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A " + a)
		m.Answer = append(m.Answer, rr)
	} else {
		m.Rcode = dns.RcodeNameError
	}
	return m
}

func plainServer(t *testing.T, h dns.HandlerFunc) string { return serverOn(t, "127.0.0.1", h) }

func serverOn(t *testing.T, ip string, h dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{PacketConn: pc, Handler: h}
	go s.ActivateAndServe()
	t.Cleanup(func() { s.Shutdown() })
	return pc.LocalAddr().String()
}

func (z zone) plain(t *testing.T) string {
	return plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(z.reply(q)) })
}

func deadServer(t *testing.T) string {
	return plainServer(t, func(dns.ResponseWriter, *dns.Msg) {})
}

func (z zone) encrypted(t *testing.T, a *App) string {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(b) != nil {
			http.Error(w, "bad", 400)
			return
		}
		out, _ := z.reply(q).Pack()
		w.Write(out)
	}))
	t.Cleanup(ts.Close)
	a.HTTP = ts.Client()
	return ts.URL + "/dns-query"
}

func quickApp() *App {
	a := testApp()
	a.Interval, a.Timeout, a.Tries, a.RecheckGap = time.Millisecond, 200*time.Millisecond, 1, time.Millisecond
	a.CheckSite = func(context.Context, string, string) probe.SiteCheck { return probe.SiteUnknown }
	a.SiteOwner = nil
	return a
}

// check runs one round over servers, given as label=address, and returns the verdict.
func check(t *testing.T, a *App, names []string, servers ...string) Verdict {
	t.Helper()
	req := CheckRequest{Names: names, Rounds: 1}
	for _, s := range servers {
		l, ad, _ := strings.Cut(s, "=")
		req.Servers = append(req.Servers, Server{Label: l, Addr: ad, Kind: "custom"})
	}
	b, _ := json.Marshal(req)
	id := startJob(t, a, string(b))
	waitJob(t, a, id, func(j jobView) bool { return j.State == "done" })
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.jobs[id].Verdict
}

// checkKinds is check with more rounds; the server called "router" is the router.
func checkKinds(t *testing.T, a *App, names []string, rounds int, servers map[string]string) Verdict {
	t.Helper()
	req := CheckRequest{Names: names, Rounds: rounds}
	for _, l := range []string{"router", "pub", "vpn", "other"} {
		if ad := servers[l]; ad != "" {
			kind := "custom"
			if l == "router" {
				kind = l
			}
			req.Servers = append(req.Servers, Server{Label: l, Addr: ad, Kind: kind})
		}
	}
	b, _ := json.Marshal(req)
	id := startJob(t, a, string(b))
	waitJob(t, a, id, func(j jobView) bool { return j.State == "done" })
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.jobs[id].Verdict
}

func wantVerdict(t *testing.T, v Verdict, color string, n int, text string) {
	t.Helper()
	all := ""
	for _, p := range v.Problems {
		all += p.Text + "\n"
		if p.TextAR == "" || p.AdviceAR == "" || p.Advice == "" {
			t.Errorf("incomplete problem %+v", p)
		}
	}
	if v.Color != color || len(v.Problems) != n || !strings.Contains(all, text) {
		t.Errorf("got %s with %d problems:\n%swant %s, %d, %q", v.Color, len(v.Problems), all, color, n, text)
	}
}

func TestNamesNobodyFindsAreNotGreen(t *testing.T) {
	good, empty := zone{"google.com.": "8.8.4.4"}, zone{}
	wantVerdict(t, check(t, quickApp(), []string{"google.com", "facebook.com"}, "a="+empty.plain(t), "b="+empty.plain(t)),
		"red", 1, "Every server says \"not found\" for 2 names (facebook.com, google.com), which is wrong")
	wantVerdict(t, check(t, quickApp(), []string{"google.com", "gogle-typo.com"}, "a="+good.plain(t), "b="+good.plain(t)),
		"yellow", 1, "No server found an address for gogle-typo.com")
	wantVerdict(t, check(t, quickApp(), []string{"google.com"}, "a="+good.plain(t), "b="+good.plain(t)), "green", 0, "")
}

func TestOfflineAndBlockedPlainDNS(t *testing.T) {
	good := zone{"google.com.": "8.8.4.4"}
	wantVerdict(t, check(t, quickApp(), []string{"google.com"}, "a="+deadServer(t), "b="+deadServer(t)), "red", 1, "you may be offline")
	a := quickApp()
	wantVerdict(t, check(t, a, []string{"google.com"}, "a="+deadServer(t), "b="+deadServer(t), "enc="+good.encrypted(t, a)), "red", 1, "only encrypted DNS does")
	wantVerdict(t, check(t, quickApp(), []string{"google.com"}, "a="+good.plain(t), "b="+good.plain(t), "enc=https://127.0.0.1:1/dns-query"),
		"yellow", 1, "The encrypted server enc could not be reached")
}

func TestSlowServerIsReported(t *testing.T) {
	good := zone{"google.com.": "8.8.4.4"}
	slow := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) { time.Sleep(600 * time.Millisecond); w.WriteMsg(good.reply(q)) })
	a := quickApp()
	a.Timeout = 2 * time.Second
	wantVerdict(t, check(t, a, []string{"google.com"}, "a="+good.plain(t), "b="+slow), "yellow", 1, "Slow answers (about 0.6 seconds) from b")
}

func TestSlowMissingNamesAreCalledSlow(t *testing.T) {
	good := zone{"google.com.": "8.8.4.4"}
	var asked atomic.Int32
	slow := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if strings.HasPrefix(q.Question[0].Name, "dnsrel-nx-") {
			asked.Add(1)
			time.Sleep(300 * time.Millisecond) // the first tries wait 200 ms
		}
		w.WriteMsg(good.reply(q))
	})
	v := check(t, quickApp(), []string{"google.com"}, "a="+good.plain(t), "b="+slow)
	wantVerdict(t, v, "green", 0, "") // websites are not affected
	if len(v.Notes) != 1 || !strings.HasPrefix(v.Notes[0].Text, "b is slow with names that don't exist (about 0.3 seconds)") || v.Notes[0].AdviceAR == "" {
		t.Errorf("notes %+v", v.Notes)
	}
	// A server that is slow with real names too is still reported, for both.
	slowAll := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		wait := 600 * time.Millisecond
		if strings.HasPrefix(q.Question[0].Name, "dnsrel-nx-") {
			wait = 1200 * time.Millisecond
		}
		time.Sleep(wait)
		w.WriteMsg(good.reply(q))
	})
	a := quickApp()
	a.Timeout = time.Second
	wantVerdict(t, check(t, a, []string{"google.com"}, "a="+good.plain(t), "b="+slowAll), "yellow", 2, "Slow answers (about 0.6 seconds) from b")
	silent := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if !strings.HasPrefix(q.Question[0].Name, "dnsrel-nx-") {
			w.WriteMsg(good.reply(q))
		}
	})
	wantVerdict(t, check(t, quickApp(), []string{"google.com"}, "a="+good.plain(t), "b="+silent), "yellow", 1, "b doesn't answer names that don't exist")
}

func TestAdBlockerIsNotAFault(t *testing.T) {
	good, filter := zone{"ads.example.net.": "8.8.4.4", "google.com.": "8.8.4.4"}, zone{"ads.example.net.": "0.0.0.0", "google.com.": "8.8.4.4"}
	v := check(t, quickApp(), []string{"google.com", "ads.example.net"}, "a="+good.plain(t), "b="+filter.plain(t), "c="+good.plain(t))
	wantVerdict(t, v, "yellow", 1, "b blocks ads.example.net")
}

// Addresses decide by certificate whether a difference is normal.
func TestCertificatesSettleDifferentAddresses(t *testing.T) {
	x, y := zone{"netflix.com.": "54.1.1.1"}, zone{"netflix.com.": "52.9.9.9"}
	run := func(second probe.SiteCheck) Verdict {
		a := quickApp()
		a.CheckSite = func(_ context.Context, name, addr string) probe.SiteCheck {
			if strings.HasPrefix(name, probe.NXPrefix) {
				return probe.SiteBad
			}
			if name != "netflix.com" {
				t.Errorf("asked for %q", name)
			}
			if addr == "54.1.1.1:443" {
				return probe.SiteOK
			}
			return second
		}
		return check(t, a, []string{"netflix.com"}, "a="+x.plain(t), "b="+y.plain(t))
	}
	wantVerdict(t, run(probe.SiteOK), "green", 0, "")
	wantVerdict(t, run(probe.SiteUnknown), "yellow", 1, "a and b give different addresses for netflix.com")
	wantVerdict(t, run(probe.SiteNoReply), "yellow", 1, "Could not confirm the addresses of netflix.com")
	wantVerdict(t, run(probe.SiteBad), "red", 1, "b sends you to an address that is not the real netflix.com")
}

// Where secure connections are opened on the way, any address "proves" any name.
func TestOpenedConnectionsProveNothing(t *testing.T) {
	a := quickApp()
	a.CheckSite = func(context.Context, string, string) probe.SiteCheck { return probe.SiteOK }
	v := check(t, a, []string{"netflix.com"}, "a="+zone{"netflix.com.": "54.1.1.1"}.plain(t), "b="+zone{"netflix.com.": "52.9.9.9"}.plain(t))
	wantVerdict(t, v, "yellow", 1, "Could not confirm the addresses of netflix.com")
}

// When no address can prove itself, that says nothing about any of them.
func TestInspectedNetworkAccusesNobody(t *testing.T) {
	a := quickApp()
	a.CheckSite = func(context.Context, string, string) probe.SiteCheck { return probe.SiteBad }
	v := check(t, a, []string{"netflix.com"}, "a="+zone{"netflix.com.": "54.1.1.1"}.plain(t), "b="+zone{"netflix.com.": "52.9.9.9"}.plain(t))
	wantVerdict(t, v, "yellow", 1, "Could not confirm the addresses of netflix.com")
}

// googlevideo.com shows the certificate of www.google.com on all its addresses.
func TestSameCertificateEverywhereIsOneOwner(t *testing.T) {
	run := func(owner func(addr string) string) Verdict {
		a := quickApp()
		a.CheckSite = func(context.Context, string, string) probe.SiteCheck { return probe.SiteBad }
		a.SiteOwner = func(_ context.Context, name, addr string) string { return owner(addr) }
		return check(t, a, []string{"video.example.net"}, "a="+zone{"video.example.net.": "54.1.1.1"}.plain(t), "b="+zone{"video.example.net.": "52.9.9.9"}.plain(t))
	}
	const unsure = "Could not confirm the addresses of video.example.net"
	wantVerdict(t, run(func(addr string) string {
		if addr == controlAddr {
			return "one.one.one.one"
		}
		return "www.big.example"
	}), "green", 0, "")
	wantVerdict(t, run(func(addr string) string { return addr }), "yellow", 1, unsure)
	wantVerdict(t, run(func(string) string { return "" }), "yellow", 1, unsure)
	wantVerdict(t, run(func(string) string { return "wifi-login.example" }), "yellow", 1, unsure) // answers for every site
}

// roblox.com on a network that blocks it: the router is silent, the provider
// replies with an error, and no address of the others can be checked.
func TestBlockedSiteNamesTheServersThatFailed(t *testing.T) {
	names := []string{"google.com", "blocked.example.net", "alias.example.net"}
	good := zone{"google.com.": "8.8.4.4", "blocked.example.net.": "54.1.1.1", "alias.example.net.": "-"}
	other := zone{"google.com.": "8.8.4.4", "blocked.example.net.": "52.9.9.9", "alias.example.net.": "-"}
	failing := func(reply bool) string {
		return plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
			if n := q.Question[0].Name; n != "blocked.example.net." && n != "alias.example.net." {
				w.WriteMsg(good.reply(q))
			} else if reply {
				w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeServerFailure))
			}
		})
	}
	v := check(t, quickApp(), names, "a="+good.plain(t), "b="+other.plain(t), "router="+failing(false), "isp="+failing(true))
	wantVerdict(t, v, "yellow", 4, "Could not confirm the addresses of blocked.example.net")
	for _, want := range []string{"alias.example.net exists but has no website address",
		"router did not answer 2 names (alias.example.net, blocked.example.net)", "isp replied with an error for 2 names (alias.example.net, blocked.example.net)"} {
		found := false
		for _, p := range v.Problems {
			found = found || p.Text == want
		}
		if !found {
			t.Errorf("missing %q in %+v", want, v.Problems)
		}
	}
}

func TestAnswersChangedOnTheWay(t *testing.T) {
	addr := map[string]string{"router": "192.168.1.1:53", "cf": "1.1.1.1:53", "enc": "https://1.1.1.1/dns-query"}
	res := func(out probe.Outcome, a string) probe.Result {
		r := probe.Result{Outcome: out}
		if a != "" {
			r.Answers = []probe.Record{{Type: "A", Data: a}}
		}
		return r
	}
	real, wrong := res(probe.OutcomeAnswer, "157.240.1.35"), res(probe.OutcomeAnswer, "41.33.5.5")
	gone, private := res(probe.OutcomeNXDomain, ""), res(probe.OutcomeAnswer, "10.10.34.35")
	for i, c := range []struct {
		router, cf, enc probe.Result
		fake            map[string]bool
		want            bool
	}{
		{gone, gone, real, nil, true},
		{private, private, real, nil, true},
		{wrong, wrong, real, map[string]bool{"router": true, "cf": true}, true},
		{wrong, wrong, real, nil, false},  // only different, not shown to be false
		{private, real, real, nil, false}, // the public server still tells the truth
		{private, gone, gone, nil, false}, // an office name the encrypted server cannot know
	} {
		if got := changedOnTheWay(map[string]probe.Result{"router": c.router, "cf": c.cf, "enc": c.enc}, c.fake, addr); got != c.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
	delete(addr, "cf") // without a public server it may just be a local name
	if changedOnTheWay(map[string]probe.Result{"router": gone, "enc": real}, nil, addr) {
		t.Error("blamed the network for one local server")
	}
}

// www.bing.com: many addresses in two rounds, and the one that mattered was the
// seventh, so it was never checked.
func TestPickAddressesTakesLastAnswersFirst(t *testing.T) {
	var rs []probe.Result
	for round := 0; round < 2; round++ {
		for v := 0; v < 4; v++ {
			rs = append(rs, probe.Result{Vantage: fmt.Sprint(v), ObservedAt: time.Unix(int64(round*10), 0), Outcome: probe.OutcomeAnswer,
				Answers: []probe.Record{{Type: "A", Data: fmt.Sprintf("54.%d.0.%d", round, v)}}})
		}
	}
	got := pickAddresses(rs)
	if want := "54.1.0.0 54.1.0.1 54.1.0.2 54.1.0.3"; len(got) != sitesPerName || strings.Join(got[:4], " ") != want {
		t.Errorf("got %v, want %s first", got, want)
	}
}

func TestPickAddresses(t *testing.T) {
	var rs []probe.Result
	for i := 0; i < 3; i++ {
		var as []probe.Record
		for j := 0; j < 8; j++ {
			as = append(as, probe.Record{Type: "A", Data: fmt.Sprintf("54.%d.0.%d", i, j)})
		}
		rs = append(rs, probe.Result{Vantage: fmt.Sprint(i), Outcome: probe.OutcomeAnswer, Answers: as})
	}
	rs = append(rs, probe.Result{Outcome: probe.OutcomeAnswer, Answers: []probe.Record{{Type: "A", Data: "10.0.0.1"}}})
	got := pickAddresses(rs)
	if len(got) != sitesPerName || got[0] != "54.0.0.0" || got[1] != "54.1.0.0" || got[2] != "54.2.0.0" {
		t.Errorf("%v", got)
	}
}

// A router that needs longer than a try to say "not found" was called silent when
// none of the checked names exists for it.
func TestSlowMissingNamesAlone(t *testing.T) {
	slowZone := func(z zone, all bool) string {
		return plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
			r := z.reply(q)
			if all || r.Rcode == dns.RcodeNameError {
				time.Sleep(300 * time.Millisecond) // the tries wait 200 ms
			}
			w.WriteMsg(r)
		})
	}
	good := zone{"google.com.": "8.8.4.4"}
	v := check(t, quickApp(), []string{"gogle-typo.com"}, "a="+good.plain(t), "b="+slowZone(good, false))
	wantVerdict(t, v, "yellow", 1, "No server found an address for gogle-typo.com")
	if len(v.Notes) != 1 || !strings.HasPrefix(v.Notes[0].Text, "b is slow with names that don't exist") {
		t.Errorf("notes %+v", v.Notes)
	}
	// Silent, or too slow for a name that does exist: still reported, once.
	wantVerdict(t, check(t, quickApp(), []string{"gogle-typo.com"}, "a="+good.plain(t), "b="+deadServer(t)), "yellow", 2, "b did not answer at all")
	quiet := plainServer(t, func(dns.ResponseWriter, *dns.Msg) {})
	wantVerdict(t, check(t, quickApp(), []string{"gogle-typo.com"}, "a="+good.plain(t), "b="+quiet), "yellow", 2, "b did not answer at all")
	v = check(t, quickApp(), []string{"google.com"}, "a="+good.plain(t), "b="+slowZone(good, true))
	wantVerdict(t, v, "yellow", 1, "b is slow to answer google.com (about 0.3 seconds)")
	if len(v.Notes) != 0 {
		t.Errorf("notes %+v", v.Notes)
	}
}

// Weak Wi-Fi: a server that loses packets but answers everything in the end is
// not accused of anything (Windows laptop test of 1.0.0).
func TestPacketLossAccusesNobody(t *testing.T) {
	names := []string{"google.com", "amazon.com", "github.com", "apple.com", "wikipedia.org"}
	z := zone{}
	for _, n := range names {
		z[n+"."] = "8.8.4.4"
	}
	lossy := func(lose func(name string, n int) bool) string {
		var mu sync.Mutex
		seen := map[string]int{}
		return plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
			mu.Lock()
			seen[q.Question[0].Name]++
			lost := lose(q.Question[0].Name, seen[q.Question[0].Name])
			mu.Unlock()
			if !lost {
				w.WriteMsg(z.reply(q))
			}
		})
	}
	run := func(ns []string, addr string) Verdict {
		a := quickApp()
		a.Tries = 2
		return check(t, a, ns, "good="+z.plain(t), "lossy="+addr)
	}
	twice := func(name string, n int) bool { return name == "amazon.com." && n <= 2 }
	wantVerdict(t, run(names, lossy(twice)), "green", 0, "")
	wantVerdict(t, run([]string{"amazon.com"}, lossy(twice)), "green", 0, "")
	burst := func(name string, n int) bool { return name == "amazon.com." && n <= 4 }
	wantVerdict(t, run(names, lossy(burst)), "green", 0, "")
	for seed := range int64(6) {
		rnd := rand.New(rand.NewSource(seed))
		v := run(names, lossy(func(string, int) bool { return rnd.Intn(100) < 15 }))
		if has(v.Problems, "modern DNS questions") != nil || has(v.Problems, "disagreed") != nil || has(v.Problems, "keep giving different") != nil {
			t.Errorf("seed %d: %+v", seed, v.Problems)
		}
	}
	// A path that really drops them is still found.
	old := plainServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if q.IsEdns0() == nil {
			w.WriteMsg(z.reply(q))
		}
	})
	if v := run(names, old); has(v.Problems, "something drops modern DNS questions") == nil {
		t.Errorf("missed a path that drops EDNS: %+v", v.Problems)
	}
}

// An IPv6 server is useless without IPv6 internet; the advice says so.
func TestSilentIPv6ServerAdvice(t *testing.T) {
	good := zone{"google.com.": "8.8.4.4"}
	v := check(t, quickApp(), []string{"google.com"}, "a="+good.plain(t), "six=[2001:db8::1]:53")
	p := has(v.Problems, "six did not answer at all")
	if p == nil || !strings.Contains(p.Advice, "IPv6") || !strings.Contains(p.AdviceAR, "IPv6") {
		t.Errorf("%+v", v.Problems)
	}
	v = check(t, quickApp(), []string{"google.com"}, "a="+good.plain(t), "four="+deadServer(t))
	if p := has(v.Problems, "four did not answer at all"); p == nil || strings.Contains(p.Advice, "IPv6") {
		t.Errorf("%+v", v.Problems)
	}
}
