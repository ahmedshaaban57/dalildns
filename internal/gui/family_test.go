package gui

import (
	"math/rand"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsrel/internal/probe"

	"github.com/miekg/dns"
)

// house is a made-up network: which names exist, and how one server behaves.
type house struct {
	slow    func(name string) bool        // answers these late
	drop    func(name string, n int) bool // never answers this one (n-th question for the name)
	loss    int                           // percent of questions lost
	seed    int64
	knows   zone
	dropQ   func(*dns.Msg) bool // never answers these questions
	delay   time.Duration       // for every answer
	rcode   func(*dns.Msg) int  // answers these with an error (0: not)
	rewrite string              // the address it gives for missing names
	merged  bool                // like dnsmasq: a repeated question is answered together with the first
}

// lateness is longer than one try (200 ms), as 3 s is to 2 s.
var lateness, jobLimit = 320 * time.Millisecond, 15 * time.Second

// places is how many checks run at once: they mostly wait for made-up servers.
var places = 24

// REALTIME=1 runs the made-up servers with the waits that people get.
var realtime = os.Getenv("REALTIME") != ""

func init() {
	if realtime {
		lateness, jobLimit, places = 3100*time.Millisecond, 3*time.Minute, 80
	}
}

func (h house) start(t *testing.T) string { return h.startOn(t, "127.0.0.1") }

// outsideIP is where servers run that cannot know private names (see patientApp).
const outsideIP = "127.0.0.2"

func (h house) startOn(t *testing.T, ip string) string {
	var mu sync.Mutex
	rnd, count, first := rand.New(rand.NewSource(h.seed)), map[string]int{}, map[string]time.Time{}
	return serverOn(t, ip, func(w dns.ResponseWriter, q *dns.Msg) {
		n := q.Question[0].Name
		mu.Lock()
		count[n]++
		lost := rnd.Intn(100) < h.loss || h.drop != nil && h.drop(n, count[n]) || h.dropQ != nil && h.dropQ(q)
		if _, ok := first[n]; !ok && !lost {
			first[n] = time.Now()
		}
		began := first[n]
		mu.Unlock()
		if lost {
			return
		}
		if h.slow != nil && h.slow(n) {
			wait := lateness
			if h.merged {
				wait = lateness - time.Since(began)
				if wait <= 0 { // the first ones are answered; this one starts again
					mu.Lock()
					first[n] = time.Now()
					mu.Unlock()
					wait = lateness
				}
			}
			time.Sleep(wait)
		}
		time.Sleep(h.delay)
		if h.rcode != nil && h.rcode(q) != 0 {
			w.WriteMsg(new(dns.Msg).SetRcode(q, h.rcode(q)))
			return
		}
		if m := h.knows.reply(q); h.rewrite != "" && m.Rcode == dns.RcodeNameError && q.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(n + " 60 IN A " + h.rewrite)
			m.Rcode, m.Answer = 0, []dns.RR{rr}
			w.WriteMsg(m)
			return
		}
		w.WriteMsg(h.knows.reply(q))
	})
}

var world = zone{"google.com.": "8.8.4.4", "github.com.": "140.82.121.4", "wikipedia.org.": "185.15.58.224", "example.org.": "93.184.216.34"}

func isMissing(n string) bool { return world[n] == "" }

func patientApp() *App {
	a := quickApp()
	a.Tries, a.Recheck = 2, 3
	if realtime {
		a.Timeout, a.RecheckGap = 2*time.Second, 200*time.Millisecond
	}
	a.Gateways = func() ([]probe.Gateway, error) { return []probe.Gateway{{IP: outsideIP}}, nil }
	return a
}

// A healthy but slow router must never be blamed, whatever mix of names is
// asked and whichever packets get lost (two Windows tests, 2026-12-29).
func TestSlowRouterIsNeverBlamed(t *testing.T) {
	sites := []string{"google.com", "github.com", "wikipedia.org", "example.org"}
	vpn := zone{"wiki.acme.example.": "10.1.2.3"}
	for n, a := range world {
		vpn[n] = a
	}
	lists := map[string][]string{
		"sites":                  sites,
		"sites and a typo":       append([]string{"gogle-typo-12345.com"}, sites...),
		"sites, typos, private":  append([]string{"gogle-typo-12345.com", "githb-typo.com", "wiki.acme.example"}, sites...),
		"one site and typos":     {"google.com", "a-typo.com", "b-typo.com", "c-typo.com"},
		"only a typo":            {"gogle-typo-12345.com"},
		"only a private name":    {"wiki.acme.example"},
		"private name and typo":  {"wiki.acme.example", "gogle-typo-12345.com"},
		"site and a private one": {"google.com", "wiki.acme.example"},
	}
	type situation struct {
		name  string
		house house
		rest  int // loss on the other servers
	}
	situations := []situation{
		{"no loss", house{}, 0}, {"no loss, merged", house{merged: true}, 0},
		{"long waits lost at first", house{drop: func(n string, i int) bool { return strings.HasPrefix(n, probe.NXPrefix) && i <= 2 }}, 0},
		{"8% lost", house{loss: 8, seed: 1}, 8}, {"8% lost, merged", house{loss: 8, seed: 2, merged: true}, 8}, {"13% lost", house{loss: 13, seed: 3}, 13},
	}
	var jobs []func()
	for lname, names := range lists {
		for _, s := range situations {
			jobs = append(jobs, func() {
				h := s.house
				h.slow, h.knows, h.seed = isMissing, world, h.seed+extraSeed()
				a := patientApp()
				v := checkKinds(t, a, names, 2, map[string]string{
					"router": h.start(t),
					"pub":    house{knows: world, loss: s.rest, seed: 11 + extraSeed()}.startOn(t, outsideIP),
					"vpn":    house{knows: vpn, loss: s.rest, seed: 12 + extraSeed()}.start(t),
				})
				for _, p := range v.Problems {
					if !strings.HasPrefix(p.Text, "No server found an address for") {
						t.Errorf("%s/%s: %s | %+v", lname, s.name, p.Text, p.Servers)
					}
				}
				told := false // slow with missing names, which is true
				for _, n := range v.Notes {
					told = told || strings.HasPrefix(n.Text, "router is slow with names that don't exist")
				}
				if s.name == "no loss" && !told {
					t.Errorf("%s: the slow router is not noted: %+v", lname, v.Notes)
				}
				for _, n := range v.Notes {
					if strings.Contains(n.Text, "answer at all") {
						t.Errorf("%s/%s: note %s", lname, s.name, n.Text)
					}
				}
			})
		}
	}
	atOnce(jobs)
}

// The same patience must not hide real faults, also on a lossy line.
func TestRealFaultsAreStillFound(t *testing.T) {
	sites := []string{"google.com", "github.com", "wikipedia.org", "example.org"}
	is := func(want string) func(string, int) bool { return func(n string, _ int) bool { return n == want } }
	wrong := zone{"google.com.": "8.8.4.4", "github.com.": "10.9.9.9", "wikipedia.org.": "185.15.58.224", "example.org.": "93.184.216.34"}
	var jobs []func()
	for name, c := range map[string]struct {
		house house
		names []string
		want  string
	}{
		"silent":                   {house{knows: world, drop: func(string, int) bool { return true }}, sites, "router did not answer at all"},
		"silent about missing":     {house{knows: world, drop: func(n string, _ int) bool { return isMissing(n) }}, sites, "router doesn't answer names that don't exist"},
		"silent about one site":    {house{knows: world, drop: is("github.com.")}, sites, "router did not answer github.com"},
		"slow about one site":      {house{knows: world, slow: func(n string) bool { return n == "github.com." }}, sites, "router is slow to answer github.com"},
		"slow missing, one silent": {house{knows: world, slow: isMissing, drop: is("github.com.")}, sites, "router did not answer github.com"},
		"wrong address":            {house{knows: wrong}, sites, "github.com"},
		"says a site is missing":   {house{knows: zone{"google.com.": "8.8.4.4", "wikipedia.org.": "185.15.58.224", "example.org.": "93.184.216.34"}}, sites, "disagree about whether github.com exists"},
		"slowly says it is missing": {house{slow: func(n string) bool { return n == "github.com." || isMissing(n) },
			knows: zone{"google.com.": "8.8.4.4", "wikipedia.org.": "185.15.58.224", "example.org.": "93.184.216.34"}}, sites, "router did not answer github.com"},
	} {
		for _, loss := range []int{0, 8} {
			jobs = append(jobs, func() {
				h := c.house
				h.loss, h.seed = loss, 21+extraSeed()
				v := checkKinds(t, patientApp(), c.names, 2, map[string]string{
					"router": h.start(t), "pub": house{knows: world, loss: loss, seed: 22 + extraSeed()}.start(t), "other": house{knows: world, loss: loss, seed: 23 + extraSeed()}.start(t),
				})
				if has(v.Problems, c.want) == nil {
					t.Errorf("%s, loss %d%%: want %q in %+v", name, loss, c.want, v.Problems)
				}
			})
		}
	}
	atOnce(jobs)
}
