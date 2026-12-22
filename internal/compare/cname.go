package compare

import (
	"fmt"
	"strings"

	"dnsrel/internal/probe"
)

// ClassCNAMEOrderRisk: a vantage returns a CNAME after the records it
// points to. Order-insensitive clients resolve the name, but glibc
// getaddrinfo (and some embedded stubs) sees an empty answer. That is what
// broke clients of 1.1.1.1 on 8 Jan 2026; see REA finding F10.
const ClassCNAMEOrderRisk Class = "CNAME_ORDER_RISK"

// checkCNAMEOrder looks at every observation from each vantage. When any
// has an order-sensitive answer, the finding is raised to CNAME_ORDER_RISK
// if it was otherwise harmless (MATCH, ORDER_ONLY, DECLARED_SPLIT_HORIZON);
// a more serious class is kept, with a note.
//
// Every observation, not just the latest (REA finding F14): dnsmasq 2.91
// relays an upstream's CNAME-last answer unchanged on a cache miss but
// rebuilds it CNAME-first from its cache, so only the first lookup after
// each expiry breaks glibc clients. Looking at the latest answer alone
// misses it whenever the cache is warm.
func checkCNAMEOrder(f *Finding) bool {
	type tally struct {
		total, risky int
		last         probe.Result // latest risky answer
		latestRisky  bool
	}
	byV := map[string]*tally{}
	for _, o := range f.Evidence { // evidence is oldest first
		if o.Mode != "" {
			continue
		}
		t := byV[o.Vantage]
		if t == nil {
			t = &tally{}
			byV[o.Vantage] = t
		}
		t.total++
		r := probe.CNAMEOrderRisk(o.QName, o.QType, o.Answers)
		if r {
			t.risky++
			t.last = o
		}
		t.latestRisky = r
	}
	var bad, who []string
	for _, v := range []string{f.VantageA, f.VantageB} {
		t, ok := byV[v]
		if !ok || t.risky == 0 {
			continue
		}
		o := t.last
		var order []string
		for _, r := range o.Answers {
			order = append(order, r.Type+" "+strings.TrimSuffix(r.Name, "."))
		}
		who = append(who, v)
		line := fmt.Sprintf("%s (%s) answered in the order [%s]: an order-sensitive client like glibc getaddrinfo follows the CNAME only from the top and sees %d of %d %s records",
			v, o.Resolver, strings.Join(order, ", "), len(probe.GlibcVisible(o.QName, o.QType, o.Answers)), countType(o.Answers, o.QType), o.QType)
		if t.risky < t.total {
			line += fmt.Sprintf(" (%d of %d answers had this order", t.risky, t.total)
			if !t.latestRisky {
				line += ", not the latest one"
			}
			line += ": a forwarder that relays the upstream's order on a cache miss and rebuilds it from cache, as dnsmasq does, breaks only the first lookup after each expiry)"
		}
		bad = append(bad, line)
		f.Causes = append(f.Causes, Cause{Vantage: v, Issue: "sends the CNAME after the records it points to (glibc clients get no address)"})
	}
	if len(bad) == 0 {
		return false
	}
	f.Interpretation = append(f.Interpretation, "CNAME after the records it points to: "+strings.Join(bad, "; ")+
		". "+ClientImpact+" A plain lookup tool (dig, blackbox_exporter, respdiff) reports success. On 8 Jan 2026 the same ordering from 1.1.1.1 made glibc clients fail and some Cisco switches reboot.")
	f.NextSteps = append(f.NextSteps, "Find which resolver on that path reorders the answer section (probe each hop with dnsrel probe) and fix or replace it; until then, glibc-based hosts behind it cannot resolve this name.",
		ForwarderOrder)
	switch f.Class {
	case ClassMatch, ClassOrderOnly, ClassDeclared:
		if f.Class != ClassDeclared {
			// The order-only reading ("order carries no meaning") is wrong here.
			kept := f.Interpretation[:0]
			for _, l := range f.Interpretation {
				if !strings.Contains(l, "carries no meaning") && !strings.Contains(l, "It can still matter if clients") {
					kept = append(kept, l)
				}
			}
			f.Interpretation = kept
			f.Summary = fmt.Sprintf("Same data at both locations, but %s returns the CNAME after the records it points to: glibc-based clients there (getaddrinfo) get no address.", strings.Join(who, " and "))
		} else {
			f.Summary = "Declared split horizon, but answer order breaks glibc clients at " + strings.Join(who, " and ") + ". " + f.Summary
		}
		f.Class = ClassCNAMEOrderRisk
		f.Severity = severityOf(f.Class)
		return true
	}
	return false
}

// ForwarderOrder is what the forwarders and resolvers labs measured when the
// upstream sent the CNAME last (REA findings F10, F14, F17).
const ForwarderOrder = "Which servers pass a CNAME-last answer through, measured in the dnsrel labs: on every answer AdGuard Home v0.107.80, Blocky 0.38.0 and CoreDNS 1.15.0 (forward); on the first lookup after each expiry only dnsmasq 2.91 and Pi-hole FTL v6.9; never (they rebuild it CNAME-first) Unbound 1.19.2, BIND 9.18, Knot Resolver 5.7.2 and systemd-resolved 255. Pointing affected clients at one of the rebuilding resolvers works around a CNAME-last upstream until it is fixed."

// ClientImpact is what the CNAME-order lab measured with real clients under
// REA (findings F11, F13): who is affected by a CNAME-last answer.
const ClientImpact = "Measured in the dnsrel lab: glibc 2.39 getaddrinfo failed (EAI_NODATA) on this order; musl 1.2.4 (Alpine) and Go's built-in resolver still returned the addresses. So glibc-based hosts (most Debian, Ubuntu, RHEL servers and desktops) are affected, Alpine containers and pure-Go services are not."

func countType(rs []probe.Record, t string) int {
	n := 0
	for _, r := range rs {
		if strings.EqualFold(r.Type, t) {
			n++
		}
	}
	return n
}
