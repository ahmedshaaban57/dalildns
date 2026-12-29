package compare

import (
	"fmt"
	"strings"

	"dnsrel/internal/probe"
)

// ClassEDNSDropped: a vantage got answers only when dnsrel sent plain DNS
// without the EDNS extension. Something on the path (an old router or
// firewall) drops queries that carry an OPT record.
const ClassEDNSDropped Class = "EDNS_DROPPED"

// ednsDropped builds one finding per vantage that has an observation with
// EDNSFallback. Pairwise comparison already treats the fallback answer as a
// normal answer; this only reports that it was needed. A vantage from which any
// EDNS question got a reply is left out: its silences were lost packets.
func ednsDropped(obs []probe.Result) []Finding {
	byV := map[string][]probe.Result{}
	total := map[string]int{}
	works := map[string]bool{}
	for _, o := range obs {
		total[o.Vantage]++
		if ednsReplied(o) {
			works[o.Vantage] = true
		}
		if o.EDNSFallback {
			byV[o.Vantage] = append(byV[o.Vantage], o)
		}
	}
	var out []Finding
	for _, v := range sortedKeys(byV) {
		if works[v] {
			continue
		}
		rs := byV[v]
		sortByTime(rs)
		last := rs[len(rs)-1]
		f := Finding{
			QName: "*", QType: "*", VantageA: v, Class: ClassEDNSDropped, Severity: severityOf(ClassEDNSDropped),
			Evidence: append([]probe.Result{}, rs...), Pairs: []PairView{},
		}
		f.Summary = fmt.Sprintf("%s only answered when dnsrel left out EDNS (a modern DNS extension). An old router or firewall on the path drops these queries; modern apps may time out.", v)
		f.Interpretation = []string{
			fmt.Sprintf("%d of %d queries to %s needed the plain-DNS fallback: the query with EDNS got no reply%s, then the same question without EDNS was answered (latest at %s, for %s). No question with EDNS got a reply from it.",
				len(rs), total[v], last.Resolver, afterTries(last), fmtTime(last.ObservedAt), strings.TrimSuffix(last.QName, ".")),
			"EDNS (RFC 6891) lets a query carry a larger UDP size and flags such as DNSSEC. Resolvers and apps send it by default, so a path that drops it makes lookups wait for the timeout before falling back, or fail outright.",
		}
		f.NextSteps = []string{
			"Update the firmware of the router or firewall in front of the resolver, and turn off any DNS inspection or \"DNS ALG\" feature on it.",
			"Confirm by hand: dig +edns @server name hangs, dig +noedns @server name answers.",
			"As a workaround for this vantage only, set edns_udp_size: -1 in the policy (or probe -edns -1); large answers then need TCP.",
		}
		f.Causes = []Cause{{Vantage: v, Issue: "drops DNS queries that carry EDNS"}}
		out = append(out, f)
	}
	return out
}

// ednsReplied reports whether an ordinary (UDP) question with EDNS got a reply.
// A vantage that sends no EDNS at all never has a fallback to judge.
func ednsReplied(o probe.Result) bool {
	if o.EDNSFallback {
		return o.EDNSAnswered
	}
	return o.RCode != "" && !probe.IsEncrypted(o.Resolver)
}

func afterTries(o probe.Result) string {
	if nr := noReplyText(o); nr != "" {
		// The fallback is recorded on the answer; the tries are those of the EDNS attempts.
		return " (" + strings.Replace(nr, "no reply", "no reply to the EDNS query", 1) + ")"
	}
	return ""
}
