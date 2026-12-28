package compare

import (
	"fmt"
	"net/netip"
	"strings"

	"dnsrel/internal/probe"
)

// ClassInternal: a server inside a network (company, VPN, home) gives a name an
// address inside that network, while servers outside do not know the name or
// give a public address. This is what ordinary split DNS looks like. Only
// reported when Options.Outside says which vantages are outside.
//
//	OK      the outside does not know the name, or the inside address proved
//	        with a valid certificate that it is the site
//	MEDIUM  the name also has a public address and nothing proves the inside one;
//	        a public website sent to a wrong private address looks the same
const ClassInternal Class = "INTERNAL_NAME"

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// PrivateUnicast reports whether s is an address used inside private networks:
// RFC 1918, IPv6 ULA, or the shared range that some VPNs use.
func PrivateUnicast(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsPrivate() || cgnat.Contains(ip)
}

func allPrivate(o probe.Result) bool {
	addrs := probe.Addresses(o.Answers)
	for _, a := range addrs {
		if !PrivateUnicast(a) {
			return false
		}
	}
	return o.Outcome == probe.OutcomeAnswer && len(addrs) > 0
}

// insideOf orients a pair as split DNS: in gave private addresses and out, a
// vantage outside the network, gave a public address or none at all.
func (c *context) insideOf(p Pair) (in, out probe.Result, ok bool) {
	for _, x := range [][2]probe.Result{{p.A, p.B}, {p.B, p.A}} {
		in, out = x[0], x[1]
		unknown := out.Outcome == probe.OutcomeNXDomain || out.Outcome == probe.OutcomeNoData
		if c.outside[out.Vantage] && !c.rewrites[in.Vantage] && allPrivate(in) && (unknown || allPublic(out)) {
			return in, out, true
		}
	}
	return in, out, false
}

// internalName fills f when every pair shows the same split DNS picture. It
// leaves well-known public sites alone, and addresses that showed somebody
// else's certificate.
func (c *context) internalName(f *Finding, pairs []Pair) bool {
	if len(c.outside) == 0 || c.pol.FindCDN(f.QName, f.QType) != nil {
		return false
	}
	in, out, ok := c.insideOf(pairs[len(pairs)-1])
	if !ok || c.site(f.QName, in) == probe.SiteBad {
		return false
	}
	for _, p := range pairs {
		if p.Kind == PairNoAnswer {
			continue
		}
		i, o, ok := c.insideOf(p)
		if !ok || i.Vantage != in.Vantage || o.Outcome != out.Outcome || !equal(probe.EffectiveAnswers(i), probe.EffectiveAnswers(in)) {
			return false
		}
	}
	name := strings.TrimSuffix(f.QName, ".")
	f.Class, f.Inside = ClassInternal, in.Vantage
	f.Interpretation = append(f.Interpretation, fmt.Sprintf("%s returned %s; %s returned %s.", in.Vantage, describe(in), out.Vantage, describe(out)))
	if out.Outcome != probe.OutcomeAnswer {
		f.Summary = fmt.Sprintf("%s is an internal name: %s knows it and gives an address inside the network, %s does not know it.", name, in.Vantage, out.Vantage)
		f.Interpretation = append(f.Interpretation, "Company, VPN and home names are usually set up this way, so that the outside cannot see them.")
		return true
	}
	f.Summary = fmt.Sprintf("%s has an address inside the network at %s and a public one at %s (split DNS).", name, in.Vantage, out.Vantage)
	if c.site(f.QName, in) == probe.SiteOK {
		f.Interpretation = append(f.Interpretation, "The inside address showed a valid certificate for the name, so it really is the site.")
		return true
	}
	f.Severity = SevMedium
	f.Interpretation = append(f.Interpretation, "The inside address could not prove that it is the site. Companies often set names up this way on purpose, but a public website sent to a wrong private address looks the same.")
	f.NextSteps = append(f.NextSteps, "Ask whoever runs the network whether the name is meant to have an inside address.")
	return true
}

// settleInternal clears "serves old answers" from names that are internal: many
// forwarders send their own local records with TTL 0 (dnsmasq does by default),
// the same value that marks an expired copy.
func settleInternal(rep *Report) {
	internal := map[string]bool{}
	for _, f := range rep.Findings {
		if f.Class == ClassInternal {
			internal[f.QName+" "+f.QType] = true
		}
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.Class != ClassServingStale || !internal[f.QName+" "+f.QType] || !allPrivate(f.Evidence[len(f.Evidence)-1]) {
			continue
		}
		rep.Counts[f.Class]--
		if rep.Counts[f.Class] == 0 {
			delete(rep.Counts, f.Class)
		}
		rep.Counts[ClassMatch]++
		f.Class, f.Severity, f.Causes, f.NextSteps = ClassMatch, SevOK, nil, nil
		f.Summary = "Both locations return the same address inside the network."
		f.Interpretation = []string{"The low TTL does not show an old copy here: DNS servers often send their own local records with TTL 0."}
	}
}
