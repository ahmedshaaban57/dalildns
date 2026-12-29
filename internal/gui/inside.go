package gui

import (
	"net/netip"
	"sort"
	"strings"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

// Names that work only, or differently, inside a company network, VPN or home.

func hostOf(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap().String()
	}
	return addr
}

func (s Server) isGateway() bool { return s.gateway || s.Kind == "router" }

// markGateways notes which servers are this computer's own gateways (the router,
// a phone hotspot), whatever the page offered them as.
func markGateways(servers []Server, gateways []probe.Gateway) {
	for i := range servers {
		for _, g := range gateways {
			servers[i].gateway = servers[i].gateway || g.IP == hostOf(servers[i].Addr)
		}
	}
}

// outsideServers returns the servers that cannot be expected to know a company's
// internal names: public ones, encrypted ones, and the router or hotspot. A
// router can still be the one that gives a home name its inside address.
func outsideServers(servers []Server) map[string]bool {
	out := map[string]bool{}
	for _, s := range servers {
		if probe.IsEncrypted(s.Addr) || compare.PublicUnicast(hostOf(s.Addr)) || s.isGateway() {
			out[s.Label] = true
		}
	}
	return out
}

// insideServer reports whether s is a private server that is not the router,
// such as the DNS server of a VPN or a company.
func insideServer(s Server) bool {
	return !s.isGateway() && !probe.IsEncrypted(s.Addr) && compare.PrivateUnicast(hostOf(s.Addr))
}

// ownNamesOnly returns the servers whose errors for other names are normal: VPN
// servers next to this computer's own DNS that know a name of their network.
// (Tailscale's 100.100.100.100 sends SERVFAIL for every name outside it.)
func ownNamesOnly(rep compare.Report, servers []Server) map[string]bool {
	out := map[string]bool{}
	for _, s := range servers {
		for _, f := range rep.Findings {
			if f.Inside == s.Label && s.Kind != "system" && insideServer(s) {
				out[s.Label] = true
			}
		}
	}
	return out
}

func ownNamesNote(label, labelAR string) Problem {
	return Problem{Servers: []string{label}, Severity: compare.SevOK,
		Text:     label + " only answers names of its own network",
		Advice:   "This is normal for the DNS server of a VPN such as Tailscale: it replies with an error for other names. Nothing to fix while websites open.",
		TextAR:   labelAR + " بيرد على أسماء الشبكة بتاعته بس",
		AdviceAR: "ده طبيعي في سيرفر الـ DNS بتاع VPN زي Tailscale: بيرد بخطأ على أي اسم تاني. مفيش حاجة تتصلّح طول ما المواقع بتفتح.",
	}
}

// insideNames returns the names (QNAME) whose inside address is normal: they
// have INTERNAL_NAME findings and none of them needs attention.
func insideNames(rep compare.Report) map[string]bool {
	out := map[string]bool{}
	for _, f := range rep.Findings {
		if f.Class == compare.ClassInternal {
			ok, seen := out[f.QName]
			out[f.QName] = (ok || !seen) && f.Severity == compare.SevOK
		}
	}
	for n, ok := range out {
		if !ok {
			delete(out, n)
		}
	}
	return out
}

// sameFromInside reports whether f, about an outside server that gave an inside
// address (the network answers in its place), only repeats what a server inside
// the network says about the name.
func sameFromInside(rep compare.Report, f compare.Finding, addr map[string]string) bool {
	if compare.PrivateUnicast(hostOf(addr[f.Inside])) {
		return false
	}
	for _, g := range rep.Findings {
		if g.QName == f.QName && g.QType == f.QType && g.Inside != "" && compare.PrivateUnicast(hostOf(addr[g.Inside])) {
			return true
		}
	}
	return false
}

// insideNote is the one remark about all normal internal names.
func insideNote(rep compare.Report, servers []Server, normal map[string]bool, ar func(string) string) []Problem {
	var names []string
	for n := range normal {
		names = append(names, strings.TrimSuffix(n, "."))
	}
	if len(names) == 0 {
		return []Problem{}
	}
	sort.Strings(names)
	gave := map[string]bool{}
	for _, f := range rep.Findings {
		if normal[f.QName] {
			gave[f.Inside] = true
		}
	}
	// The server to keep is a private one; a public one only gives inside
	// addresses when the network answers in its place.
	keep, keepAR, involved, own := "your current DNS server", "سيرفر الـ DNS الحالي", []string{}, true
	for _, s := range servers {
		if gave[s.Label] && compare.PrivateUnicast(hostOf(s.Addr)) {
			keep, keepAR, involved, own = s.Label, ar(s.Label), []string{s.Label}, s.Kind == "system"
			break
		}
	}
	p := Problem{
		Class: compare.ClassInternal, Servers: involved, Severity: compare.SevOK,
		Text:     "Your network or VPN has its own address for " + namesText(names),
		Advice:   "This is normal for work and home names. Keep using " + keep + " while you are connected: other servers do not know this address, so the name may stop working with them.",
		TextAR:   "شبكتك أو الـ VPN بتاعك ليهم عنوان خاص بيهم لـ " + namesTextAR(names),
		AdviceAR: "ده طبيعي في أسماء الشغل والبيت. خليك على " + keepAR + " طول ما إنت متصل، لأن السيرفرات التانية ما تعرفش العنوان ده، وممكن الاسم ما يفتحش معاها.",
	}
	if !own { // not the server this computer uses, so there is nothing to keep
		p.Advice = "This is normal for work and home names. Only " + keep + " knows this address; the other servers do not need to."
		p.AdviceAR = "ده طبيعي في أسماء الشغل والبيت. " + keepAR + " بس هو اللي يعرف العنوان ده، ومش مطلوب من السيرفرات التانية تعرفه."
	}
	return []Problem{p}
}
