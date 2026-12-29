package gui

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

// Server is one DNS server in a check: Label is the name people see (and the
// vantage name in the report), Addr is host:port.
type Server struct {
	Label string `json:"label"`
	Addr  string `json:"addr"`
	Kind  string `json:"kind,omitempty"` // what the page offered it as; used to name it in Arabic
	// gateway is set when Addr is one of this computer's gateways.
	gateway bool
}

// Problem is one plain-words problem with what to do about it.
type Problem struct {
	Class    compare.Class    `json:"class,omitempty"` // empty when it is not about one label
	Servers  []string         `json:"servers"`         // labels of the servers involved
	Text     string           `json:"text"`
	Advice   string           `json:"advice"`
	TextAR   string           `json:"text_ar"`
	AdviceAR string           `json:"advice_ar"`
	Severity compare.Severity `json:"severity"`
}

// Verdict is the answer shown in the big coloured box.
type Verdict struct {
	Color      string    `json:"color"` // green, yellow or red
	Headline   string    `json:"headline"`
	HeadlineAR string    `json:"headline_ar"`
	Problems   []Problem `json:"problems"`
	// Notes are remarks about things that are normal; they do not change Color.
	Notes []Problem `json:"notes"`
	// Late lists the servers that only seem silent: every question they left
	// open was for a name that does not exist, and they are slow to say so.
	Late []string `json:"late"`
}

// Entry explains one finding label in plain words.
type Entry struct {
	Meaning  string `json:"meaning"`
	WhatToDo string `json:"what_to_do"`
}

// Glossary explains every class in plain words, keyed by the class name.
func Glossary() map[compare.Class]Entry {
	return map[compare.Class]Entry{
		compare.ClassUnexpected:      {"Two DNS servers gave different addresses for the same name, and nothing says that is expected.", "Run the check again. If it keeps happening, one of the servers is giving a wrong or outdated address; try a different DNS server."},
		compare.ClassPolicyViolation: {"A name that is meant to differ between places has an address that was not allowed.", "Ask whoever runs your network which address is right."},
		compare.ClassOutcome:         {"One server found the name and the other said it does not exist (or has no address of that kind).", "Run the check again. If it stays, the server that cannot find the name is the one to fix or avoid."},
		compare.ClassInconclusive:    {"One server did not give a usable answer, so the two could not be compared.", "Check that the server's address is right and reachable, then run the check again."},
		compare.ClassStaleCache:      {"One server was probably still remembering an old address and then caught up.", "Usually nothing. If sites keep opening the wrong place, restart the router or flush this computer's DNS cache."},
		compare.ClassTransient:       {"The servers disagreed for a moment and then agreed again.", "Nothing to do unless it keeps coming back."},
		compare.ClassServingStale:    {"A server kept reusing a saved answer after it should have fetched a new one.", "Nothing while the answer is the same as the others'. If sites open the wrong place, restart that server (often your router) or switch to another DNS server."},
		compare.ClassOptimisticCache: {"A server gave a remembered answer while fetching a fresh one. This is a normal speed-up.", "Nothing."},
		compare.ClassDeclared:        {"The servers differ on purpose (for example, office and VPN show different addresses).", "Nothing."},
		compare.ClassCDN:             {"Big sites give each DNS server the address of a copy of the site near it, so addresses differ. This is normal.", "Nothing."},
		compare.ClassBlocked:         {"A server keeps you from a site on purpose: it gives a dead-end address, or says that the name is blocked. Ad blockers and filters work this way.", "Nothing, if you use an ad blocker or filter. If the site should open, allow it there."},
		compare.ClassInternal:        {"A server inside your network or VPN gives this name an address that only works there. Companies set up their own names this way (split DNS).", "Nothing, if the name belongs to your work or home. Keep using that server while you are connected."},
		compare.ClassOrderOnly:       {"Both servers gave the same addresses in a different order. This is harmless.", "Nothing."},
		compare.ClassMatch:           {"Both servers gave the same answer.", "Nothing."},
		compare.ClassIntermittent:    {"A server's answer flips back and forth between asks.", "Try another DNS server; if the problem goes away, the first one is unreliable."},
		compare.ClassNXRewriting:     {"A server sends you to an address when you type a name that does not exist (often an ads or search page).", "Switch to a DNS server that does not do this, or turn off \"DNS assist\" or \"error redirect\" in the router."},
		compare.ClassMissingNoAnswer: {"A server answers real names, but for names that do not exist it stays silent or takes too long (so programs wait) or replies with an error, instead of saying 'not found'.", "Update the router or choose another DNS server."},
		compare.ClassDNSSECFailure:   {"A server refused to answer because the name's security signatures did not check out (DNSSEC).", "The site's DNS setup may be broken. Try another DNS server; do not turn off security checks unless you know why."},
		compare.ClassCNAMEOrderRisk:  {"A server sends its answer in an unusual order that some older programs cannot read.", "Use another DNS server, or update the router."},
		compare.ClassEDNSDropped:     {"Something between you and a server drops modern DNS questions, so answers are slow until the old style is used.", "Update the router or firewall firmware and turn off any DNS filtering feature on it."},
	}
}

// sameNow reports whether both servers gave the same addresses the last time.
func sameNow(f compare.Finding) bool {
	last := map[string]probe.Result{}
	for _, o := range f.Evidence {
		if usable(o) && !o.ObservedAt.Before(last[o.Vantage].ObservedAt) {
			last[o.Vantage] = o
		}
	}
	x, okA := last[f.VantageA]
	y, okB := last[f.VantageB]
	return okA && okB && slices.Equal(slices.Sorted(slices.Values(probe.Addresses(x.Answers))), slices.Sorted(slices.Values(probe.Addresses(y.Answers))))
}

type group struct {
	class   compare.Class
	a, b    string // server labels; b is empty for single-server findings
	names   []string
	sev     compare.Severity
	allPub  bool // every address in the evidence is public
	nameSet map[string]bool
	// others counts the servers a disagrees with, when a is the odd one out.
	others int
	// failure is how an INCONCLUSIVE server failed: "silent", "error" or, when
	// neither server could answer, "both".
	failure string
	// For MISSING_NAME_NO_ANSWER: tests without a reply, and with an error.
	silent, replied int
	delayMS         float64 // how long it takes when it does answer them
	saved           bool    // SERVING_STALE, and the saved answer is the same as the other server's
	vpn             bool    // server a looks like the DNS server of a VPN or company
	lateMS          float64 // INCONCLUSIVE: it did answer, after this long
	missing         bool    // and no server knows an address for the names
	fake            bool    // the one server a gives an address that is not the site
}

// Summarize turns a report into the plain verdict. Servers supplies the
// addresses, used to recognise two public resolvers.
func Summarize(rep compare.Report, servers []Server) Verdict {
	return summarize(rep, servers, extras{})
}

func summarize(rep compare.Report, servers []Server, e extras) Verdict {
	addr, names, kind := map[string]string{}, map[string]string{}, map[string]string{}
	for _, s := range servers {
		addr[s.Label], names[s.Label], kind[s.Label] = s.Addr, labelAR(s), s.Kind
	}
	ar := func(label string) string {
		if n := names[label]; n != "" || label == "" {
			return n
		}
		return ltr(label)
	}
	// A server that answered nothing at all gets one problem; its
	// per-name "no answer" findings would only repeat it.
	silent, notInTime := map[string]bool{}, map[string]bool{}
	var problems []Problem
	for _, v := range rep.Vantages {
		if v.Count > 0 && max(v.NoReply, v.Timeouts) >= v.Count {
			notInTime[v.Name], silent[v.Name] = true, v.AnsweredLater == 0
		}
	}
	inside, outside := insideNames(rep), outsideServers(servers)
	late := onlySlowWithMissing(rep, notInTime, inside, outside)
	for v := range late {
		delete(silent, v)
	}
	own, gaveErrors := ownNamesOnly(rep, servers), map[string]bool{}
	vpnLike, slow := map[string]bool{}, slowServers(rep)
	for _, s := range servers {
		vpnLike[s.Label] = insideServer(s)
	}
	w := wideProblems(rep, addr, silent, inside, slow, e, ar)
	ownDNSWorks := false
	for _, s := range servers {
		ownDNSWorks = ownDNSWorks || s.Kind == "system" && !silent[s.Label]
	}
	for _, v := range rep.Vantages {
		switch {
		case !silent[v.Name] || w.quiet:
		case probe.IsEncrypted(addr[v.Name]):
			problems = append(problems, Problem{
				Text:     "The encrypted server " + v.Name + " could not be reached",
				Advice:   "This network may block encrypted DNS, as some offices do. The other results stand, but the check cannot tell whether answers are changed on the way.",
				Servers:  []string{v.Name},
				TextAR:   "ماقدرناش نوصل للسيرفر المشفّر " + ar(v.Name),
				AdviceAR: "ممكن الشبكة دي بتمنع الـ DNS المشفّر، زي شبكات شغل كتير. باقي النتايج صحيحة، بس مش هنقدر نعرف لو الردود بتتغيّر في السكة.",
				Severity: compare.SevLow,
			})
		default:
			p := Problem{
				Text:     v.Name + " did not answer at all",
				Advice:   "Check that this server's address is right and that you are online, then try again. If it is your router, restart it.",
				Servers:  []string{v.Name},
				TextAR:   ar(v.Name) + " ما ردش خالص",
				AdviceAR: "اتأكد إن عنوان السيرفر ده صح وإن النت شغال، وبعدين جرّب تاني. لو ده الراوتر، اقفله وافتحه.",
				Severity: compare.SevMedium,
			}
			switch k := kind[v.Name]; {
			case k == "system" && compare.PrivateUnicast(hostOf(addr[v.Name])):
				p.Advice = "Websites may not open while this server is silent. If you use a work VPN, connect it again, or close it completely if you have finished. If this is your router, restart it. Then run the check again."
				p.AdviceAR = "ممكن المواقع ما تفتحش طول ما السيرفر ده ساكت. لو بتستخدم VPN شغل، وصّله تاني، أو اقفله خالص لو خلصت. لو ده الراوتر، اقفله وافتحه. وبعدين أعد الفحص."
			case k != "system" && ownDNSWorks && (k == "router" || publicServer(addr[v.Name])):
				p.Advice = "This computer's own DNS works, so there may be nothing to fix. Company networks and VPNs often block other DNS servers while you are connected. Without a VPN, check the server's address, or restart it if it is your router."
				p.AdviceAR = "الـ DNS بتاع الكمبيوتر نفسه شغال، فممكن ما يكونش فيه حاجة محتاجة تتصلّح. شبكات الشغل والـ VPN كتير بتمنع سيرفرات الـ DNS التانية طول ما إنت متصل. لو مفيش VPN، راجع عنوان السيرفر، ولو ده الراوتر اقفله وافتحه."
				p.Severity = compare.SevLow
			}
			if ip, err := netip.ParseAddr(hostOf(addr[v.Name])); err == nil && ip.Is6() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				p.Advice = "This is an IPv6 address. It works only if your internet connection has IPv6, and many do not. Add the server's IPv4 address instead."
				p.AdviceAR = "ده عنوان IPv6، وبيشتغل بس لو النت عندك فيه IPv6، وناس كتير معندهاش. ضيف عنوان IPv4 بتاع السيرفر بداله."
			}
			problems = append(problems, p)
		}
	}
	problems = append(problems, w.problems...)
	var groups []*group
	idx := map[string]*group{}
	odd := oddOnesOut(rep, addr)
	answered := map[string]bool{} // names at least one server could answer
	for _, f := range rep.Findings {
		for _, o := range f.Evidence {
			if usable(o) {
				answered[f.QName+" "+f.QType] = true
			}
		}
	}
	found := foundNames(rep)
	invented := inventedNames(rep)
	badMissing := map[string]bool{} // servers whose trouble with missing names is told by itself
	for _, f := range rep.Findings {
		if f.Class == compare.ClassMissingNoAnswer {
			badMissing[f.VantageA] = true
		}
	}
	slowReal := map[string]bool{} // servers that are slow with real names too
	for _, f := range rep.Findings {
		for _, o := range f.Evidence {
			if o.LateOutcome == probe.OutcomeAnswer && o.Mode != probe.ModeNXProbe {
				slowReal[o.Vantage] = true
			}
		}
	}
	unconfirmed := map[string]bool{}
	for _, f := range rep.Findings {
		unconfirmed[f.QName] = unconfirmed[f.QName] || f.Unconfirmed
	}
	for _, f := range rep.Findings {
		if f.Class == compare.ClassOutcome && serverFailed(f) {
			f.Class = compare.ClassInconclusive // an error says nothing about whether the name exists
		}
		// A server that failed is named even when the name has a problem of its own.
		if f.Severity < compare.SevLow || f.VantageB != "" && w.skip[f.QName] && f.Class != compare.ClassInconclusive {
			continue
		}
		if f.Unconfirmed || unconfirmed[f.QName] && (f.Class == compare.ClassTransient || f.Class == compare.ClassStaleCache) {
			continue // one problem per name, from wideProblems
		}
		if f.Class == compare.ClassMissingNoAnswer && slowReal[f.VantageA] && compare.MissingNameDelay(f) > 0 {
			continue // "real websites are not affected" would be wrong
		}
		if invented[f.QName] && f.Class != compare.ClassInconclusive {
			continue
		}
		if f.Class == compare.ClassInconclusive && (silent[f.VantageA] || silent[f.VantageB]) {
			continue
		}
		a, b := f.VantageA, f.VantageB
		failure, others, fake, saved := "", 0, false, false
		if f.Class == compare.ClassInconclusive {
			a, failure = failedServer(f)
			b = ""
			if failure != "both" && inside[f.QName] && outside[a] {
				continue // it need not know a name of the network; how it says so is judged apart
			}
			if failure == "silent" && late[a] || failure != "both" && badMissing[a] && !found[f.QName] {
				continue // the message about missing names says why
			}
			if f.LateMS > 0 && w.skip[f.QName] && !found[f.QName] {
				continue // told as a name that no server found
			}
			if failure == "error" && own[a] {
				gaveErrors[a] = true
				continue
			}
			if failure == "both" {
				if answered[f.QName+" "+f.QType] {
					continue // each failing server is named by its pair with one that answered
				}
				a = "" // about the names, not about one server
			}
		} else if f.Class == compare.ClassBlocked && len(f.Causes) > 0 {
			a, b = f.Causes[0].Vantage, ""
		} else if f.Class == compare.ClassServingStale && len(f.Causes) > 0 {
			a, b = f.Causes[0].Vantage, "" // the pair's first server may be the healthy one
			if len(f.Causes) > 1 {
				b = f.Causes[1].Vantage
			}
			saved = sameNow(f)
		} else if f.Inside != "" {
			if sameFromInside(rep, f, addr) {
				continue
			}
			a, b = f.Inside, ""
		} else if len(f.NotTheSite) == 1 {
			a, b, fake = f.NotTheSite[0], "", true
		} else if o, ok := odd[oddKey(f)]; ok {
			a, b, others = o.server, "", o.others
		}
		isLate, missing := f.LateMS > 0, f.LateMS > 0 && !found[f.QName]
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d\x00%t\x00%t\x00%d\x00%t\x00%t", f.Class, a, b, failure, others, fake, saved, f.Severity, isLate, missing)
		g := idx[key]
		if g == nil {
			g = &group{class: f.Class, a: a, b: b, failure: failure, others: others, fake: fake, saved: saved, missing: missing, sev: f.Severity, allPub: true, nameSet: map[string]bool{}}
			idx[key] = g
			groups = append(groups, g)
		}
		g.lateMS = max(g.lateMS, f.LateMS)
		if f.Class == compare.ClassMissingNoAnswer {
			s, r := compare.MissingNameFailures(f)
			g.silent, g.replied = g.silent+s, g.replied+r
			g.delayMS = compare.MissingNameDelay(f)
		}
		if !g.nameSet[f.QName] {
			g.nameSet[f.QName] = true
			g.names = append(g.names, strings.TrimSuffix(f.QName, "."))
		}
		for _, o := range f.Evidence {
			for _, ad := range probe.Addresses(o.Answers) {
				if !publicAddr(ad) {
					g.allPub = false
				}
			}
		}
	}
	notes := append(insideNote(rep, servers, inside, ar), e.notes...)
	problems = append(problems, e.problems...)
	for _, g := range groups {
		// Saved: the address is right; only its copy is past its time. Missing:
		// only a mistyped name waits.
		normal := g.saved || g.missing && g.a != ""
		if g.class == compare.ClassMissingNoAnswer {
			if silent[g.a] {
				continue // reported above as not answering
			}
			errorsOnly := g.silent == 0 && g.replied > 0
			if errorsOnly && own[g.a] {
				gaveErrors[g.a] = true
				continue
			}
			// Only mistyped names wait or fail; websites are not affected.
			normal = errorsOnly && vpnLike[g.a] || g.delayMS > 0 && !slow[g.a]
			g.vpn = errorsOnly && vpnLike[g.a]
		}
		g.vpn = g.vpn || g.failure == "error" && vpnLike[g.a]
		text, advice := describe(g, addr)
		textAR, adviceAR := describeAR(g, ar(g.a), ar(g.b), g.isCDNLike(addr))
		if g.failure == "silent" && kind[g.a] == "system" && compare.PrivateUnicast(hostOf(addr[g.a])) {
			advice = "If you use a work VPN, check that it is still connected. " + advice
			adviceAR = "لو بتستخدم VPN شغل، اتأكد إنه لسه متصل. " + adviceAR
		}
		involved := []string{}
		for _, l := range []string{g.a, g.b} {
			if l != "" {
				involved = append(involved, l)
			}
		}
		p := Problem{Class: g.class, Servers: involved, Text: text, Advice: advice, TextAR: textAR, AdviceAR: adviceAR, Severity: g.sev}
		if normal {
			p.Severity = compare.SevInfo
			notes = append(notes, p)
			continue
		}
		problems = append(problems, p)
	}
	for _, s := range servers {
		if gaveErrors[s.Label] {
			notes = append(notes, ownNamesNote(s.Label, ar(s.Label)))
		}
	}
	problems = append(problems, notCompared(rep, ar)...)
	if len(problems) == 0 && rep.Compared() == 0 {
		problems = append(problems, Problem{Text: "Nothing was compared", Advice: "Pick at least two DNS servers and one website, then run the check again.",
			Servers: []string{}, TextAR: "ما اتقارنش حاجة", AdviceAR: "اختار على الأقل سيرفرين DNS وموقع واحد، وبعدين أعد الفحص.", Severity: compare.SevMedium})
	}
	sort.SliceStable(problems, func(i, j int) bool { return problems[i].Severity > problems[j].Severity })

	v := Verdict{Problems: problems, Color: "green", Headline: "Your DNS is fine", HeadlineAR: headlineAR(problems), Notes: notes, Late: []string{}}
	for _, s := range servers {
		if late[s.Label] {
			v.Late = append(v.Late, s.Label)
		}
	}
	if v.Problems == nil {
		v.Problems = []Problem{}
	}
	if len(problems) == 0 {
		return v
	}
	v.Color = "yellow"
	if problems[0].Severity >= compare.SevHigh {
		v.Color = "red"
	}
	if len(problems) == 1 {
		v.Headline = "1 problem: " + problems[0].Text
	} else {
		v.Headline = fmt.Sprintf("%d problems found", len(problems))
	}
	return v
}

// foundNames returns the names (QNAME) for which any server gave an address,
// also when it came after a longer wait.
func foundNames(rep compare.Report) map[string]bool {
	found := map[string]bool{}
	for _, f := range rep.Findings {
		for _, o := range f.Evidence {
			if o.Mode != probe.ModeNXProbe && (o.Outcome == probe.OutcomeAnswer || o.LateOutcome == probe.OutcomeAnswer) {
				found[f.QName] = true
			}
		}
	}
	return found
}

// inventedNames returns the names (QNAME) that only have an address because a
// server gives its address for missing names to them too. That is told once,
// about the server.
func inventedNames(rep compare.Report) map[string]bool {
	page := map[string]bool{} // server and the address it gives to made-up names
	for _, f := range rep.Findings {
		for _, o := range f.Evidence {
			if f.Class == compare.ClassNXRewriting && o.Mode == probe.ModeNXProbe {
				for _, ad := range probe.Addresses(o.Answers) {
					page[o.Vantage+" "+ad] = true
				}
			}
		}
	}
	invented, real := map[string]bool{}, map[string]bool{}
	for _, f := range rep.Findings {
		for _, o := range f.Evidence {
			if o.Mode == probe.ModeNXProbe {
				continue
			}
			for _, ad := range probe.Addresses(o.Answers) {
				if page[o.Vantage+" "+ad] {
					invented[f.QName] = true
				} else {
					real[f.QName] = true
				}
			}
		}
	}
	for n := range real {
		delete(invented, n)
	}
	return invented
}

// onlySlowWithMissing returns the servers in silent that did say "not found"
// after a longer wait and were asked nothing they should have known: no other
// server found an address either, or only one inside a network of its own.
func onlySlowWithMissing(rep compare.Report, silent, inside, outside map[string]bool) map[string]bool {
	found := foundNames(rep)
	out := map[string]bool{}
	for _, f := range rep.Findings {
		if f.Class != compare.ClassMissingNoAnswer || !silent[f.VantageA] || compare.MissingNameDelay(f) == 0 {
			continue
		}
		out[f.VantageA] = true
		for n := range found {
			if !inside[n] || !outside[f.VantageA] {
				delete(out, f.VantageA)
			}
		}
	}
	return out
}

// notCompared turns names that were left out of the comparison into problems:
// a check that skipped something must not come out green.
func notCompared(rep compare.Report, ar func(string) string) []Problem {
	names := map[string][]string{}
	first := map[string]compare.NotCompared{}
	var pairs []string
	for _, x := range rep.NotCompared {
		k := "Could not compare " + x.VantageA + " and " + x.VantageB
		if x.VantageB == "" {
			k = "Only " + x.VantageA + " was asked"
		}
		if names[k] == nil {
			pairs = append(pairs, k)
			first[k] = x
		}
		names[k] = append(names[k], strings.TrimSuffix(x.QName, "."))
	}
	var out []Problem
	for _, k := range pairs {
		x := first[k]
		textAR, involved := "ماقدرناش نقارن بين "+ar(x.VantageA)+" و"+ar(x.VantageB), []string{x.VantageA, x.VantageB}
		if x.VantageB == "" {
			textAR, involved = "ما سألناش غير "+ar(x.VantageA), involved[:1]
		}
		out = append(out, Problem{
			Servers:  involved,
			TextAR:   textAR + " في " + namesTextAR(names[k]),
			AdviceAR: "الردود جت بعيد عن بعض في الوقت. أعد الفحص، وقلل عدد المواقع لو كان بطيء.",
			Text:     k + " for " + namesText(names[k]),
			Advice:   "The answers came too far apart in time. Run the check again, with fewer websites if it was slow.",
			Severity: compare.SevMedium,
		})
	}
	return out
}

type oddOne struct {
	server string
	others int
}

func oddKey(f compare.Finding) string { return string(f.Class) + "\x00" + f.QName + "\x00" + f.QType }

// oddOnesOut finds the names on which one server disagrees with two or more
// others that do not disagree among themselves. Saying that once is clearer
// than listing every pair. The encrypted server is never the odd one: it is the
// one whose answers nobody can change on the way.
func oddOnesOut(rep compare.Report, addr map[string]string) map[string]oddOne {
	pairs := map[string][]compare.Finding{}
	for _, f := range rep.Findings {
		if (f.Class == compare.ClassUnexpected || f.Class == compare.ClassOutcome && !serverFailed(f)) && f.VantageB != "" {
			pairs[oddKey(f)] = append(pairs[oddKey(f)], f)
		}
	}
	out := map[string]oddOne{}
	for k, fs := range pairs {
		if len(fs) < 2 {
			continue
		}
		for _, s := range []string{fs[0].VantageA, fs[0].VantageB} {
			inAll := !probe.IsEncrypted(addr[s])
			for _, f := range fs {
				inAll = inAll && (f.VantageA == s || f.VantageB == s)
			}
			if inAll {
				out[k] = oddOne{s, len(fs)}
			}
		}
	}
	return out
}

// failedServer is the server of an INCONCLUSIVE finding that gave no usable
// answer (its last observation is not an answer, NODATA or NXDOMAIN), and how
// it failed: "silent" (no reply), "error" (a reply without an answer), or
// "both" when neither server could answer.
func failedServer(f compare.Finding) (string, string) {
	last := map[string]probe.Result{}
	for _, o := range f.Evidence {
		if o.Mode == "" || o.Mode == probe.ModeRecheck {
			last[o.Vantage] = o
		}
	}
	server, how := "", ""
	for _, v := range []string{f.VantageA, f.VantageB} {
		o, ok := last[v]
		if !ok || usable(o) {
			continue
		}
		if server != "" {
			return server, "both"
		}
		server, how = v, "error"
		if o.RCode == "" && o.Outcome != probe.OutcomeServFail && o.Outcome != probe.OutcomeRefused {
			how = "silent"
		}
	}
	if server == "" {
		return f.VantageA, "silent"
	}
	return server, how
}

// serverFailed reports whether one side of a finding ended without a usable answer.
func serverFailed(f compare.Finding) bool {
	last := map[string]probe.Result{}
	for _, o := range f.Evidence {
		last[o.Vantage] = o
	}
	for _, o := range last {
		if !usable(o) {
			return true
		}
	}
	return false
}

func usable(o probe.Result) bool {
	return o.Outcome == probe.OutcomeAnswer || o.Outcome == probe.OutcomeNoData || o.Outcome == probe.OutcomeNXDomain
}

func publicAddr(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

func publicServer(addr string) bool {
	if probe.IsEncrypted(addr) {
		return true
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return publicAddr(ap.Addr().String())
	}
	return publicAddr(addr)
}

func namesText(names []string) string {
	switch {
	case len(names) == 1:
		return names[0]
	case len(names) <= 3:
		return fmt.Sprintf("%d names (%s)", len(names), strings.Join(names, ", "))
	}
	return fmt.Sprintf("%d names (%s and %d more)", len(names), strings.Join(names[:3], ", "), len(names)-3)
}

// isCDNLike: two public servers gave different public addresses, which for a big
// site is usually its nearest copy.
func (g *group) isCDNLike(addr map[string]string) bool {
	return g.allPub && g.b != "" && publicServer(addr[g.a]) && publicServer(addr[g.b])
}

func describe(g *group, addr map[string]string) (text, advice string) {
	a, b, n := g.a, g.b, namesText(g.names)
	gl := Glossary()[g.class]
	advice = gl.WhatToDo
	switch g.class {
	case compare.ClassMissingNoAnswer:
		text = a + " doesn't answer names that don't exist"
		if g.silent == 0 && g.replied > 0 {
			text = a + " replies with an error for names that don't exist"
			if g.vpn {
				advice = "Some VPN servers, such as Tailscale's, do this. Nothing to fix while websites open."
			}
		}
		if g.delayMS > 0 {
			text = fmt.Sprintf("%s is slow with names that don't exist (about %.1f seconds)", a, g.delayMS/1000)
			advice = "A mistyped name hangs for a while before you see an error. Real websites are not affected, so you do not have to fix anything. A router update or another DNS server may help."
		}
	case compare.ClassBlocked:
		text = fmt.Sprintf("%s blocks %s", a, n)
	case compare.ClassInternal:
		text = fmt.Sprintf("%s gives an address inside your network for %s, but the internet has a public one", a, n)
		advice = "This is normal if the name belongs to your work or home network; then keep using this server. If it is a bank, a shop or any other public website, do not type passwords there and use another DNS server."
	case compare.ClassNXRewriting:
		text = a + " sends you to an address for names that don't exist (it rewrites mistakes, often to an ads page)"
	case compare.ClassInconclusive:
		text = a + " did not answer " + n
		advice = "This server may block the name, or could not reach the website's own DNS. Run the check again. If it stays, use another DNS server."
		switch g.failure {
		case "silent":
			if g.lateMS > 0 {
				text = fmt.Sprintf("%s is slow to answer %s (about %.1f seconds)", a, n, g.lateMS/1000)
				advice = "It does answer, but programs may give up before that. Run the check again. If it stays slow, use another DNS server."
			} else if g.sev == compare.SevLow { // it did answer when asked again
				text = a + " did not always answer " + n
				advice = "Some questions got lost, as happens on weak Wi-Fi or a busy line. The answers that came are right. Move closer to the router and run the check again."
			}
		case "error":
			text = a + " replied with an error for " + n
			if g.vpn {
				advice = "If this is the DNS server of a VPN, it may only know the names of that VPN, and then this is normal. " + advice
			}
		case "both":
			text = "The servers could not answer " + n
			advice = "When no server can answer, the problem is usually the website's own DNS, or your connection. Check the spelling and try again later."
		}
	case compare.ClassUnexpected:
		text = fmt.Sprintf("%s and %s give different addresses for %s", a, b, n)
		if g.others > 0 {
			text = fmt.Sprintf("%s gives a different address for %s than the other %d servers", a, n, g.others)
			advice = "Be careful with this server: the others agree with each other. Run the check again, and if it stays, use one of the others. For a name inside your own office or VPN, a difference can be on purpose."
		}
		if g.fake {
			text = fmt.Sprintf("%s sends you to an address that is not the real %s", a, n)
			advice = "The address showed another website's certificate. Do not type passwords there. Use a different DNS server; if this is a filter or work network you know, it may be on purpose."
		} else if g.isCDNLike(addr) {
			advice = "Different addresses for a big site are often normal (CDN): large sites hand out the address of the copy nearest to each server. If the site works for you, ignore this."
		}
	case compare.ClassPolicyViolation:
		text = fmt.Sprintf("%s and %s give an address that is not allowed for %s", a, b, n)
	case compare.ClassOutcome:
		text = fmt.Sprintf("%s and %s disagree about whether %s exists", a, b, n)
		if g.others > 0 {
			text = fmt.Sprintf("%s and the other %d servers disagree about whether %s exists", a, g.others, n)
		}
	case compare.ClassDNSSECFailure:
		text = fmt.Sprintf("%s refuses to answer for %s because its security check (DNSSEC) fails", a, n)
		if b != "" {
			text = fmt.Sprintf("%s or %s refuses to answer for %s because the security check (DNSSEC) fails", a, b, n)
		}
	case compare.ClassCNAMEOrderRisk:
		text = fmt.Sprintf("%s sends its answer for %s in an order some programs cannot read", a, n)
	case compare.ClassServingStale:
		text = fmt.Sprintf("%s keeps giving an old address for %s", a, n)
		if g.saved {
			return fmt.Sprintf("%s reuses a saved answer for %s", a, n),
				"It is the same answer the other servers give, so nothing is wrong now. If the site moves one day, this server may keep the old place for a while. Restart it only if sites stop opening."
		}
	case compare.ClassStaleCache:
		text = fmt.Sprintf("%s and %s briefly disagreed about %s because one remembered an old address", a, b, n)
	case compare.ClassTransient:
		text = fmt.Sprintf("%s and %s briefly disagreed about %s and then agreed", a, b, n)
	case compare.ClassIntermittent:
		text = fmt.Sprintf("%s and %s keep giving different answers for %s", a, b, n)
	case compare.ClassEDNSDropped:
		text = a + " is slow because something drops modern DNS questions on the way to it"
	default:
		text = fmt.Sprintf("%s: %s", g.class, n)
		if b != "" {
			text = fmt.Sprintf("%s and %s differ for %s", a, b, n)
		}
	}
	return text, advice
}
