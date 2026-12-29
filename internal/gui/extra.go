package gui

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

// Two checks that the comparison of IPv4 answers cannot make: names fixed in
// this computer's own hosts file, and IPv6 answers. Both speak up only on strong
// evidence. (IPv6 addresses often cannot be reached to be confirmed.)

// extras is what these checks add to a verdict.
type extras struct {
	problems, notes []Problem
	lines           []string        // for the downloaded report, in English
	explained       map[string]bool // names (QNAME) that need no "no server found it"
	v6only          map[string]bool // names (QNAME) that have only IPv6 addresses
	invented        map[string]bool // names that only have the address a server gives to missing ones
}

func (e *extras) add(sev compare.Severity, servers []string, text, advice, textAR, adviceAR string) {
	if servers == nil {
		servers = []string{}
	}
	p := Problem{Servers: servers, Text: text, Advice: advice, TextAR: textAR, AdviceAR: adviceAR, Severity: sev}
	if sev >= compare.SevLow {
		e.problems = append(e.problems, p)
	} else {
		e.notes = append(e.notes, p)
	}
	e.lines = append(e.lines, text+".")
}

// prover asks addresses to prove that they are a website, once each. An address
// that proves a made-up name as well proves nothing: something on the network
// signs whatever it is asked for.
type prover struct {
	a    *App
	mu   sync.Mutex
	memo map[string]probe.SiteCheck
}

func (p *prover) check(ctx context.Context, qname, ip string) probe.SiteCheck {
	key := qname + " " + ip
	p.mu.Lock()
	r, ok := p.memo[key]
	p.mu.Unlock()
	if ok {
		return r
	}
	at := net.JoinHostPort(ip, "443")
	r = p.a.CheckSite(ctx, strings.TrimSuffix(qname, "."), at)
	if r == probe.SiteOK && p.a.CheckSite(ctx, strings.TrimSuffix(probe.NXName("com"), "."), at) == probe.SiteOK {
		r = probe.SiteUnknown
	}
	p.mu.Lock()
	p.memo[key] = r
	p.mu.Unlock()
	return r
}

// checkAll checks ips at the same time and counts the proofs for and against.
func (p *prover) checkAll(ctx context.Context, qname string, ips []string) (ok, bad []string) {
	res := make([]probe.SiteCheck, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func() { defer wg.Done(); res[i] = p.check(ctx, qname, ip) }()
	}
	wg.Wait()
	for i, r := range res {
		switch r {
		case probe.SiteOK:
			ok = append(ok, ips[i])
		case probe.SiteBad:
			bad = append(bad, ips[i])
		}
	}
	return ok, bad
}

func sorted(xs []string) []string { sort.Strings(xs); return xs }

func firstN(xs []string, n int) []string { return xs[:min(n, len(xs))] }

// answered collects the addresses that any server gave for each name, newest
// ordinary answers and re-asks alike.
func answered(obs []probe.Result) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, o := range obs {
		if o.Mode == probe.ModeNXProbe || o.Outcome != probe.OutcomeAnswer {
			continue
		}
		for _, ad := range probe.Addresses(o.Answers) {
			if k := o.QName + " " + ad; !seen[k] {
				seen[k] = true
				out[o.QName] = append(out[o.QName], ad)
			}
		}
	}
	return out
}

func deadEnd(ips []string) bool {
	return compare.DeadEnd(probe.Result{Outcome: probe.OutcomeAnswer, Answers: records(ips)})
}

func records(ips []string) []probe.Record {
	var out []probe.Record
	for _, ip := range ips {
		out = append(out, probe.Record{Type: "A", Data: ip})
	}
	return out
}

// checkHosts looks for the checked names in this computer's hosts file.
func (a *App) checkHosts(ctx context.Context, names []string, obs []probe.Result, p *prover, e *extras) {
	if a.Hosts == nil {
		return
	}
	entries, err := a.Hosts(names)
	if err != nil {
		e.lines = append(e.lines, "This computer's hosts file could not be read, so it was not checked: "+err.Error())
	}
	known := answered(obs)
	replied := map[string]bool{}
	for _, o := range obs {
		replied[o.QName] = replied[o.QName] || o.RCode != "" || o.LateMS > 0
	}
	var blocked, same, own, changed, fake []string
	for _, n := range names {
		q := probe.CanonicalName(n)
		ips := entries[q]
		if len(ips) == 0 {
			continue
		}
		e.lines = append(e.lines, fmt.Sprintf("This computer's hosts file gives %s for %s.", strings.Join(ips, ", "), n))
		var other []string // addresses that no server gave
		for _, ip := range ips {
			if !contains(known[q], ip) {
				other = append(other, ip)
			}
		}
		switch {
		case !replied[q]: // no server said anything about the name
		case len(known[q]) == 0:
			own = append(own, n)
			e.explained[q] = true
		case deadEnd(ips):
			blocked = append(blocked, n)
		case len(other) == 0:
			same = append(same, n)
		default:
			other = firstN(other, sitesPerName)
			ok, bad := p.checkAll(ctx, q, other)
			if len(bad) > 0 { // only a proof elsewhere makes this one false
				if real, _ := p.checkAll(ctx, q, firstN(known[q], sitesPerName)); len(real) > 0 {
					fake = append(fake, n)
					continue
				}
			}
			if len(ok) == len(other) {
				same = append(same, n)
			} else {
				changed = append(changed, n)
			}
		}
	}
	const remove = "The hosts file is a list on this computer that programs read before they ask DNS. "
	const removeAR = "ملف hosts ده قايمة على الكمبيوتر نفسه، والبرامج بتقراها قبل ما تسأل الـ DNS. "
	if len(fake) > 0 {
		e.add(compare.SevHigh, nil, "The hosts file on this computer sends you to an address that is not the real "+namesText(fake),
			remove+"Do not type passwords on this site. If you did not add this line yourself, scan the computer for viruses, then delete the line.",
			"ملف hosts على الكمبيوتر ده بيبعتك لعنوان مش بتاع "+namesTextAR(fake)+" الحقيقي",
			removeAR+"ما تكتبش أي باسورد في الموقع ده. لو مش إنت اللي ضفت السطر ده، افحص الكمبيوتر من الفيروسات، وبعدين امسح السطر.")
	}
	if len(changed) > 0 {
		e.add(compare.SevMedium, nil, "The hosts file on this computer has its own address for "+namesText(changed)+", different from every server's",
			remove+"The line may be old or put there on purpose, for example by your work. If you do not know it and the site does not open properly, delete the line.",
			"ملف hosts على الكمبيوتر ده فيه عنوان خاص لـ "+namesTextAR(changed)+" مختلف عن كل السيرفرات",
			removeAR+"ممكن السطر يكون قديم، أو محطوط بقصد من الشغل مثلًا. لو مش عارفه والموقع مش بيفتح كويس، امسح السطر.")
	}
	if len(blocked) > 0 {
		e.add(compare.SevLow, nil, "The hosts file on this computer blocks "+namesText(blocked),
			remove+"Ad blockers and some programs add such lines. If the site should open, delete its line.",
			"ملف hosts على الكمبيوتر ده مانع "+namesTextAR(blocked),
			removeAR+"مانع الإعلانات وبعض البرامج بيضيفوا سطور زي دي. لو الموقع المفروض يفتح، امسح السطر بتاعه.")
	}
	if len(same) > 0 {
		e.add(compare.SevOK, nil, "The hosts file on this computer has a fixed address for "+namesText(same),
			remove+"The address is right today. If the site moves one day, it will stop opening on this computer only.",
			"ملف hosts على الكمبيوتر ده فيه عنوان ثابت لـ "+namesTextAR(same),
			removeAR+"العنوان صح دلوقتي. لو الموقع غيّر عنوانه في يوم، هيبطّل يفتح على الكمبيوتر ده بس.")
	}
	if len(own) > 0 {
		e.add(compare.SevOK, nil, "Only the hosts file on this computer knows "+namesText(own),
			remove+"This is normal for names you or a program set up here. Other computers cannot open them.",
			"ملف hosts على الكمبيوتر ده بس هو اللي يعرف "+namesTextAR(own),
			removeAR+"ده طبيعي في الأسماء اللي إنت أو برنامج ظبطتوها هنا. الأجهزة التانية مش هتعرف تفتحها.")
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// v6Parallel is how many IPv6 questions one server gets at a time, and v6GiveUp
// after how many without a reply (and none answered) the rest are left out.
const (
	v6Parallel = 4
	v6GiveUp   = 4
)

// askIPv6 asks every server that answered something for the IPv6 addresses of
// the names, once. The answers are returned per server label, then per name.
func askIPv6(ctx context.Context, probers []probe.Prober, names []string, obs []probe.Result) map[string]map[string]probe.Result {
	alive := map[string]bool{}
	for _, o := range obs {
		alive[o.Vantage] = alive[o.Vantage] || o.Mode == "" && usable(o)
	}
	out := map[string]map[string]probe.Result{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range probers {
		if !alive[p.Vantage] {
			continue
		}
		p.OnResult, p.NoPlainRetry, p.CDRetry = nil, true, false // these questions are not part of the live view
		got := map[string]probe.Result{}
		out[p.Vantage] = got
		replies, lost := 0, 0
		next := make(chan string)
		wg.Add(v6Parallel + 1)
		go func() {
			defer wg.Done()
			defer close(next)
			for _, n := range names {
				mu.Lock()
				stop := replies == 0 && lost >= v6GiveUp
				mu.Unlock()
				if stop || ctx.Err() != nil {
					return
				}
				next <- n
			}
		}()
		for range v6Parallel {
			go func() {
				defer wg.Done()
				for n := range next {
					r := p.Query(ctx, n, "AAAA")
					mu.Lock()
					got[probe.CanonicalName(n)] = r
					if r.Outcome == probe.OutcomeTimeout {
						lost++
					} else {
						replies++
					}
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	return out
}

// checkIPv6 judges the IPv6 answers. last holds each server's newest ordinary
// IPv4 answer per name.
func (a *App) checkIPv6(ctx context.Context, probers []probe.Prober, servers []Server, six map[string]map[string]probe.Result, last map[string]map[string]probe.Result, known map[string][]string, inside map[string]bool, p *prover, e *extras) {
	hasV6 := map[string]bool{}
	hasV4 := map[string]bool{}
	for _, m := range six {
		for q, r := range m {
			hasV6[q] = hasV6[q] || r.Outcome == probe.OutcomeAnswer
		}
	}
	for q := range known {
		hasV4[q] = true
	}
	for q := range hasV6 {
		if hasV6[q] && !hasV4[q] {
			e.v6only[q] = true
		}
	}
	for i, s := range servers {
		var silent, missing, errs, fine, fake, private []string
		for q, r := range six[s.Label] {
			if last[s.Label][q].Outcome != probe.OutcomeAnswer {
				continue // only names that this server does know
			}
			n := strings.TrimSuffix(q, ".")
			switch {
			case r.Outcome == probe.OutcomeTimeout:
				silent = append(silent, n)
			case r.Outcome == probe.OutcomeNXDomain && e.invented[q]: // true
			case r.Outcome == probe.OutcomeNXDomain:
				missing = append(missing, n)
			case !usable(r):
				errs = append(errs, n)
			default:
				fine = append(fine, n)
			}
			if r.Outcome != probe.OutcomeAnswer || inside[q] {
				continue
			}
			ips := probe.Addresses(r.Answers)
			if !differs(q, r, s.Label, six) {
				continue
			}
			var pub, priv []string
			for _, ip := range ips {
				switch {
				case compare.PublicUnicast(ip):
					pub = append(pub, ip)
				case compare.PrivateUnicast(ip):
					priv = append(priv, ip)
				}
			}
			if _, bad := p.checkAll(ctx, q, firstN(append(pub, priv...), sitesPerName)); len(bad) > 0 {
				real, _ := p.checkAll(ctx, q, firstN(others(q, r, s.Label, six, known[q]), sitesPerName))
				if len(real) > 0 {
					fake = append(fake, n)
					e.lines = append(e.lines, fmt.Sprintf("%s returned %s for %s (IPv6), which showed another site's certificate; %s proved to be the site.", s.Label, strings.Join(bad, ", "), n, real[0]))
				}
			}
			if len(priv) > 0 && len(pub) == 0 && allPublicAddrs(known[q]) && !contains(fake, n) {
				private = append(private, n)
			}
		}
		ar := labelAR(s)
		if len(fake) > 0 {
			e.add(compare.SevHigh, []string{s.Label}, s.Label+" sends you to an IPv6 address that is not the real "+namesText(sorted(fake)),
				"The address showed another website's certificate. Do not type passwords there. Use a different DNS server; if this is a filter or work network you know, it may be on purpose.",
				ar+" بيبعتك لعنوان IPv6 مش بتاع "+namesTextAR(sorted(fake))+" الحقيقي",
				"العنوان ده ظهر بشهادة أمان بتاعة موقع تاني. ما تكتبش فيه أي باسورد. استخدم سيرفر DNS تاني، ولو ده فلتر أو شبكة شغل إنت عارفها ممكن يكون بقصد.")
		}
		if len(private) > 0 {
			e.add(compare.SevLow, []string{s.Label}, s.Label+" gives an IPv6 address inside your network for "+namesText(sorted(private)),
				"This is normal for names of your home or work. For any other website, use a different DNS server.",
				ar+" بيدي عنوان IPv6 جوه شبكتك لـ "+namesTextAR(sorted(private)),
				"ده طبيعي في أسماء بيتك أو شغلك. لو موقع عادي، استخدم سيرفر DNS تاني.")
		}
		switch {
		case len(fine)+len(missing)+len(errs) == 0 && len(silent) > 0 && othersReply(s.Label, silent, six):
			ignores, late := a.ignoresIPv6(ctx, probers[i], silent[0])
			if late > 0 {
				e.add(compare.SevLow, []string{s.Label}, fmt.Sprintf("%s is slow with questions about IPv6 addresses (about %.1f seconds)", s.Label, late/1000),
					"Programs ask for both kinds of address, so some websites can open seconds late. Update the router, or use another DNS server.",
					fmt.Sprintf("%s بطيء مع أسئلة عناوين IPv6 (حوالي %.1f ثانية)", ar, late/1000),
					"البرامج بتسأل عن النوعين، فبعض المواقع ممكن تفتح متأخر كام ثانية. حدّث الراوتر أو استخدم سيرفر DNS تاني.")
			}
			if !ignores {
				break
			}
			e.add(compare.SevMedium, []string{s.Label}, s.Label+" does not answer questions about IPv6 addresses",
				"Programs ask for both kinds of address, so websites can open seconds late. Update the router, or use another DNS server.",
				ar+" ما بيردش على أسئلة عناوين IPv6",
				"البرامج بتسأل عن النوعين، فالمواقع ممكن تفتح متأخر كام ثانية. حدّث الراوتر أو استخدم سيرفر DNS تاني.")
		case len(missing) > 0 && a.saysMissingAgain(ctx, probers[i], missing[0]):
			e.add(compare.SevMedium, []string{s.Label}, s.Label+" wrongly says \"does not exist\" when asked for the IPv6 address of "+namesText(sorted(missing)),
				"The name exists: the same server gives its IPv4 address. Some programs believe the first answer and do not open the site. Update the router, or use another DNS server.",
				ar+" بيقول غلط \"مش موجود\" لما نسأله عن عنوان IPv6 بتاع "+namesTextAR(sorted(missing)),
				"الاسم موجود، ونفس السيرفر بيدي عنوان IPv4 بتاعه. فيه برامج بتصدّق الرد ده وما تفتحش الموقع. حدّث الراوتر أو استخدم سيرفر DNS تاني.")
		case len(errs) > 0 && len(fine)+len(missing) == 0 && othersReply(s.Label, errs, six):
			e.add(compare.SevLow, []string{s.Label}, s.Label+" replies with an error to questions about IPv6 addresses",
				"Most programs cope with this, but some open websites late. If you notice that, update the router or use another DNS server.",
				ar+" بيرد بخطأ على أسئلة عناوين IPv6",
				"أغلب البرامج بتتعامل مع ده، بس فيه برامج بتفتح المواقع متأخر. لو لاحظت كده، حدّث الراوتر أو استخدم سيرفر DNS تاني.")
		}
	}
}

func allPublicAddrs(ips []string) bool {
	for _, ip := range ips {
		if !compare.PublicUnicast(ip) {
			return false
		}
	}
	return len(ips) > 0
}

// differs reports whether any other server replied to q with other data.
func differs(q string, r probe.Result, server string, six map[string]map[string]probe.Result) bool {
	mine := strings.Join(probe.Addresses(r.Answers), " ")
	for s, m := range six {
		if o, ok := m[q]; s != server && ok && usable(o) && strings.Join(probe.Addresses(o.Answers), " ") != mine {
			return true
		}
	}
	return false
}

// others are the addresses that can show what the real site is: the IPv6 ones
// of the other servers that r does not have, then the IPv4 ones.
func others(q string, r probe.Result, server string, six map[string]map[string]probe.Result, v4 []string) []string {
	mine, out := probe.Addresses(r.Answers), []string{}
	for _, ip := range v4 {
		out = append(out, ip)
		if len(out) == sitesPerName/2 { // leave room for both kinds
			break
		}
	}
	for s, m := range six {
		if s == server {
			continue
		}
		for _, ip := range probe.Addresses(m[q].Answers) {
			if !contains(mine, ip) && !contains(out, ip) {
				out = append(out, ip)
			}
		}
	}
	return out
}

func othersReply(server string, names []string, six map[string]map[string]probe.Result) bool {
	for s, m := range six {
		for _, n := range names {
			if o, ok := m[probe.CanonicalName(n)]; s != server && ok && usable(o) {
				return true
			}
		}
	}
	return false
}

// ignoresIPv6 makes sure that a server which left the IPv6 questions open is not
// simply gone: it must answer the IPv4 one now, and stay silent on the other
// for longer. lateMS is how long it took when it did answer in the end.
func (a *App) ignoresIPv6(ctx context.Context, p probe.Prober, name string) (ignores bool, lateMS float64) {
	p.OnResult = nil
	if p.Query(ctx, name, "A").Outcome != probe.OutcomeAnswer {
		return false, 0
	}
	other := make(chan probe.Result, 1)
	go func() { // more than one question without EDNS, for a server that drops the others
		p := p
		p.UDPSize = -1
		other <- p.QueryPatiently(ctx, name, "AAAA")
	}()
	r := p.QueryPatiently(ctx, name, "AAAA")
	if plain := <-other; r.RCode == "" {
		r = plain
	}
	if r.RCode != "" && r.LatencyMS > p.Timeout.Seconds()*1000 {
		return false, r.LatencyMS
	}
	return r.Outcome == probe.OutcomeTimeout, 0
}

func (a *App) saysMissingAgain(ctx context.Context, p probe.Prober, name string) bool {
	p.OnResult = nil
	return p.Query(ctx, name, "AAAA").Outcome == probe.OutcomeNXDomain && p.Query(ctx, name, "A").Outcome == probe.OutcomeAnswer
}
