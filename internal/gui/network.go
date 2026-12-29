package gui

import (
	"fmt"
	"sort"
	"strings"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

// Verdicts about the whole check, which no pair of servers shows by itself.

// slowMS is the usual answer time from which a server is called slow.
const slowMS = 500

type wide struct {
	problems []Problem
	skip     map[string]bool // names (QNAME) already explained by a problem here
	quiet    bool            // the silent servers are explained by a problem here
}

func isKnownSite(name string) bool {
	name = strings.TrimPrefix(name, "www.")
	for _, n := range CommonNames {
		if n == name {
			return true
		}
	}
	return false
}

func (w *wide) add(sev compare.Severity, servers []string, text, advice, textAR, adviceAR string) {
	if servers == nil {
		servers = []string{}
	}
	w.problems = append(w.problems, Problem{Servers: servers, Text: text, Advice: advice, TextAR: textAR, AdviceAR: adviceAR, Severity: sev})
}

// slowServers returns the servers that usually answer late, except where that
// has a reason which is a problem of its own: dropped EDNS questions.
func slowServers(rep compare.Report) map[string]bool {
	slow := map[string]bool{}
	for _, v := range rep.Vantages {
		slow[v.Name] = v.MedianMS >= slowMS
	}
	for _, f := range rep.Findings {
		if f.Class == compare.ClassEDNSDropped {
			delete(slow, f.VantageA)
		}
	}
	return slow
}

func wideProblems(rep compare.Report, addr map[string]string, silent, inside, slow map[string]bool, e extras, ar func(string) string) wide {
	w := wide{skip: map[string]bool{}}

	// No server, or no ordinary server, answered anything.
	var plain, doh []string
	plainSilent := true
	for _, v := range rep.Vantages {
		if v.Count == 0 {
			continue
		}
		if probe.IsEncrypted(addr[v.Name]) {
			doh = append(doh, v.Name)
			continue
		}
		plain = append(plain, v.Name)
		plainSilent = plainSilent && silent[v.Name]
	}
	dohSilent := true
	for _, d := range doh {
		dohSilent = dohSilent && silent[d]
	}
	switch {
	case plainSilent && dohSilent && len(plain)+len(doh) > 1:
		w.quiet = true
		w.add(compare.SevHigh, nil, "No DNS server answered: you may be offline",
			"Check your Wi-Fi or cable, restart the router, then run the check again.",
			"مفيش ولا سيرفر DNS رد: ممكن النت يكون فاصل عندك",
			"اتأكد من الواي فاي أو السلك، واقفل الراوتر وافتحه، وبعدين أعد الفحص.")
	case plainSilent && len(plain) > 1:
		w.quiet = true
		w.add(compare.SevHigh, plain, "Ordinary DNS does not work here, only encrypted DNS does",
			"Something on this network, such as a firewall, blocks ordinary DNS. Restart the router, or ask whoever runs the network.",
			"الـ DNS العادي مش شغال هنا، والمشفّر بس هو اللي شغال",
			"فيه حاجة على الشبكة دي، زي firewall، بتمنع الـ DNS العادي. اقفل الراوتر وافتحه، أو اسأل المسؤول عن الشبكة.")
	}

	// Slow servers. The encrypted one is not what programs use, and its first
	// answer includes setting up the connection.
	var slowNames, slowARs []string
	worst := 0.0
	for _, v := range rep.Vantages {
		if slow[v.Name] && !probe.IsEncrypted(addr[v.Name]) {
			slowNames, slowARs = append(slowNames, v.Name), append(slowARs, ar(v.Name))
			worst = max(worst, v.MedianMS)
		}
	}
	if len(slowNames) > 0 {
		w.add(compare.SevLow, slowNames,
			fmt.Sprintf("Slow answers (about %.1f seconds) from %s", worst/1000, strings.Join(slowNames, " and ")),
			"Websites start opening late. Use a faster server from the list below, or restart the router if every server is slow. If the slow one belongs to your work VPN, tell your IT department instead: other servers do not know the names inside your company.",
			fmt.Sprintf("الرد بطيء (حوالي %.1f ثانية) من %s", worst/1000, strings.Join(slowARs, " و")),
			"المواقع بتبدأ تفتح متأخر. استخدم سيرفر أسرع من اللي تحت، ولو كلهم بطاء اقفل الراوتر وافتحه. ولو البطيء تبع VPN الشغل، بلّغ الـ IT بدل ما تغيّره، لأن السيرفرات التانية ما تعرفش أسماء الشركة الداخلية.")
	}

	// The newest ordinary answer per name and server.
	last := map[string]map[string]probe.Result{}
	fake := map[string]map[string]bool{} // name -> server whose address is not the site
	for _, f := range rep.Findings {
		if f.QName == "*" {
			continue // about a server, with examples of several names
		}
		for _, o := range f.Evidence {
			if o.Mode == "" && (o.LateOutcome == probe.OutcomeNXDomain || o.LateOutcome == probe.OutcomeNoData) {
				o.Outcome = o.LateOutcome // it said "not found", only late
			}
			if o.Mode != "" || !usable(o) {
				continue
			}
			if last[f.QName] == nil {
				last[f.QName] = map[string]probe.Result{}
			}
			if p, ok := last[f.QName][o.Vantage]; !ok || !o.ObservedAt.Before(p.ObservedAt) {
				last[f.QName][o.Vantage] = o
			}
		}
		for _, v := range f.NotTheSite {
			if fake[f.QName] == nil {
				fake[f.QName] = map[string]bool{}
			}
			fake[f.QName][v] = true
		}
	}
	var names []string
	for n := range last {
		names = append(names, n)
	}
	sort.Strings(names)
	var lost, unknown, noAddress, v6only, changed []string
	for _, n := range names {
		short := strings.TrimSuffix(n, ".")
		found, exists := false, true // exists: every server that replied knows the name
		for _, o := range last[n] {
			exists = exists && o.Outcome == probe.OutcomeNoData
			found = found || o.Outcome == probe.OutcomeAnswer
		}
		switch {
		case !found && e.explained[n] && !isKnownSite(short): // the hosts file of this computer has it
		case !found && e.v6only[n]:
			v6only = append(v6only, short)
		case !found && isKnownSite(short):
			lost = append(lost, short)
		case !found && exists:
			noAddress = append(noAddress, short)
		case !found:
			unknown = append(unknown, short)
		case inside[n]: // the network's own name, and nothing speaks against it
			continue
		case changedOnTheWay(last[n], fake[n], addr):
			changed = append(changed, short)
		default:
			continue
		}
		w.skip[n] = true
	}
	if len(lost) > 0 {
		w.add(compare.SevHigh, nil, "Every server says \"not found\" for "+namesText(lost)+", which is wrong",
			"Something on this network answers in place of the real DNS servers. You may need to sign in to the Wi-Fi first (hotel, café), or a firewall blocks the internet.",
			"كل السيرفرات بتقول إن "+namesTextAR(lost)+" مش موجود، وده مش صحيح",
			"فيه حاجة على الشبكة دي بترد مكان سيرفرات الـ DNS الحقيقية. ممكن تكون محتاج تسجّل دخول على الواي فاي الأول (فندق أو كافيه)، أو فيه firewall مانع النت.")
	}
	if len(unknown) > 0 {
		w.add(compare.SevLow, nil, "No server found an address for "+namesText(unknown),
			"Check the spelling. If it is right, the website may be closed, or the name only works inside an office or VPN.",
			"مفيش ولا سيرفر لقى عنوان لـ "+namesTextAR(unknown),
			"راجع كتابة الاسم. لو صح، ممكن الموقع يكون اتقفل، أو الاسم شغال جوه شغل أو VPN بس.")
	}
	if len(v6only) > 0 {
		w.add(compare.SevLow, nil, "Only an IPv6 address exists for "+namesText(v6only),
			"Your DNS is right. The site opens only if your internet connection has IPv6, and many do not.",
			"مفيش غير عنوان IPv6 لـ "+namesTextAR(v6only),
			"الـ DNS عندك رده صح. الموقع هيفتح بس لو النت عندك فيه IPv6، وناس كتير معندهاش.")
	}
	if n := len(noAddress); n > 0 {
		text, textAR := " exists but has no website address", " موجود، بس مالوش عنوان موقع"
		if n > 1 {
			text, textAR = " exist but have no website address", " موجودين، بس مالهمش عنوان موقع"
		}
		w.add(compare.SevLow, nil, namesText(noAddress)+text,
			"Nothing is wrong with your DNS. Such names are often used only by programs or for email. If you wanted a website, try the name with www in front.",
			namesTextAR(noAddress)+textAR,
			"مفيش مشكلة في الـ DNS عندك. الأسماء دي غالبًا بتستخدمها البرامج أو الإيميل بس. لو كنت عايز موقع، جرّب تكتب www قبل الاسم.")
	}
	if len(changed) > 0 {
		w.add(compare.SevHigh, plain, "DNS answers are being changed on the way to you, for "+namesText(changed),
			"Every ordinary server, even a public one, gives an answer that the encrypted check shows is not the real one. Your provider, router, work VPN or a filter is probably doing it. If it is not your work and you did not set it up, turn on \"Secure DNS\" in your browser.",
			"ردود الـ DNS بتتغيّر في السكة قبل ما توصلك، في "+namesTextAR(changed),
			"كل السيرفرات العادية، حتى العامة، بتدي رد الفحص المشفّر أثبت إنه مش الحقيقي. غالبًا شركة النت أو الراوتر أو الـ VPN بتاع الشغل أو فلتر هو اللي بيعمل كده. لو مش الشغل، ومش إنت اللي مركّبه، شغّل \"Secure DNS\" من إعدادات المتصفح.")
	}
	seen := map[string]bool{}
	var unconfirmed []string
	for _, f := range rep.Findings {
		if f.Unconfirmed && !w.skip[f.QName] && !seen[f.QName] {
			seen[f.QName] = true
			unconfirmed = append(unconfirmed, strings.TrimSuffix(f.QName, "."))
		}
	}
	if len(unconfirmed) > 0 {
		sort.Strings(unconfirmed)
		w.add(compare.SevLow, nil, "Could not confirm the addresses of "+namesText(unconfirmed),
			"The servers gave different addresses, which is normal for big sites, but not every address could prove in time that it belongs to the site. If the site opens for you, ignore this. It may also be blocked on your network.",
			"ماقدرناش نتأكد من عناوين "+namesTextAR(unconfirmed),
			"السيرفرات ردّت بعناوين مختلفة، وده طبيعي في المواقع الكبيرة، بس مش كل العناوين قدرت تثبت في الوقت المتاح إنها بتاعة الموقع. لو الموقع بيفتح معاك، تجاهل ده. وممكن يكون محجوب على الشبكة عندك.")
	}
	return w
}

// changedOnTheWay reports whether every ordinary server, a public one among
// them, gives an answer for one name that the encrypted server shows to be
// false: "does not exist", a private or dead-end address, or an address that is
// not the site. A mere difference between public addresses is not enough.
func changedOnTheWay(last map[string]probe.Result, fake map[string]bool, addr map[string]string) bool {
	truth, public, n := false, false, 0
	for v, o := range last {
		if !probe.IsEncrypted(addr[v]) {
			continue
		}
		if o.Outcome != probe.OutcomeAnswer || fake[v] || !publicAnswer(o) {
			return false
		}
		truth = true
	}
	for v, o := range last {
		if probe.IsEncrypted(addr[v]) {
			continue
		}
		if o.Outcome == probe.OutcomeAnswer && publicAnswer(o) && !fake[v] {
			return false
		}
		n++
		public = public || publicServer(addr[v])
	}
	return truth && public && n > 0
}

func publicAnswer(o probe.Result) bool {
	as := probe.Addresses(o.Answers)
	for _, a := range as {
		if !compare.PublicUnicast(a) {
			return false
		}
	}
	return len(as) > 0
}
