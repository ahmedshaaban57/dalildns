package gui

import (
	"fmt"
	"strings"

	"dnsrel/internal/compare"
)

// The page speaks English and Egyptian Arabic. Every plain-words text the
// server writes exists in both, so switching language needs no new check.

// GlossaryEntry is one label explained in both languages.
type GlossaryEntry struct {
	Title      string `json:"title"`
	TitleAR    string `json:"title_ar"`
	Meaning    string `json:"meaning"`
	MeaningAR  string `json:"meaning_ar"`
	WhatToDo   string `json:"what_to_do"`
	WhatToDoAR string `json:"what_to_do_ar"`
}

type arEntry struct{ title, titleAR, meaningAR, whatToDoAR string }

var glossaryAR = map[compare.Class]arEntry{
	compare.ClassUnexpected:      {"Different addresses", "عناوين مختلفة", "سيرفرين DNS ردّوا بعنوانين مختلفين لنفس الاسم، ومفيش حاجة تقول إن ده مقصود.", "أعد الفحص. لو اتكررت، يبقى واحد من السيرفرين بيدي عنوان غلط أو قديم، فجرّب سيرفر DNS تاني."},
	compare.ClassPolicyViolation: {"Address not allowed", "عنوان مش مسموح", "اسم المفروض يختلف من مكان لمكان، بس العنوان اللي رجع مش من العناوين المسموحة.", "اسأل المسؤول عن الشبكة أنهي عنوان هو الصح."},
	compare.ClassOutcome:         {"Found by one, missing at the other", "موجود عند واحد ومش موجود عند التاني", "سيرفر لقى الاسم، والتاني قال إنه مش موجود (أو مالوش عنوان من النوع ده).", "أعد الفحص. لو فضلت زي ما هي، يبقى السيرفر اللي مش لاقي الاسم هو اللي محتاج يتصلّح أو تبعد عنه."},
	compare.ClassInconclusive:    {"No answer to compare", "مفيش رد نقارنه", "سيرفر ما ردش رد ينفع، فماقدرناش نقارن بين الاتنين.", "اتأكد إن عنوان السيرفر صح وإنه شغال، وبعدين أعد الفحص."},
	compare.ClassStaleCache:      {"Was out of date, now fixed", "كان قديم واتحدّث", "غالبًا سيرفر كان لسه فاكر عنوان قديم، وبعدين اتحدّث.", "في العادي مفيش حاجة تتعمل. لو المواقع لسه بتفتح مكان غلط، اقفل الراوتر وافتحه أو امسح ذاكرة الـ DNS في الكمبيوتر."},
	compare.ClassTransient:       {"Brief disagreement", "اختلاف مؤقت", "السيرفرات اختلفت لحظة وبعدين اتفقت تاني.", "مفيش حاجة تتعمل إلا لو بتتكرر."},
	compare.ClassServingStale:    {"Saved answer", "رد محفوظ", "سيرفر فضل يستخدم رد محفوظ عنده بعد ما كان المفروض يجيب الجديد.", "ولا حاجة طول ما الرد زي باقي السيرفرات. لو المواقع بتفتح مكان غلط، أعد تشغيل السيرفر ده (غالبًا الراوتر)، أو استخدم سيرفر DNS تاني."},
	compare.ClassOptimisticCache: {"Quick answer from memory", "رد سريع من الذاكرة", "السيرفر رد من ذاكرته وهو بيجيب الجديد. دي طريقة عادية للسرعة.", "مفيش حاجة تتعمل."},
	compare.ClassDeclared:        {"Different on purpose", "مختلف بقصد", "السيرفرات مختلفة بقصد (مثلًا المكتب والـ VPN بيظهروا عناوين مختلفة).", "مفيش حاجة تتعمل."},
	compare.ClassCDN:             {"Nearest copy of a big site", "أقرب نسخة من موقع كبير", "المواقع الكبيرة ليها نسخ في أماكن كتير، وكل سيرفر DNS بياخد عنوان النسخة القريبة منه، فالعناوين بتختلف. ده طبيعي.", "مفيش حاجة تتعمل."},
	compare.ClassBlocked:         {"Blocked on purpose", "ممنوع بقصد", "سيرفر مانعك من الموقع بقصد: بيرد بعنوان مالوش وجود، أو بيقول إن الاسم ممنوع. مانع الإعلانات والفلاتر بيشتغلوا كده.", "مفيش حاجة تتعمل لو عندك مانع إعلانات أو فلتر. لو الموقع المفروض يفتح، اسمح بيه من هناك."},
	compare.ClassInternal:        {"Internal name", "اسم داخلي", "سيرفر جوه الشبكة أو الـ VPN بتاعك بيدي الاسم ده عنوان شغال جوه بس. الشركات بتظبط الأسماء بتاعتها كده (split DNS).", "مفيش حاجة تتعمل لو الاسم بتاع شغلك أو بيتك. خليك على السيرفر ده طول ما إنت متصل."},
	compare.ClassOrderOnly:       {"Same addresses, other order", "نفس العناوين بترتيب مختلف", "السيرفرين ردّوا بنفس العناوين بس بترتيب مختلف. ده مالوش ضرر.", "مفيش حاجة تتعمل."},
	compare.ClassMatch:           {"Same answer", "نفس الرد", "السيرفرين ردّوا نفس الرد.", "مفيش حاجة تتعمل."},
	compare.ClassIntermittent:    {"Answer keeps changing", "الرد بيتغيّر كل شوية", "رد السيرفر بيتغيّر رايح جاي من سؤال للتاني.", "جرّب سيرفر DNS تاني. لو المشكلة راحت، يبقى الأولاني مش مستقر."},
	compare.ClassNXRewriting:     {"Mistyped names are redirected", "الأسماء الغلط بتتحوّل", "سيرفر بيبعتك لعنوان لما تكتب اسم مش موجود (غالبًا صفحة إعلانات أو بحث).", "استخدم سيرفر DNS ما بيعملش كده، أو اقفل خاصية \"DNS assist\" أو \"error redirect\" من الراوتر."},
	compare.ClassMissingNoAnswer: {"Never says \"not found\"", "مش بيقول \"مش موجود\"", "سيرفر بيرد على الأسماء الحقيقية، لكن الأسماء اللي مش موجودة بيسكت عليها أو بيتأخر (فالبرامج تفضل مستنية) أو بيرد بخطأ، بدل ما يقول \"مش موجود\".", "حدّث الراوتر أو اختار سيرفر DNS تاني."},
	compare.ClassDNSSECFailure:   {"Security check failed", "فحص الأمان فشل", "سيرفر رفض يرد لأن توقيعات الأمان بتاعة الاسم (DNSSEC) مش مظبوطة.", "ممكن إعدادات الموقع نفسه تكون بايظة. جرّب سيرفر DNS تاني، وما تقفلش فحص الأمان إلا لو عارف ليه."},
	compare.ClassCNAMEOrderRisk:  {"Answer in an unusual order", "رد بترتيب غريب", "سيرفر بيبعت الرد بترتيب مش معتاد، وفيه برامج قديمة ما بتعرفش تقراه.", "استخدم سيرفر DNS تاني، أو حدّث الراوتر."},
	compare.ClassEDNSDropped:     {"Modern questions are blocked", "الأسئلة الحديثة بتتمنع", "فيه حاجة بينك وبين السيرفر بترمي أسئلة الـ DNS الحديثة، فالرد بيتأخر لحد ما نسأل بالطريقة القديمة.", "حدّث برنامج الراوتر أو الـ firewall، واقفل أي خاصية فلترة للـ DNS فيه."},
}

func glossaryBoth() map[compare.Class]GlossaryEntry {
	out := map[compare.Class]GlossaryEntry{}
	for c, e := range Glossary() {
		ar := glossaryAR[c]
		out[c] = GlossaryEntry{Title: ar.title, TitleAR: ar.titleAR, Meaning: e.Meaning, MeaningAR: ar.meaningAR, WhatToDo: e.WhatToDo, WhatToDoAR: ar.whatToDoAR}
	}
	return out
}

// ltr keeps a name or address readable inside right-to-left text.
func ltr(s string) string { return "\u2068" + s + "\u2069" }

// labelAR is a server's name in Arabic. Names the user typed stay as they are.
func labelAR(s Server) string {
	ip := " (" + ltr(shortAddr(s.Addr)) + ")"
	switch s.Kind {
	case "system":
		return "DNS الكمبيوتر ده" + ip
	case "router":
		return "الراوتر بتاعك" + ip
	case "doh":
		return "Cloudflare مشفّر" + ip
	case "custom":
		return "سيرفر أضفته" + ip
	case "practice-home":
		return "راوتر البيت (تدريب)"
	case "practice-office":
		return "سيرفر المكتب (تدريب)"
	case "practice-cafe":
		return "واي فاي الكافيه (تدريب)"
	}
	return ltr(s.Label)
}

func namesTextAR(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = ltr(n)
	}
	switch {
	case len(q) == 1:
		return q[0]
	case len(q) == 2:
		return q[0] + " و" + q[1]
	case len(q) == 3:
		return "3 أسماء (" + strings.Join(q, "، ") + ")"
	}
	return fmt.Sprintf("%d %s (%s و%d كمان)", len(q), arNoun(len(q), "أسماء", "اسم"), strings.Join(q[:3], "، "), len(q)-3)
}

// arNoun picks the noun form Arabic uses after a number.
func arNoun(n int, few, many string) string {
	if n%100 >= 3 && n%100 <= 10 {
		return few
	}
	return many
}

func othersAR(n int) string {
	if n == 2 {
		return "السيرفرين التانيين"
	}
	return fmt.Sprintf("الـ %d سيرفرات التانيين", n)
}

func headlineAR(problems []Problem) string {
	switch n := len(problems); {
	case n == 0:
		return "الـ DNS عندك سليم"
	case n == 1:
		return "مشكلة واحدة: " + problems[0].TextAR
	case n == 2:
		return "لقينا مشكلتين"
	default:
		return fmt.Sprintf("لقينا %d %s", n, arNoun(n, "مشاكل", "مشكلة"))
	}
}

// describeAR is describe in Egyptian Arabic; a and b are the servers' Arabic names.
func describeAR(g *group, a, b string, cdnNote bool) (text, advice string) {
	n := namesTextAR(g.names)
	advice = glossaryAR[g.class].whatToDoAR
	switch g.class {
	case compare.ClassMissingNoAnswer:
		text = a + " ما بيردش على الأسماء اللي مش موجودة"
		if g.silent == 0 && g.replied > 0 {
			text = a + " بيرد بخطأ على الأسماء اللي مش موجودة"
			if g.vpn {
				advice = "فيه سيرفرات VPN بتعمل كده، زي Tailscale. مفيش حاجة تتصلّح طول ما المواقع بتفتح."
			}
		}
		if g.delayMS > 0 {
			text = fmt.Sprintf("%s بطيء مع الأسماء اللي مش موجودة (حوالي %.1f ثانية)", a, g.delayMS/1000)
			advice = "لو كتبت اسم غلط، هتستنى شوية قبل ما يظهرلك الخطأ. المواقع الحقيقية مش متأثرة، فمش لازم تصلّح حاجة. تحديث الراوتر أو سيرفر DNS تاني ممكن يحسّنها."
		}
	case compare.ClassBlocked:
		text = fmt.Sprintf("%s مانع %s", a, n)
	case compare.ClassInternal:
		text = fmt.Sprintf("%s بيدي عنوان جوه شبكتك لـ %s، بس على النت ليه عنوان عام", a, n)
		advice = "ده طبيعي لو الاسم بتاع شغلك أو شبكة بيتك، وساعتها خليك على السيرفر ده. لو ده بنك أو متجر أو أي موقع عام، ما تكتبش فيه أي باسورد واستخدم سيرفر DNS تاني."
	case compare.ClassNXRewriting:
		text = a + " بيبعتك لعنوان تاني لما تكتب اسم مش موجود (غالبًا صفحة إعلانات)"
	case compare.ClassInconclusive:
		text = a + " ما ردش على " + n
		advice = "ممكن السيرفر ده مانع الاسم، أو ماقدرش يوصل للـ DNS بتاع الموقع نفسه. أعد الفحص، ولو فضلت زي ما هي استخدم سيرفر DNS تاني."
		switch g.failure {
		case "silent":
			if g.lateMS > 0 {
				text = fmt.Sprintf("%s بطيء في الرد على %s (حوالي %.1f ثانية)", a, n, g.lateMS/1000)
				advice = "هو بيرد، بس البرامج ممكن تزهق قبلها. أعد الفحص، ولو فضل بطيء استخدم سيرفر DNS تاني."
			} else if g.sev == compare.SevLow {
				text = a + " ما كانش بيرد كل مرة على " + n
				advice = "فيه أسئلة ضاعت في السكة، وده بيحصل مع الواي فاي الضعيف أو النت المشغول. الردود اللي وصلت صح. قرّب من الراوتر وأعد الفحص."
			}
		case "error":
			text = a + " رد بخطأ على " + n
			if g.vpn {
				advice = "لو ده سيرفر الـ DNS بتاع VPN، ممكن يكون عارف أسماء الـ VPN بس، وساعتها ده طبيعي. " + advice
			}
		case "both":
			text = "السيرفرات ماقدرتش ترد على " + n
			advice = "لما مفيش ولا سيرفر يعرف يرد، المشكلة غالبًا في الـ DNS بتاع الموقع نفسه أو في النت عندك. راجع كتابة الاسم وجرّب تاني بعد شوية."
		}
	case compare.ClassUnexpected:
		text = fmt.Sprintf("%s و%s بيدوا عناوين مختلفة لـ %s", a, b, n)
		if g.others > 0 {
			text = fmt.Sprintf("%s بيدي عنوان لـ %s مختلف عن %s", a, n, othersAR(g.others))
			advice = "خلي بالك من السيرفر ده، لأن الباقيين متفقين مع بعض. أعد الفحص، ولو فضلت زي ما هي استخدم واحد من التانيين. ولو الاسم ده داخلي في شغلك أو الـ VPN، ممكن الاختلاف يكون بقصد."
		}
		if g.fake {
			text = fmt.Sprintf("%s بيبعتك لعنوان مش بتاع %s الحقيقي", a, n)
			advice = "العنوان ده ظهر بشهادة أمان بتاعة موقع تاني. ما تكتبش فيه أي باسورد. استخدم سيرفر DNS تاني، ولو ده فلتر أو شبكة شغل إنت عارفها ممكن يكون بقصد."
		} else if cdnNote {
			advice = "اختلاف العناوين في المواقع الكبيرة غالبًا طبيعي (CDN): الموقع ليه نسخ كتير، وكل سيرفر بيدي عنوان أقرب نسخة ليه. لو الموقع بيفتح معاك عادي، تجاهل ده."
		}
	case compare.ClassPolicyViolation:
		text = fmt.Sprintf("%s و%s بيدوا عنوان مش مسموح لـ %s", a, b, n)
	case compare.ClassOutcome:
		text = fmt.Sprintf("%s و%s مش متفقين إذا كان %s موجود ولا لأ", a, b, n)
		if g.others > 0 {
			text = fmt.Sprintf("%s مش متفق مع %s إذا كان %s موجود ولا لأ", a, othersAR(g.others), n)
		}
	case compare.ClassDNSSECFailure:
		text = fmt.Sprintf("%s رافض يرد على %s لأن فحص الأمان (DNSSEC) بيفشل", a, n)
		if b != "" {
			text = fmt.Sprintf("%s أو %s رافض يرد على %s لأن فحص الأمان (DNSSEC) بيفشل", a, b, n)
		}
	case compare.ClassCNAMEOrderRisk:
		text = fmt.Sprintf("%s بيبعت رد %s بترتيب فيه برامج ما بتعرفش تقراه", a, n)
	case compare.ClassServingStale:
		text = fmt.Sprintf("%s لسه بيدي عنوان قديم لـ %s", a, n)
		if g.saved {
			return fmt.Sprintf("%s بيستخدم رد محفوظ عنده لـ %s", a, n),
				"ده نفس رد باقي السيرفرات، فمفيش مشكلة دلوقتي. لو الموقع نقل في يوم، السيرفر ده ممكن يفضل على المكان القديم شوية. أعد تشغيله بس لو المواقع بطّلت تفتح."
		}
	case compare.ClassStaleCache:
		text = fmt.Sprintf("%s و%s اختلفوا شوية على %s لأن واحد فيهم كان فاكر عنوان قديم", a, b, n)
	case compare.ClassTransient:
		text = fmt.Sprintf("%s و%s اختلفوا لحظة على %s وبعدين اتفقوا", a, b, n)
	case compare.ClassIntermittent:
		text = fmt.Sprintf("%s و%s كل شوية بيردوا ردود مختلفة على %s", a, b, n)
	case compare.ClassEDNSDropped:
		text = a + " بطيء لأن فيه حاجة في السكة بترمي أسئلة الـ DNS الحديثة"
	default:
		text = glossaryAR[g.class].titleAR + ": " + n
	}
	return text, advice
}
