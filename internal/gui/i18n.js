// Every sentence of the page in English and Egyptian Arabic. Loaded first, so
// the saved language and theme apply before anything is drawn.
(function () {
  "use strict";
  window.TEXT = {
    en: {
      other: "عربي", theme: "Light or dark",
      title: "Is my DNS working?",
      lead: "This page asks several DNS servers the same questions, compares their answers, and tells you in plain words if something is wrong.",
      s1h: "You type a name", s1: "Like wikipedia.org. Computers need a number, not a name.",
      s2h: "A DNS server looks it up", s2: "It is the internet's phone book: name in, address out.",
      s3h: "The website opens", s3: "A wrong, missing or slow answer here breaks everything after it.",
      sitesH: "Which websites?", siteCount: "{n} of 50", add: "Add", sitePh: "Add a website, like example.com",
      common: "Use popular sites", clear: "Remove all", remove: "Remove {n}", noSites: "No websites yet. Add one above.",
      serversH: "Which DNS servers?", serverCount: "{n} picked", serversHint: "Pick 2 to 6. If they agree, your DNS is probably fine.",
      customPh: "Add another by address, like 9.9.9.9", looking: "Looking for your DNS servers…", setupFail: "Could not load the setup. Reload the page.",
      go: "Check my DNS", depth: "How careful?", d1: "Quick", d2: "Normal", d3: "Careful",
      practiceH: "Want to see what problems look like?", practiceP: "Run a practice check on three made-up servers with problems planted on purpose. It does not touch your network.", practiceGo: "Try a practice check",
      running: "Checking…", stop: "Stop",
      runAsk: "Round {r} of {R}: asking every server about every website.", runNX: "Round {r} of {R}: asking for a name that does not exist, and asking again wherever the answers differ.", runWait: "All answers are in. Checking addresses and working out what it all means.",
      foot: "Runs only on this computer. It sends DNS questions to the servers you pick and reads this computer's hosts file. If they give different addresses for a website, it also connects to those addresses to check they are really that site.",
      green: "All good", yellow: "Worth a look", red: "Problem",
      greenP: "Every server you picked gave matching answers for {n}.", greenNotes: "Nothing needs fixing for {n}.", again: "Check again", back: "Change websites or servers",
      practiceTag: "Practice check: the servers and their problems are made up. This says nothing about your own network.",
      tabSum: "Summary", tabAll: "Every answer", tabExp: "Expert details", tabWords: "What the words mean",
      probH: "What we found", noteH: "Good to know", todo: "What to do", why: "What it means", seeAll: "See every answer",
      srvH: "How each server did", speed: "Typical answer time", answered: "{a} of {n} questions answered", missOK: "Says \"not found\" correctly", missBad: "Handles names that don't exist badly", missNote: "Names that don't exist: see the note above", missNone: "Names that don't exist: not tested",
      fast: "Shorter is faster. Under 100 ms you will not notice it.", noTime: "no answer", lateTime: "too slow to measure", answeredLate: "Working, but slow to say that a name does not exist",
      stSites: "Websites", stServers: "Servers", stAnswers: "Answers collected", stProblems: "Problems",
      allH: "What each server said", allP: "Click any answer for details.", site: "Website", more: "+{n}", waiting: "waiting",
      cell_answer: "Answered", cell_differs: "Answer in dispute", cell_nxdomain: "Does not exist", cell_nodata: "No address", cell_timeout: "No answer", cell_late: "Late", cell_servfail: "Server error", cell_refused: "Refused", cell_error: "Failed",
      exp_answer: "The server answered with the address below.", exp_differs: "The server answered, but this name is part of a problem listed in the summary.", exp_nxdomain: "The server says this name does not exist.", exp_nodata: "The name exists, but it has no address of this kind (IPv4).", exp_timeout: "The server never replied. This is not the same as \"does not exist\".", exp_late: "The server answered only after a longer wait than programs usually give it.", exp_servfail: "The server replied that it could not find out.", exp_refused: "The server refused to answer you.", exp_error: "The question could not be completed.",
      dAddr: "Addresses", dAddr6: "IPv6 addresses", dReason: "The server's own reason", dTime: "Answer time", dTTL: "May be remembered for", dTries: "Attempts", secs: "{n} s", close: "Close", ms: "{n} ms",
      expH: "Findings, for experts", expP: "Labels, evidence and next steps exactly as in the report.", expNone: "Nothing here needs attention.", evidence: "Evidence", time: "Time (UTC)", server: "Server", outcome: "Outcome", answers: "Answers (TTL)", next: "Next steps", showOK: "Also show matching results ({n})",
      dl: "Download the full report", dlP: "Send it to whoever runs your network.",
      wordsP: "Every label the checker can use, in plain words.",
      lost: "Lost contact with the program. Is its window still open?", wrong: "Something went wrong.",
      eNames: "Add at least one website.", eMany: "50 websites at most.", eName: "\"{n}\" is not a website name. Write it like example.com.", eServers: "Pick between 2 and 6 DNS servers.", eAddr: "\"{n}\" is not an address. Write it like 9.9.9.9, 192.168.1.1:5353 or tls://9.9.9.9.", eBusy: "A check is already running. Wait a moment and try again.",
      "no-system": "Could not find this computer's DNS servers. You can add one by address.", "no-router": "Could not find your router. You can add its address.",
      k_system: "This computer's DNS", k_router: "Your router", k_cloudflare: "Cloudflare", k_google: "Google", k_doh: "Cloudflare, encrypted", k_custom: "Added server",
      h_system: "What your programs use now", h_router: "The box that gives you internet", h_cloudflare: "Public server, good to compare with", h_google: "Public server, good to compare with", h_doh: "Nobody can change its answers on the way", h_custom: "Added by you",
      "k_practice-home": "Home router", "k_practice-office": "Office server", "k_practice-cafe": "Café Wi-Fi",
      sev_HIGH: "Serious", sev_MEDIUM: "Medium", sev_LOW: "Minor", sev_INFO: "Note", sev_OK: "OK"
    },
    ar: {
      other: "English", theme: "فاتح أو غامق",
      title: "الـ DNS عندي شغال؟",
      lead: "الصفحة دي بتسأل كذا سيرفر DNS نفس الأسئلة، وتقارن ردودهم، وتقولك بكلام بسيط لو فيه حاجة غلط.",
      s1h: "بتكتب اسم", s1: "زي wikipedia.org، بس الكمبيوتر محتاج رقم مش اسم.",
      s2h: "سيرفر الـ DNS بيدوّر عليه", s2: "ده دليل تليفونات الإنترنت: تديله الاسم، يديك العنوان.",
      s3h: "الموقع بيفتح", s3: "لو الرد هنا غلط أو ناقص أو بطيء، كل اللي بعده بيبوظ.",
      sitesH: "أنهي مواقع؟", siteCount: "{n} من 50", add: "ضيف", sitePh: "ضيف موقع، زي example.com",
      common: "استخدم المواقع المشهورة", clear: "امسح الكل", remove: "شيل {n}", noSites: "مفيش مواقع لسه. ضيف واحد من فوق.",
      serversH: "أنهي سيرفرات DNS؟", serverCount: "اخترت {n}", serversHint: "اختار من 2 لـ 6. لو متفقين، يبقى الـ DNS عندك غالبًا سليم.",
      customPh: "ضيف واحد بالعنوان، زي 9.9.9.9", looking: "بندوّر على سيرفرات الـ DNS بتاعتك…", setupFail: "الصفحة ما حمّلتش. اعمل لها Reload.",
      go: "افحص الـ DNS", depth: "الفحص يبقى دقيق قد إيه؟", d1: "سريع", d2: "عادي", d3: "دقيق",
      practiceH: "عايز تشوف المشاكل شكلها إيه؟", practiceP: "جرّب فحص تدريبي على 3 سيرفرات وهمية فيها مشاكل محطوطة بقصد. ومالوش أي علاقة بشبكتك.", practiceGo: "جرّب فحص تدريبي",
      running: "بنفحص…", stop: "وقّف",
      runAsk: "الجولة {r} من {R}: بنسأل كل سيرفر عن كل موقع.", runNX: "الجولة {r} من {R}: بنسأل عن اسم مش موجود، وبنعيد السؤال في أي مكان الردود فيه مختلفة.", runWait: "كل الردود وصلت. بنتأكد من العناوين وبنشوف معناها إيه.",
      foot: "البرنامج شغال على الكمبيوتر ده بس. بيبعت أسئلة DNS للسيرفرات اللي اخترتها، وبيقرا ملف hosts بتاع الكمبيوتر. ولو ادّوا عناوين مختلفة لموقع، بيتصل بالعناوين دي عشان يتأكد إنها الموقع الحقيقي.",
      green: "كله تمام", yellow: "محتاج تبص عليه", red: "فيه مشكلة",
      greenP: "كل السيرفرات اللي اخترتها ردودها متطابقة في {n}.", greenNotes: "مفيش حاجة محتاجة تتصلّح في {n}.", again: "افحص تاني", back: "غيّر المواقع أو السيرفرات",
      practiceTag: "ده فحص تدريبي: السيرفرات والمشاكل وهمية، ومش بيقول أي حاجة عن شبكتك.",
      tabSum: "الملخص", tabAll: "كل الردود", tabExp: "تفاصيل للخبراء", tabWords: "معنى الكلام",
      probH: "لقينا إيه", noteH: "معلومة تفيدك", todo: "تعمل إيه", why: "يعني إيه", seeAll: "شوف كل الردود",
      srvH: "كل سيرفر عمل إيه", speed: "وقت الرد المعتاد", answered: "رد على {a} من {n} سؤال", missOK: "بيقول \"مش موجود\" صح", missBad: "بيتعامل غلط مع الأسماء اللي مش موجودة", missNote: "الأسماء اللي مش موجودة: شوف المعلومة اللي فوق", missNone: "الأسماء اللي مش موجودة: ما اتجربتش",
      fast: "الأقصر أسرع. وأقل من 100 ms مش هتحس بيه.", noTime: "مفيش رد", lateTime: "أبطأ من إننا نقيسه", answeredLate: "شغال، بس بيتأخر لما الاسم مش موجود",
      stSites: "المواقع", stServers: "السيرفرات", stAnswers: "الردود اللي اتجمعت", stProblems: "المشاكل",
      allH: "كل سيرفر قال إيه", allP: "دوس على أي رد عشان تشوف تفاصيله.", site: "الموقع", more: "+{n}", waiting: "مستنيين",
      cell_answer: "رد", cell_differs: "رد عليه خلاف", cell_nxdomain: "مش موجود", cell_nodata: "مالوش عنوان", cell_timeout: "ما ردش", cell_late: "اتأخر", cell_servfail: "خطأ في السيرفر", cell_refused: "رفض", cell_error: "فشل",
      exp_answer: "السيرفر رد بالعنوان اللي تحت.", exp_differs: "السيرفر رد، بس الاسم ده داخل في مشكلة مكتوبة في الملخص.", exp_nxdomain: "السيرفر بيقول إن الاسم ده مش موجود.", exp_nodata: "الاسم موجود، بس مالوش عنوان من النوع ده (IPv4).", exp_timeout: "السيرفر ما ردش خالص. وده غير \"مش موجود\".", exp_late: "السيرفر رد، بس بعد وقت أطول من اللي البرامج بتستناه عادةً.", exp_servfail: "السيرفر رد وقال إنه ماقدرش يعرف.", exp_refused: "السيرفر رفض يرد عليك.", exp_error: "السؤال ما كملش.",
      dAddr: "العناوين", dAddr6: "عناوين IPv6", dReason: "السبب اللي قاله السيرفر", dTime: "وقت الرد", dTTL: "ممكن يتحفظ في الذاكرة لمدة", dTries: "عدد المحاولات", secs: "{n} ثانية", close: "اقفل", ms: "{n} ms",
      expH: "النتايج بالتفصيل، للخبراء", expP: "الأسماء التقنية والأدلة والخطوات زي ما هي في التقرير. الجزء ده بالإنجليزي.", expNone: "مفيش هنا حاجة محتاجة تتشاف.", evidence: "الأدلة", time: "الوقت (UTC)", server: "السيرفر", outcome: "النتيجة", answers: "الردود (TTL)", next: "الخطوات الجاية", showOK: "ورّيني كمان النتايج المتطابقة ({n})",
      dl: "نزّل التقرير الكامل", dlP: "ابعته للمسؤول عن الشبكة عندك. التقرير بالإنجليزي.",
      wordsP: "كل اسم تقني ممكن البرنامج يستخدمه، بكلام بسيط.",
      lost: "البرنامج ما بيردش. الشاشة السودا بتاعته لسه مفتوحة؟", wrong: "حصلت حاجة غلط.",
      eNames: "ضيف موقع واحد على الأقل.", eMany: "50 موقع بالكتير.", eName: "\"{n}\" مش اسم موقع. اكتبه زي example.com.", eServers: "اختار من 2 لـ 6 سيرفرات DNS.", eAddr: "\"{n}\" مش عنوان. اكتبه زي 9.9.9.9 أو 192.168.1.1:5353 أو tls://9.9.9.9.", eBusy: "فيه فحص شغال دلوقتي. استنى شوية وجرّب تاني.",
      "no-system": "ماقدرناش نلاقي سيرفرات الـ DNS بتاعة الكمبيوتر ده. ممكن تضيف واحد بالعنوان.", "no-router": "ماقدرناش نلاقي الراوتر. ممكن تضيف عنوانه.",
      k_system: "DNS الكمبيوتر ده", k_router: "الراوتر بتاعك", k_cloudflare: "Cloudflare", k_google: "Google", k_doh: "Cloudflare مشفّر", k_custom: "سيرفر أضفته",
      h_system: "اللي برامجك بتستخدمه دلوقتي", h_router: "الجهاز اللي بيجيبلك النت", h_cloudflare: "سيرفر عام، كويس للمقارنة", h_google: "سيرفر عام، كويس للمقارنة", h_doh: "محدش يقدر يغيّر ردوده في السكة", h_custom: "إنت اللي ضفته",
      "k_practice-home": "راوتر البيت", "k_practice-office": "سيرفر المكتب", "k_practice-cafe": "واي فاي الكافيه",
      sev_HIGH: "خطيرة", sev_MEDIUM: "متوسطة", sev_LOW: "بسيطة", sev_INFO: "ملاحظة", sev_OK: "سليم"
    }
  };
  function saved(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  var root = document.documentElement, lang = saved("lang");
  if (lang !== "ar" && lang !== "en") lang = /^ar/i.test(navigator.language || "") ? "ar" : "en";
  root.lang = lang; root.dir = lang === "ar" ? "rtl" : "ltr";
  var th = saved("theme");
  if (th !== "dark" && th !== "light") th = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  root.dataset.theme = th;
})();
