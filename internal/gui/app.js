(function () {
  "use strict";
  var token = document.querySelector('meta[name="dnsrel-token"]').content;
  var brand = document.querySelector('meta[name="brand"]');
  var root = document.documentElement;
  var $ = function (id) { return document.getElementById(id); };
  var lang = root.lang;
  var names = [], servers = [], popular = [], noteKeys = [], loaded = "looking";
  var jobId = null, job = null, tab = "sum", timer = null, view = "setup", lastError = null, lastPractice = false;

  // ---- small helpers ----
  function t(k, v) {
    var s = window.TEXT[lang][k];
    if (s === undefined) s = window.TEXT.en[k] || k;
    if (v) Object.keys(v).forEach(function (x) { s = s.split("{" + x + "}").join(v[x]); });
    return s;
  }
  function save(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private window */ } }
  function el(tag, cls) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c !== null && c !== undefined) e.append(typeof c === "string" ? pretty(c) : c);
    }
    return e;
  }
  // Arabic site names travel in a coded form (xn--...). Show their letters, but
  // only when the whole part is Arabic: mixed alphabets are used to fake names.
  function decodeLabel(s) { // RFC 3492
    var cut = s.lastIndexOf("-"), out = cut > 0 ? s.slice(0, cut).split("") : [], n = 128, i = 0, bias = 72, first = true;
    for (var p = cut > 0 ? cut + 1 : 0; p < s.length;) {
      var old = i, w = 1;
      for (var k = 36; ; k += 36) {
        var c = s.charCodeAt(p++), d = c >= 97 && c <= 122 ? c - 97 : c >= 48 && c <= 57 ? c - 22 : 99;
        if (d > 35) return null; // also when the text ends too early
        i += d * w;
        var lim = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (d < lim) break;
        w *= 36 - lim;
      }
      var len = out.length + 1, delta = first ? Math.floor((i - old) / 700) : (i - old) >> 1;
      first = false; delta += Math.floor(delta / len);
      for (k = 0; delta > 455; k += 36) delta = Math.floor(delta / 35);
      bias = k + Math.floor(36 * delta / (delta + 38));
      n += Math.floor(i / len); i %= len;
      if (n > 0x10ffff) return null;
      out.splice(i++, 0, String.fromCodePoint(n));
    }
    return out.join("");
  }
  function pretty(text) {
    return text.replace(/(?:[a-z0-9-]+\.)*xn--[a-z0-9-]+(?:\.[a-z0-9-]+)*/g, function (name) {
      var shown = name.split(".").map(function (l) {
        var u = /^xn--/.test(l) && decodeLabel(l.slice(4));
        return u && /^[\p{Script=Arabic}\p{Nd}-]+$/u.test(u) ? u : l;
      }).join(".");
      try { if (new URL("//" + shown, location.href).hostname !== name) return name; } catch (e) { return name; }
      return shown === name ? name : iso(shown);
    });
  }
  function coded(n) { var b = document.createElement("bdi"); b.textContent = n; return b; }
  function icon(id) {
    var s = $("tpl-icon").content.firstElementChild.cloneNode(true);
    s.firstElementChild.setAttribute("href", "#i-" + id);
    return s;
  }
  function btn(cls, text, fn, ic) {
    var b = el("button", cls, ic ? icon(ic) : null, text);
    b.type = "button"; b.addEventListener("click", fn);
    return b;
  }
  function pick(o, k) { return lang === "ar" && o[k + "_ar"] ? o[k + "_ar"] : o[k]; }
  function clean(n) { return n.replace(/\.$/, ""); }
  // Isolates a left-to-right name inside a translated sentence.
  function iso(s) { return "\u2068" + s + "\u2069"; }
  function count(n, one, many) { return n === 1 ? one : many; }
  function sitesText(n) {
    if (lang !== "ar") return n + count(n, " website", " websites");
    return n === 1 ? "موقع واحد" : n === 2 ? "موقعين" : n + (n % 100 >= 3 && n % 100 <= 10 ? " مواقع" : " موقع");
  }

  // ---- servers as shown on screen ----
  var LOOK = { system: ["system", "sky"], router: ["router", "sun"], cloudflare: ["cloud", "leaf"], google: ["globe", "leaf"], doh: ["lock", "leaf"], "practice-home": ["router", "sun"], "practice-office": ["server", "sky"], "practice-cafe": ["cup", "leaf"] };
  function look(s) {
    var l = LOOK[s.kind] || [/^(tls|https):/.test(s.addr || "") ? "lock" : "server", "sky"];
    return el("span", "bubble " + l[1], icon(l[0]));
  }
  function srvName(s) { return s.kind ? t("k_" + s.kind) : s.label; }
  function srvAddr(s) {
    if (!s.addr || /^practice/.test(s.kind || "")) return null;
    return el("span", "addr", s.addr.replace(/^https:\/\/([^\/]*).*$/, "$1").replace(/^\[(.*)\]:53$/, "$1").replace(/^([\d.]+):53$/, "$1"));
  }

  // ---- set-up view ----
  function drawChips() {
    var ul = $("chips"); ul.textContent = "";
    names.forEach(function (n, i) {
      var x = btn("", null, function () {
        names.splice(i, 1); drawChips();
        var left = ul.querySelectorAll("button");
        (left[Math.min(i, left.length - 1)] || $("site")).focus();
      }, "bad");
      x.setAttribute("aria-label", t("remove", { n: pretty(n) }));
      ul.append(el("li", "chip", el("bdi", "", n), x));
    });
    if (!names.length) ul.append(el("li", "hint", t("noSites")));
    $("sitecount").textContent = t("siteCount", { n: names.length });
  }
  function drawServers() {
    var box = $("servers"); box.textContent = "";
    if (loaded !== "yes") box.append(el("p", "hint", t(loaded)));
    servers.forEach(function (s) {
      var c = el("input"); c.type = "checkbox"; c.checked = s.on;
      c.addEventListener("change", function () { s.on = c.checked; countServers(); });
      box.append(el("label", "srv", c, look(s), el("span", "", el("strong", "", srvName(s), " ", srvAddr(s)), el("small", "", t("h_" + s.kind)))));
    });
    $("notes").textContent = noteKeys.map(function (k) { return t(k); }).join(" ");
    countServers();
  }
  function chosen() { return servers.filter(function (s) { return s.on; }); }
  function countServers() { $("servercount").textContent = t("serverCount", { n: chosen().length }); }

  var NAME = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;
  function addNames(text) {
    var bad = null, good = [];
    text.split(/[\s,;]+/).filter(Boolean).forEach(function (raw) {
      // Accept a pasted address: keep only the host name.
      var n = raw.toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "").replace(/:\d+$/, "").replace(/\.$/, "");
      // Arabic and other non-English names travel in their coded form (xn--...).
      if (/[^\x00-\x7f]/.test(n)) try { n = new URL("//" + n, location.href).hostname; } catch (e) { /* refused below */ }
      if (!NAME.test(n) || n.length > 253) { bad = bad || raw; return; }
      good.push(n);
    });
    // All or nothing, so a half-understood line can be corrected in the box.
    if (!bad) good.forEach(function (n) { if (names.indexOf(n) < 0) names.push(n); });
    if (bad) setError(["eName", { n: iso(bad.slice(0, 80)) }]); else setError(null);
    drawChips();
    return !bad;
  }
  function setError(e) {
    lastError = e;
    $("error").textContent = !e ? "" : typeof e !== "string" ? t(e[0], e[1]) : lang === "en" ? e : t("wrong") + " (" + iso(e) + ")";
  }

  $("addsite").addEventListener("submit", function (e) {
    e.preventDefault();
    if (addNames($("site").value)) $("site").value = "";
    $("site").focus();
  });
  $("common").addEventListener("click", function () { names = popular.slice(); setError(null); drawChips(); });
  $("clear").addEventListener("click", function () { names = []; drawChips(); $("site").focus(); });
  // The same rule as normAddr in gui.go: an IPv4 or IPv6 address, with an optional port.
  function portOK(p) { return p === undefined || p.length < 6 && +p > 0 && +p < 65536; }
  function validAddr(v) {
    if (/^https:/i.test(v)) { try { var u = new URL(v); return /^https:\/\//.test(v) && !!u.hostname && !u.username && !u.hash && !/[\s{}]/.test(v); } catch (e) { return false; } }
    if (/^tls:/i.test(v)) {
      var rest = v.slice(6), h = /^([a-z0-9.-]*[a-z][a-z0-9.-]*)(?::(\d+))?$/i.exec(rest); // a name has a letter
      if (!/^tls:\/\/[^\/]+$/.test(v)) return false;
      return h ? NAME.test(h[1].toLowerCase()) && portOK(h[2]) : validAddr(rest);
    }
    var m = /^(\d+(?:\.\d+){3})(?::(\d+))?$/.exec(v), ip4 = !!m;
    if (!m) m = /^\[([^\[\]]+)\](?::(\d+))?$/.exec(v) || [v, v];
    if (!portOK(m[2])) return false;
    if (ip4) return m[1].split(".").every(function (p) { return /^(0|[1-9]\d{0,2})$/.test(p) && +p < 256; }) && m[1] !== "0.0.0.0";
    var ip = m[1].replace(/%[\w.-]+$/, "");
    if (!/^[0-9a-f:.]*:[0-9a-f:.]*$/i.test(ip)) return false;
    try { return new URL(location.protocol + "//[" + ip + "]/").hostname !== "[::]"; } catch (e) { return false; }
  }
  $("addserver").addEventListener("submit", function (e) {
    e.preventDefault();
    var v = $("custom").value.trim();
    if (!v) return;
    if (!validAddr(v)) { setError(["eAddr", { n: iso(v) }]); return; }
    setError(null);
    servers.push({ kind: "custom", label: "Added server (" + v + ")", addr: v, on: true });
    $("custom").value = ""; drawServers();
  });

  function loadSetup() {
    fetch("/api/setup").then(function (r) { return r.json(); }).then(function (s) {
      popular = s.common_names; names = popular.slice(); noteKeys = s.note_keys || []; loaded = "yes";
      servers = s.servers.map(function (x) { return { kind: x.kind, label: x.label, addr: x.addr, on: s.default.indexOf(x.id) >= 0 }; });
      drawChips(); drawServers();
    }).catch(function () { loaded = "setupFail"; drawServers(); });
  }

  // ---- running a check ----
  function show(v) {
    view = v;
    ["setup", "run", "result"].forEach(function (x) { $("view-" + x).hidden = x !== v; });
    window.scrollTo(0, 0);
  }
  function fail(e) { clearTimeout(timer); show("setup"); setError(e); }

  function start(practice) {
    var body = { practice: practice };
    lastPractice = practice;
    if (!practice) {
      var on = chosen();
      if ($("site").value.trim()) { if (!addNames($("site").value)) return; $("site").value = ""; }
      if (!names.length) return fail(["eNames"]);
      if (names.length > 50) return fail(["eMany"]);
      if (on.length < 2 || on.length > 6) return fail(["eServers"]);
      body = { names: names, servers: on.map(function (s) { return { label: s.label, addr: s.addr, kind: s.kind }; }), rounds: +document.querySelector("input[name=rounds]:checked").value };
    }
    setError(null); job = null; drawRun(); show("run");
    $("view-run").querySelector("h1").focus({ preventScroll: true });
    fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json", "X-Dnsrel-Token": token }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { return { r: r, j: j }; }); })
      .then(function (x) {
        if (x.r.status === 409) return fail(["eBusy"]);
        if (!x.r.ok) return fail(x.j.key ? [x.j.key, { n: iso(x.j.value) }] : x.j.error || ["wrong"]);
        jobId = x.j.job; poll(jobId, 0);
      }).catch(function () { fail(["lost"]); });
  }
  function poll(id, misses) {
    fetch("/api/job/" + id).then(function (r) { return r.json(); }).then(function (j) {
      if (id !== jobId) return;
      if (j.state === "running") {
        job = j; drawRun();
        timer = setTimeout(function () { poll(id, 0); }, 350);
      } else if (j.state === "done") {
        job = j; tab = "sum"; drawResult(); show("result");
        $("view-result").querySelector("h1").focus({ preventScroll: true });
      } else { fail(j.error === "Stopped." ? null : j.error || ["wrong"]); }
    }).catch(function () {
      if (misses >= 3) return fail(["lost"]);
      timer = setTimeout(function () { poll(id, misses + 1); }, 700);
    });
  }
  $("go").addEventListener("click", function () { start(false); });
  $("practice").addEventListener("click", function () { start(true); });
  $("stop").addEventListener("click", function () {
    if (!jobId || !job) return;
    fetch("/api/job/" + jobId + "/cancel", { method: "POST", headers: { "X-Dnsrel-Token": token } }).catch(function () {});
  });

  function drawRun() {
    var pct = 0, text = "";
    if (job) {
      var per = job.total / job.rounds, full = job.asked >= job.round * per;
      // Leave room at the end: the missing-name question finishes last.
      pct = Math.round(95 * job.asked / job.total);
      text = t(job.progress === "finishing" ? "runWait" : full ? "runNX" : "runAsk", { r: job.round, R: job.rounds });
    }
    if ($("runtext").textContent !== text) $("runtext").textContent = text;
    $("fill").style.width = pct + "%";
    $("bar").setAttribute("aria-valuenow", pct); $("bar").setAttribute("aria-label", t("running"));
    var box = $("live"); box.textContent = "";
    if (job) box.append(grid(job.names, job.servers, job.live, true));
  }

  // ---- the answers grid ----
  var CELL = { answer: ["ok", "ok"], differs: ["warn", "differ"], nxdomain: ["mute", "none"], nodata: ["mute", "none"], timeout: ["bad", "clock"], late: ["warn", "clock"], servfail: ["bad", "bad"], refused: ["bad", "bad"], error: ["bad", "bad"] };
  function disputed() {
    var d = {};
    ((job.report || {}).findings || []).forEach(function (f) {
      if (/^(OK|INFO)$/.test(f.severity) || /INCONCLUSIVE/.test(f.class)) return;
      [f.vantage_a, f.vantage_b].forEach(function (v) { d[clean(f.qname) + "\n" + v] = true; });
    });
    return d;
  }
  function ms(x) { return x >= 10 ? x.toFixed(0) : x >= 1 ? x.toFixed(1) : "<1"; }
  function grid(sites, srvs, rows, live) {
    var by = {}, bad = live ? {} : disputed(), seen = {};
    rows.forEach(function (r) { by[r.name + "\n" + r.server] = r; });
    var hr = el("tr", "", el("th", "", t("site")));
    srvs.forEach(function (s) { var th = el("th", "", srvName(s), srvAddr(s)); th.scope = "col"; hr.append(th); });
    var body = el("tbody");
    sites.forEach(function (n) {
      var th = el("th", "", n), tr = el("tr", "", th); th.scope = "row";
      srvs.forEach(function (s) {
        var r = by[n + "\n" + s.label], td = el("td");
        if (!r) td.append(live ? el("div", "cell wait", t("waiting")) : "");
        else {
          var st = r.state === "answer" && bad[n + "\n" + s.label] ? "differs" : r.state, c = CELL[st] || CELL.error;
          seen[st] = true;
          var main = r.addresses.length ? el("bdi", "", r.addresses[0] + (r.addresses.length > 1 ? " " + t("more", { n: r.addresses.length - 1 }) : "")) : el("span", "", t("cell_" + st));
          var cell = live ? el("div", "cell p-" + c[0]) : btn("cell p-" + c[0], null, function () { detail(n, s, r, st); });
          cell.append(icon(c[1]), main);
          if (r.state !== "timeout") cell.append(el("small", "", el("bdi", "", t("ms", { n: ms(r.latency_ms) }))));
          if (!live) cell.setAttribute("aria-label", pretty(n) + ", " + srvName(s) + ": " + t("cell_" + st) + ". " + cell.textContent);
          td.append(cell);
        }
        tr.append(td);
      });
      body.append(tr);
    });
    var out = el("div", "", el("div", "scroll", el("table", "grid", el("thead", "", hr), body)));
    if (!live) {
      var lg = el("div", "legend");
      Object.keys(CELL).forEach(function (k) { if (seen[k]) lg.append(el("span", "pill p-" + CELL[k][0], icon(CELL[k][1]), t("cell_" + k))); });
      out.append(lg);
    }
    return out;
  }
  function detail(n, s, r, st) {
    var c = CELL[st] || CELL.error, dl = el("dl"), b = $("dlgbody");
    function row(k, v) { dl.append(el("dt", "", k), el("dd", "", v)); }
    if (r.addresses.length) { var dd = el("dd"); r.addresses.forEach(function (a) { dd.append(el("bdi", "", a)); }); dl.append(el("dt", "", t("dAddr")), dd); }
    if (r.ipv6) { var d6 = el("dd"); r.ipv6.forEach(function (a) { d6.append(el("bdi", "", a)); }); dl.append(el("dt", "", t("dAddr6")), d6); }
    if (r.reason) row(t("dReason"), el("bdi", "", r.reason));
    if (r.state !== "timeout") row(t("dTime"), el("bdi", "", t("ms", { n: ms(r.latency_ms) })));
    if (r.ttl !== undefined) row(t("dTTL"), t("secs", { n: r.ttl }));
    if (r.tries > 1) row(t("dTries"), String(r.tries));
    b.textContent = "";
    var h = el("h2", "", el("bdi", "", n)); h.id = "dlgh";
    var close = btn("", t("close"), function () { $("dlg").close(); });
    b.append(h, pretty(n) === n ? null : el("p", "hint", coded(n)), el("p", "hint", srvName(s), " ", srvAddr(s)), el("p", "acts", el("span", "pill p-" + c[0], icon(c[1]), t("cell_" + st))), el("p", "", t("exp_" + st)), dl, close);
    $("dlg").setAttribute("aria-labelledby", "dlgh");
    $("dlg").showModal();
  }
  $("dlg").addEventListener("click", function (e) { if (e.target === $("dlg")) $("dlg").close(); });

  // ---- result view ----
  var SEV = { HIGH: ["bad", "bad"], MEDIUM: ["warn", "warn"], LOW: ["warn", "warn"], INFO: ["mute", "none"], OK: ["ok", "ok"] };
  function sevPill(s) { return el("span", "pill p-" + SEV[s][0], icon(SEV[s][1]), t("sev_" + s)); }

  function drawResult() {
    var out = $("view-result"), v = job.verdict, rep = job.report;
    out.textContent = "";
    if (job.practice) out.append(el("p", "note", t("practiceTag")));
    var h = el("h1", "", pick(v, "headline")); h.tabIndex = -1;
    out.append(el("div", "verdict " + v.color,
      el("span", "sign", icon({ green: "ok", yellow: "warn", red: "bad" }[v.color])),
      el("div", "", el("p", "tag", t(v.color)), h, v.problems.length ? null : el("p", "", t(v.notes.length ? "greenNotes" : "greenP", { n: sitesText(job.names.length) })))));
    var st = el("ul", "stats");
    [[job.names.length, "stSites"], [job.servers.length, "stServers"], [rep.observations, "stAnswers"], [v.problems.length, "stProblems"]].forEach(function (x) { st.append(el("li", "", t(x[1]), " ", el("strong", "", String(x[0])))); });
    out.append(st, el("div", "acts", btn("", t("again"), function () { start(lastPractice); }), btn("", t("back"), function () { show("setup"); })));

    var tabs = el("div", "tabs"); tabs.setAttribute("role", "tablist");
    var panel = el("div"); panel.id = "panel"; panel.setAttribute("role", "tabpanel");
    var T = [["sum", "tabSum", summary], ["all", "tabAll", all], ["exp", "tabExp", expert], ["words", "tabWords", words]];
    function open(id, focus) {
      tab = id; panel.textContent = "";
      T.forEach(function (x, i) {
        var b = tabs.children[i], on = x[0] === id;
        b.setAttribute("aria-selected", on); b.tabIndex = on ? 0 : -1;
        if (on) { panel.append(x[2]()); panel.setAttribute("aria-labelledby", b.id); if (focus) b.focus(); }
      });
    }
    T.forEach(function (x, i) {
      var b = btn("", t(x[1]), function () { open(x[0]); });
      b.id = "tab-" + x[0]; b.setAttribute("role", "tab"); b.setAttribute("aria-controls", "panel");
      b.addEventListener("keydown", function (e) {
        var d = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        if (d) open(T[(i + (lang === "ar" ? -d : d) + T.length) % T.length][0], true);
      });
      tabs.append(b);
    });
    out.append(tabs, panel);
    open(tab);

    function summary() {
      var w = el("div");
      if (v.problems.length) {
        var ul = el("ol", "probs");
        v.problems.forEach(function (p) {
          var g = p.class && job.glossary[p.class], c = SEV[p.severity], dl = el("dl");
          if (g) dl.append(el("div", "", el("dt", "", t("why")), el("dd", "", pick(g, "meaning"))));
          dl.append(el("div", "", el("dt", "", t("todo")), el("dd", "", pick(p, "advice"))));
          ul.append(el("li", "prob", el("span", "disc p-" + c[0], icon(c[1])), el("div", "", sevPill(p.severity), el("h3", "", pick(p, "text")), dl)));
        });
        w.append(el("section", "block", el("h2", "", t("probH")), ul));
      }
      if (v.notes.length) {
        var nl = el("ul", "probs");
        v.notes.forEach(function (p) {
          nl.append(el("li", "prob", el("span", "disc p-ok", icon("ok")), el("div", "", el("h3", "", pick(p, "text")), el("p", "", pick(p, "advice")))));
        });
        w.append(el("section", "block", el("h2", "", t("noteH")), nl));
      }
      var max = Math.max.apply(null, rep.vantages.map(function (x) { return x.median_latency_ms || 0; }).concat(20)); // below 20 ms a difference means nothing
      var cards = el("div", "srvs");
      job.servers.forEach(function (s) {
        var x = rep.vantages.filter(function (y) { return y.name === s.label; })[0];
        if (!x) return;
        var m = x.median_latency_ms || 0, got = x.observations - x.no_reply, bar = el("span");
        bar.style.width = m ? Math.max(1.5, 100 * m / max) + "%" : "0"; bar.hidden = !m;
        var facts = el("ul", "facts"), nx = x.missing_name_check || "";
        function fact(ok, text) { facts.append(el("li", "f-" + ok, icon(ok === "ok" ? "ok" : ok === "bad" ? "bad" : "none"), text)); }
        if (v.late.indexOf(s.label) >= 0) fact("mute", t("answeredLate"));
        else fact(got === x.observations ? "ok" : "bad", t("answered", { a: got, n: x.observations }));
        var miss = /^OK/.test(nx) ? ["ok", "missOK"] : !nx || /^not judged/.test(nx) ? ["mute", "missNone"] : ["bad", "missBad"];
        if (miss[0] === "bad" && v.notes.some(function (p) { return p.severity !== "OK" || !p.class ? p.servers.indexOf(s.label) >= 0 : false; })) miss = ["mute", "missNote"];
        fact(miss[0], t(miss[1]));
        cards.append(el("div", "srvcard", el("header", "", look(s), el("div", "", el("h3", "", srvName(s)), srvAddr(s))),
          el("div", "lat", t("speed"), el("strong", "", m ? t("ms", { n: ms(m) }) : t(v.late.indexOf(s.label) >= 0 ? "lateTime" : "noTime"))), el("div", "meter", bar), facts));
      });
      w.append(el("section", "block", el("h2", "", t("srvH")), cards, el("p", "hint more", t("fast"))));
      w.append(btn("", t("seeAll"), function () { open("all", true); }));
      return w;
    }
    function all() { return el("div", "", el("section", "block", el("h2", "", t("allH")), el("p", "hint more", t("allP")), grid(job.names, job.servers, job.rows, false)), downloads()); }
    function expert() {
      var w = el("div", "", el("h2", "", t("expH")), el("p", "hint more", t("expP")));
      var hot = [], calm = [];
      (rep.findings || []).forEach(function (f) { (f.severity === "OK" || f.severity === "INFO" ? calm : hot).push(f); });
      hot.forEach(function (f) { w.append(finding(f)); });
      if (!hot.length) w.append(el("p", "more", t("expNone")));
      if (calm.length) {
        var d = el("details", "more", el("summary", "", t("showOK", { n: calm.length })));
        d.addEventListener("toggle", function () { if (d.open && d.children.length === 1) calm.forEach(function (f) { d.append(finding(f)); }); });
        w.append(d);
      }
      w.append(downloads());
      return w;
    }
    function list(xs) { var u = el("ul"); xs.forEach(function (x) { u.append(el("li", "", x)); }); return u; }
    function finding(f) {
      var b = el("article", "finding", sevPill(f.severity), " ", el("code", "", f.class), el("h3", "", clean(f.qname) + " " + f.qtype + " (" + [f.vantage_a, f.vantage_b].filter(Boolean).join(" / ") + ")"), el("p", "", f.summary));
      if ((f.interpretation || []).length) b.append(list(f.interpretation));
      if ((f.next_steps || []).length) b.append(el("strong", "", t("next")), list(f.next_steps));
      if ((f.temporal || []).length) b.append(el("details", "", el("summary", "", "TTL"), list(f.temporal)));
      if ((f.evidence || []).length) {
        var tb = el("table"), hr = el("tr");
        ["time", "server", "outcome", "answers"].forEach(function (k) { hr.append(el("th", "", t(k))); });
        tb.append(hr);
        f.evidence.forEach(function (o) {
          tb.append(el("tr", "", el("td", "", o.observed_at.slice(11, 19)), el("td", "", o.vantage), el("td", "", o.outcome),
            el("td", "", (o.answers || []).map(function (a) { return a.data + " (" + a.ttl + ")"; }).join(", ") || o.error || "-")));
        });
        b.append(el("details", "", el("summary", "", t("evidence") + " (" + f.evidence.length + ")"), el("div", "scroll", tb)));
      }
      return b;
    }
    function words() {
      var g = job.glossary, w = el("div", "words");
      Object.keys(g).sort(function (a, b) { return pick(g[a], "title").localeCompare(pick(g[b], "title"), lang); }).forEach(function (k) {
        w.append(el("div", "", el("h3", "", pick(g[k], "title")), el("code", "", k), el("p", "", pick(g[k], "meaning")), el("p", "", pick(g[k], "what_to_do"))));
      });
      return el("div", "", el("h2", "", t("tabWords")), el("p", "hint", t("wordsP")), w);
    }
    function downloads() {
      var p = el("div", "dls");
      [["HTML", "report.html"], ["Markdown", "report.md"], ["JSON", "report.json"]].forEach(function (x) {
        var a = el("a", "", icon("down"), x[0]); a.href = "/api/job/" + jobId + "/" + x[1]; p.append(a);
      });
      return el("section", "block", el("h2", "", t("dl")), el("p", "hint", t("dlP")), p);
    }
  }

  // ---- language and theme ----
  function applyText() {
    root.lang = lang; root.dir = lang === "ar" ? "rtl" : "ltr";
    var b = lang === "ar" ? brand.dataset.ar : brand.content;
    $("brand").textContent = b; document.title = b + ": " + t("title");
    document.querySelectorAll("[data-t]").forEach(function (e) { e.textContent = t(e.dataset.t); });
    $("lang").textContent = t("other"); $("lang").lang = lang === "ar" ? "en" : "ar";
    $("theme").setAttribute("aria-label", t("theme")); $("theme").title = t("theme");
    // The boxes stay left-to-right for typing; only the Arabic hint inside is not.
    [["site", "sitePh", "sitesH"], ["custom", "customPh", "serversH"]].forEach(function (x) { $(x[0]).placeholder = lang === "ar" ? "\u2067" + t(x[1]) + "\u2069" : t(x[1]); $(x[0]).setAttribute("aria-label", t(x[1])); });
    drawChips(); drawServers(); setError(lastError);
    if (view === "run") drawRun();
    if (view === "result") drawResult();
  }
  $("lang").addEventListener("click", function () { lang = lang === "ar" ? "en" : "ar"; save("lang", lang); applyText(); });
  $("theme").addEventListener("click", function () { var d = root.dataset.theme === "dark" ? "light" : "dark"; root.dataset.theme = d; save("theme", d); });

  applyText();
  loadSetup();
})();
