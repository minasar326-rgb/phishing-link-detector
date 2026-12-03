(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  let lang = localStorage.getItem("pld-lang") || "ar";
  const T = {
    ar: { title: "كاشف روابط التصيد", h1: "هل الرابط ده آمن؟", sub: "الصق أي رابط وهنفحصه في ثواني ونشرحلك كل حاجة اتفحصت. الرابط ما بيتفتحش أبداً.", check: "افحص", try: "جرّب:", howT: "إزاي بيشتغل؟", lg1: "آمن: مفيش علامات خطر. (مش ضمان 100%.)", lg2: "مشبوه: فيه علامات تستدعي الحذر. متدخلش بيانات.", lg3: "خطير: غالباً تصيد أو برمجية ضارة. متفتحوش.", foot: "بيانات التصيد: Phishing.Database (MIT) وOpenPhish. بُني بواسطة Mina Sareany. أداة تعليمية، مفيش فحص بيضمن الأمان بالكامل.", lang: "English" },
    en: { title: "Phishing Link Detector", h1: "Is this link safe?", sub: "Paste any link and we check it in seconds and explain every check. The link is never opened.", check: "Check", try: "Try:", howT: "How it works", lg1: "Safe: no warning signs found. (Not a 100% guarantee.)", lg2: "Suspicious: warning signs. Do not enter any data.", lg3: "Dangerous: likely phishing or malware. Do not open.", foot: "Phishing data: Phishing.Database (MIT) and OpenPhish. Built by Mina Sareany. Educational tool; no check can guarantee total safety.", lang: "العربية" }
  };
  const HOWP = {
    ar: 'فيه 3 طبقات فحص: (1) تحليل شكل الرابط على جهازك بدون أي اتصال: الدومين، الحروف المموّهة، تقليد الماركات، الكلمات المشبوهة، الامتدادات. (2) فحص مباشر: هل الدومين موجود (DNS)، وعمره كام (RDAP). (3) مقارنة مع قاعدة بيانات فيها حوالي <b id="dbn">390 ألف</b> موقع تصيد مُبلَّغ عنه، بتتحدث كل يوم. الرابط نفسه مش بيتفتح ومش بيتبعت لأي طرف؛ بس اسم الدومين بيتبعت لخدمات DNS وRDAP العامة.',
    en: 'Three layers: (1) Link-structure analysis on your device, offline: domain, look-alike letters, brand imitation, suspicious words, file types. (2) Live checks: does the domain exist (DNS) and how old is it (RDAP). (3) A lookup against a database of about <b id="dbn">390,000</b> reported phishing sites, refreshed daily. The link itself is never opened or sent; only the domain name goes to the public DNS and RDAP services.'
  };
  const V = {
    ar: { safe: ["آمن", "مفيش علامات خطر واضحة في الرابط ده."], suspicious: ["مشبوه", "فيه علامات تستدعي الحذر. متدخلش باسورد أو بيانات بنك."], dangerous: ["خطير", "الرابط ده فيه علامات تصيد قوية. متفتحوش ومتدخلش أي بيانات."] },
    en: { safe: ["Safe", "No clear warning signs found in this link."], suspicious: ["Suspicious", "Warning signs found. Do not enter passwords or bank details."], dangerous: ["Dangerous", "Strong phishing signs. Do not open it or enter any data."] }
  };
  const L = {
    ar: { bad: "علامات خطر", warn: "علامات تحذير", good: "علامات إيجابية", info: "معلومات", risk: "درجة الخطورة", anat: "تشريح الرابط", real: "الدومين الحقيقي", copy: "نسخ التقرير", copied: "تم النسخ ✓", share: "رابط للمشاركة", more: "افحص بمصدر تاني:", pending: "جاري الفحص المباشر (DNS وعمر الدومين وقوائم التصيد)...", empty: "اكتب أو الصق رابط الأول.", invalid: "ده مش شكل رابط صالح. اتأكد إنك لصقته كامل.", offlineNote: "الفحص المباشر ما اكتملش، النتيجة من تحليل الرابط فقط. جرّب تاني مع اتصال.", caveat: "ملحوظة: \"آمن\" معناها إن مفيش علامات خطر، مش ضمان. لو الرابط جاي من رسالة غير متوقعة، متدخلش بيانات حتى لو طلع آمن.", checked: "تم فحص الرابط بدون فتحه." },
    en: { bad: "Danger signs", warn: "Warning signs", good: "Positive signs", info: "Info", risk: "Risk score", anat: "Link anatomy", real: "Real domain", copy: "Copy report", copied: "Copied ✓", share: "Share link", more: "Second opinion:", pending: "Running live checks (DNS, domain age, phishing lists)...", empty: "Type or paste a link first.", invalid: "That does not look like a valid link. Make sure you pasted all of it.", offlineNote: "Live checks did not complete; this result is from link analysis only. Try again online.", caveat: "Note: \"Safe\" means no warning signs, not a guarantee. If the link came in an unexpected message, do not enter data even if it looks safe.", checked: "Checked without opening the link." }
  };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const ADVICE = {
    ar: {
      safe: ["حتى لو النتيجة آمن، متدخلش باسورد أو بيانات بنك لو الرابط وصلك في رسالة مش متوقعاها.", "لو عايز تتطمن زيادة، افتح الموقع من التطبيق الرسمي أو اكتب العنوان بنفسك."],
      suspicious: ["متدخلش أي بيانات (باسورد، بطاقة، كود) في الرابط ده.", "لو الرابط من حد تعرفه، اسأله بطريقة تانية (مكالمة مش رسالة) هو بعته فعلاً ولا لأ.", "لو عايز الخدمة فعلاً، افتحها من موقعها الرسمي أو تطبيقها، مش من الرابط."],
      dangerous: ["متفتحش الرابط ده خالص ومتدخلش أي بيانات فيه.", "امسح الرسالة اللي جالك فيها، وبلّغ عنها لو المنصة بتسمح.", "لو كنت دخلت باسورد فيه قبل كده: غيّره فوراً من الموقع الرسمي، وفعّل التحقق بخطوتين، وراقب حساباتك."]
    },
    en: {
      safe: ["Even with a safe result, never enter passwords or bank data if the link arrived in an unexpected message.", "For extra certainty, open the service from its official app or type the address yourself."],
      suspicious: ["Do not enter any data (password, card, codes) on this link.", "If it came from someone you know, confirm through another channel (a call, not a message) that they really sent it.", "If you need the service, open it from its official site or app, not this link."],
      dangerous: ["Do not open this link at all and do not enter any data.", "Delete the message it came in, and report it if the platform allows.", "If you already entered a password there: change it now on the official site, enable two-factor, and watch your accounts."]
    }
  };
  const DEEP = {
    ar: { btn: "فحص أعمق للصفحة (اختياري)", note: "بيقرأ الصفحة نفسها عن طريق وسيط خارجي عام (allorigins / corsproxy) عشان يشوف التحويلات ومحتوى الصفحة. الرابط كامل بيتبعت للوسيط، فمتستخدمهوش لو الرابط فيه بيانات شخصية.", running: "جاري جلب الصفحة وفحصها...", fail: "الفحص العميق ما قدرش يجيب الصفحة (ممكن تكون مقفولة أو الوسيط مش متاح). النتيجة فوق من باقي الفحوصات.", done: "تم الفحص العميق — النتائج محدثة فوق." },
    en: { btn: "Deep page check (optional)", note: "Fetches the actual page through a public third-party proxy (allorigins / corsproxy) to see redirects and page content. The full link is sent to the proxy, so skip this if the link contains personal data.", running: "Fetching and analysing the page...", fail: "The deep check could not fetch the page (it may be blocking or the proxy is down). The result above stands on the other checks.", done: "Deep check finished - results updated above." }
  };
  
  let last = null, token = 0;

  function applyLang() {
    document.documentElement.lang = lang; document.documentElement.dir = lang === "ar" ? "rtl" : "ltr"; document.body.dir = document.documentElement.dir;
    document.querySelectorAll("[data-i]").forEach((el) => { const k = el.dataset.i; if (k === "howP") return; if (T[lang][k]) el.textContent = T[lang][k]; });
    document.querySelector(".how > p").innerHTML = HOWP[lang];
    $("#lang").textContent = T[lang].lang; document.title = T[lang].title;
    updateDbCount();
    if (last) render(last);
  }
  let dbCount = null;
  function updateDbCount() { const el = $("#dbn"); if (el && dbCount) el.textContent = dbCount.toLocaleString(lang === "ar" ? "ar-EG" : "en"); }
  fetch("db/meta.json").then((r) => r.json()).then((m) => { dbCount = m.count; updateDbCount(); }).catch(() => { });

  function anatomy(r) {
    if (!r.meta) return "";
    const m = r.meta; let u; try { u = new URL(m.href); } catch (e) { return ""; }
    const host = m.host, reg = m.reg;
    let hostHtml;
    if (m.isIP || !host.endsWith(reg)) hostHtml = esc(m.uniHost || host);
    else { const sub = host.slice(0, host.length - reg.length); const uni = PhishCheck.toUnicodeHost(host); const regUni = PhishCheck.toUnicodeHost(reg); const subUni = uni.slice(0, uni.length - regUni.length); hostHtml = '<span class="sub">' + esc(subUni) + '</span><span class="reg">' + esc(regUni) + "</span>"; }
    const rest = u.pathname + u.search + u.hash;
    return '<div class="anat"><span class="p">' + esc(u.protocol) + "//</span>" + (u.username ? '<span class="p">' + esc(u.username) + "@</span>" : "") + hostHtml + (u.port ? '<span class="p">:' + esc(u.port) + "</span>" : "") + '<span class="path">' + esc(rest === "/" ? "" : rest) + "</span></div>" + '<div class="anatrow">' + L[lang].real + ": <b dir=ltr>" + esc(PhishCheck.toUnicodeHost(reg)) + "</b>" + (r.age ? " · " + (lang === "ar" ? "اتسجل" : "registered") + " " + esc(r.age.when) : "") + "</div>";
  }

  function render(r, pending) {
    const out = $("#out"); out.hidden = false;
    if (r.error) { out.innerHTML = '<div class="err">' + esc(L[lang][r.error === "empty" ? "empty" : "invalid"]) + "</div>"; return; }
    const v = V[lang][r.verdict]; const icon = { safe: "✅", suspicious: "⚠️", dangerous: "⛔" }[r.verdict];
    const groups = { danger: [], warn: [], good: [], info: [] };
    r.findings.forEach((f) => groups[f.sev].push(f));
    const sect = (k, title) => groups[k].length ? '<h3 class="sectionT">' + title + "</h3>" + groups[k].sort((a, b) => Math.abs(b.pts) - Math.abs(a.pts)).map((f) => '<div class="finding ' + f.sev + '"><div><b>' + esc(f[lang][0]) + "</b><span>" + esc(f[lang][1]) + '</span></div><div class="pts">' + (f.pts > 0 ? "+" : "") + f.pts + "</div></div>").join("") : "";
    const q = encodeURIComponent(r.input);
    const host = r.meta ? r.meta.host : "";
    let h = '<div class="verdict ' + r.verdict + '"><div class="vicon">' + icon + '</div><div class="vtext"><h2>' + v[0] + "</h2><p>" + v[1] + '</p></div></div>';
    h += '<div class="card advice"><b>' + (lang === "ar" ? "إيه اللي تعمله دلوقتي؟" : "What to do now") + "</b><ul>" + ADVICE[lang][r.verdict].map((a) => "<li>" + esc(a) + "</li>").join("") + "</ul></div>";
    h += '<div class="meter" style="color:' + { safe: "#15803d", suspicious: "#d97706", dangerous: "#b91c1c" }[r.verdict] + '"><i style="width:' + Math.max(3, r.score) + '%"></i></div><div class="risk">' + L[lang].risk + ": " + r.score + "/100</div>";
    h += '<div class="card" style="margin-top:16px"><b>' + L[lang].anat + "</b>" + anatomy(r) + '<div class="note">' + L[lang].checked + "</div></div>";
    if (pending) h += '<div class="pending"><div class="spin"></div>' + L[lang].pending + "</div>";
    else if (r.onlineFailed) h += '<div class="note">' + L[lang].offlineNote + "</div>";
    else if (r.meta && !r.meta.isIP && /^https?:/.test(r.meta.href) && !r.deepDone) h += '<div class="card deepbox"><button type="button" id="deep">' + DEEP[lang].btn + '</button><div class="note">' + DEEP[lang].note + '</div><div id="deepout"></div></div>';
    h += sect("danger", "⛔ " + L[lang].bad) + sect("warn", "⚠️ " + L[lang].warn) + sect("good", "✅ " + L[lang].good) + sect("info", "ℹ️ " + L[lang].info);
    h += '<div class="note">' + L[lang].caveat + "</div>";
    h += '<div class="actions"><button type="button" id="cp">' + L[lang].copy + '</button><button type="button" id="sh">' + L[lang].share + "</button>" +
      (host ? "<span class=note style='align-self:center'>" + L[lang].more + "</span>" +
        '<a target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/gui/search/' + q + '">VirusTotal</a>' +
        '<a target="_blank" rel="noopener noreferrer" href="https://transparencyreport.google.com/safe-browsing/search?url=' + q + '">Google Safe Browsing</a>' +
        '<a target="_blank" rel="noopener noreferrer" href="https://urlscan.io/search/#' + encodeURIComponent("page.domain:" + host) + '">urlscan.io</a>' : "") + "</div>";
    out.innerHTML = h;
    const cp = $("#cp"), sh = $("#sh");
    if (cp) cp.onclick = () => { const lines = [r.input, v[0] + " (" + r.score + "/100)"].concat(r.findings.filter((f) => f.sev !== "info").map((f) => "- " + f[lang][0])); copyText(lines.join("\n"), cp); };
    const db = $("#deep");
    if (db) db.onclick = async () => {
      db.disabled = true; $("#deepout").innerHTML = '<div class="pending"><div class="spin"></div>' + DEEP[lang].running + "</div>";
      const d = await PhishCheck.deepFetch(r.meta.href);
      if (!d) { $("#deepout").innerHTML = '<div class="note">' + DEEP[lang].fail + "</div>"; return; }
      PhishCheck.analyzePage(r, d); r.deepDone = true; last = r;
      render(r, false);
    };
    if (sh) sh.onclick = () => copyText(location.origin + location.pathname + "?u=" + encodeURIComponent(r.input), sh);
  }
  function copyText(t, btn) { const done = () => { const o = btn.textContent; btn.textContent = L[lang].copied; setTimeout(() => (btn.textContent = o), 1500); }; if (navigator.clipboard) navigator.clipboard.writeText(t).then(done, done); else done(); }

  async function run(text) {
    const my = ++token;
    const r = PhishCheck.analyze(text);
    last = r; $("#go").disabled = true;
    if (r.error) { render(r); $("#go").disabled = false; return; }
    render(r, true);
    out_scroll();
    try { await PhishCheck.online(r, "./"); } catch (e) { r.onlineFailed = true; }
    if (r.findings.some((f) => ["dnsfail", "blfail"].includes(f.id)) && r.findings.filter((f) => ["dnsfail", "blfail"].includes(f.id)).length === 2) r.onlineFailed = true;
    if (my === token) { last = r; render(r, false); $("#go").disabled = false; }
  }
  function out_scroll() { const o = $("#out"); if (o.getBoundingClientRect().top > window.innerHeight * 0.6) o.scrollIntoView({ behavior: "smooth", block: "start" }); }

  $("#form").addEventListener("submit", (e) => { e.preventDefault(); run($("#url").value); });
  document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => { $("#url").value = c.dataset.s; run(c.dataset.s); }));
  $("#lang").addEventListener("click", () => { lang = lang === "ar" ? "en" : "ar"; localStorage.setItem("pld-lang", lang); applyLang(); });
  applyLang();
  const qs = new URLSearchParams(location.search).get("u");
  if (qs) { $("#url").value = qs; run(qs); }
})();
