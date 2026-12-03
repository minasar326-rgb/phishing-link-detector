/* Phishing Link Detector - detection engine. Pure functions, runs in browser and Node. */
(function (root) {
  "use strict";

  // ---------- data ----------
  const BRANDS = {
    paypal: ["paypal.com", "paypal.me"], google: ["google.com", "google.com.eg", "goo.gl", "gstatic.com", "googleapis.com", "youtube.com", "gmail.com"],
    facebook: ["facebook.com", "fb.com", "fb.me", "messenger.com"], instagram: ["instagram.com"], whatsapp: ["whatsapp.com", "wa.me"],
    microsoft: ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "office365.com", "xbox.com", "bing.com"],
    apple: ["apple.com", "icloud.com"], amazon: ["amazon.com", "amazon.eg", "amazon.co.uk", "amazonaws.com", "amzn.to"],
    netflix: ["netflix.com"], binance: ["binance.com"], coinbase: ["coinbase.com"], linkedin: ["linkedin.com", "lnkd.in"],
    twitter: ["twitter.com", "x.com", "t.co"], github: ["github.com", "github.io", "githubusercontent.com"], dropbox: ["dropbox.com"],
    ebay: ["ebay.com"], telegram: ["telegram.org", "t.me"], tiktok: ["tiktok.com"], youtube: ["youtube.com", "youtu.be"],
    steam: ["steampowered.com", "steamcommunity.com"], discord: ["discord.com", "discord.gg", "discordapp.com", "discordapp.net"], roblox: ["roblox.com"],
    spotify: ["spotify.com"], adobe: ["adobe.com"], dhl: ["dhl.com"], fedex: ["fedex.com"], aliexpress: ["aliexpress.com"],
    vodafone: ["vodafone.com", "vodafone.com.eg"], etisalat: ["etisalat.com", "etisalat.eg"], fawry: ["fawry.com"], instapay: ["instapay.eg"],
    banquemisr: ["banquemisr.com"], cibeg: ["cibeg.com"], nbe: ["nbe.com.eg"], paymob: ["paymob.com"], chase: ["chase.com"],
    wellsfargo: ["wellsfargo.com"], bankofamerica: ["bankofamerica.com"], citibank: ["citi.com", "citibank.com"], mastercard: ["mastercard.com"],
    visa: ["visa.com"], zoom: ["zoom.us"], snapchat: ["snapchat.com"], uber: ["uber.com"], booking: ["booking.com"], temu: ["temu.com"], openai: ["openai.com", "chatgpt.com"], orange: ["orange.com", "orange.eg"], we: ["we.eg", "tedata.net"],
    shein: ["shein.com"], jumia: ["jumia.com.eg"], noon: ["noon.com"], sony: ["playstation.com"], epicgames: ["epicgames.com"], freefire: ["ff.garena.com", "garena.com"]
  };
  const POPULAR = new Set([].concat(...Object.values(BRANDS)).concat([
    "wikipedia.org", "mozilla.org", "cloudflare.com", "stackoverflow.com", "reddit.com", "yahoo.com", "bbc.com", "cnn.com", "nytimes.com",
    "udemy.com", "coursera.org", "w3schools.com", "npmjs.com", "python.org", "kali.org", "upwork.com", "fiverr.com", "mostaql.com", "khamsat.com",
    "wordpress.com", "medium.com", "canva.com", "figma.com", "notion.so", "slack.com", "gov.eg", "edu.eg", "yahoo.com", "twitch.tv", "pinterest.com"
  ]));
  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "lnkd.in", "t.ly", "bitly.com", "soo.gd", "v.gd", "clck.ru", "qr.ae", "shorte.st", "adf.ly", "bl.ink", "gg.gg", "l.ead.me"]);
  const BAD_TLDS = new Set(["zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "country", "work", "support", "loan", "icu", "cyou", "buzz", "rest", "monster", "sbs", "cfd", "link", "gdn", "men", "bid", "stream", "download", "review", "accountant", "cam", "vip", "fit", "surf", "quest", "lol"]);
  const FREE_HOSTS = ["weebly.com", "wixsite.com", "blogspot.com", "pages.dev", "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "glitch.me", "herokuapp.com", "000webhostapp.com", "duckdns.org", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev", "sites.google.com", "forms.gle", "github.io", "gitbook.io", "webflow.io", "carrd.co", "repl.co", "replit.app", "onrender.com", "surge.sh", "godaddysites.com", "myshopify.com", "wordpress.com", "yolasite.com", "infinityfreeapp.com", "rf.gd", "epizy.com", "byethost.com", "cloudfront.net", "r2.dev", "s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net"];
  const TWO_LEVEL = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.eg", "gov.eg", "edu.eg", "org.eg", "net.eg", "sch.eg", "eun.eg", "com.au", "net.au", "org.au", "co.in", "co.jp", "com.br", "com.sa", "gov.sa", "edu.sa", "com.tr", "co.za", "com.mx", "com.ng", "co.ke", "com.ae", "co.il", "com.pk", "com.sg", "com.hk", "com.cn", "com.tw", "co.nz", "com.ar", "com.co", "com.ua", "com.ph", "com.my", "com.vn"]);
  const KEYWORDS = ["login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "security", "account", "update", "confirm", "password", "passwd", "wallet", "bank", "banking", "billing", "payment", "invoice", "suspend", "suspended", "unlock", "recover", "recovery", "support", "helpdesk", "authenticate", "validate", "alert", "limited", "refund", "reward", "prize", "gift", "bonus", "claim", "free", "winner", "otp", "webscr", "cmd=_", "ebayisapi", "signon"];
  const BAD_EXT = [".exe", ".scr", ".bat", ".cmd", ".msi", ".apk", ".jar", ".vbs", ".js", ".ps1", ".lnk", ".iso", ".img", ".dmg", ".hta", ".docm", ".xlsm", ".pif"];
  const ARCHIVE_EXT = [".zip", ".rar", ".7z"];
  const CONFUSABLES = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ο": "o", "ν": "v", "ι": "i", "α": "a", "ρ": "p", "τ": "t", "κ": "k", "υ": "u", "ɑ": "a", "ӏ": "l", "ǀ": "l", "ⅼ": "l", "０": "0", "１": "1" };

  // ---------- helpers ----------
  function punyDecode(input) {
    // RFC 3492
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    let n = 128, i = 0, bias = 72, out = [];
    let basic = input.lastIndexOf("-");
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) out.push(input.charCodeAt(j));
    const adapt = (delta, num, first) => { let k = 0; delta = first ? Math.floor(delta / damp) : delta >> 1; delta += Math.floor(delta / num); for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin)); return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew)); };
    for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
      const oldi = i;
      for (let w = 1, k = base; ; k += base) {
        if (idx >= input.length) throw new Error("bad punycode");
        const c = input.charCodeAt(idx++);
        const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
        if (digit >= base) throw new Error("bad punycode");
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const len = out.length + 1;
      bias = adapt(i - oldi, len, oldi === 0);
      n += Math.floor(i / len);
      i %= len;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }
  function toUnicodeHost(host) {
    return host.split(".").map(l => { if (l.startsWith("xn--")) { try { return punyDecode(l.slice(4)); } catch (e) { return l; } } return l; }).join(".");
  }
  function lev(a, b) {
    const m = a.length, n = b.length; if (!m) return n; if (!n) return m;
    let prev = Array.from({ length: n + 1 }, (_, i) => i);
    for (let i = 1; i <= m; i++) { const cur = [i]; for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); prev = cur; }
    return prev[n];
  }
  function skeleton(s) { // undo look-alike tricks
    let o = ""; for (const ch of s) o += CONFUSABLES[ch] || ch;
    return o.replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/\$/g, "s").replace(/@/g, "a").replace(/4/g, "a").replace(/7/g, "t");
  }
  function registrable(host) {
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const last2 = parts.slice(-2).join(".");
    if (TWO_LEVEL.has(last2)) return parts.slice(-3).join(".");
    return last2;
  }
  function isLegitFor(brand, reg) { return BRANDS[brand].some(d => reg === d); }
  function hostEndsWith(host, d) { return host === d || host.endsWith("." + d); }
  function scriptsOf(label) {
    const s = new Set();
    for (const ch of label) {
      if (/\p{Script=Latin}/u.test(ch)) s.add("Latin");
      else if (/\p{Script=Cyrillic}/u.test(ch)) s.add("Cyrillic");
      else if (/\p{Script=Greek}/u.test(ch)) s.add("Greek");
      else if (/\p{Script=Arabic}/u.test(ch)) s.add("Arabic");
      else if (/\p{Script=Han}|\p{Script=Hiragana}|\p{Script=Katakana}|\p{Script=Hangul}|\p{Script=Armenian}|\p{Script=Hebrew}|\p{Script=Thai}|\p{Script=Devanagari}/u.test(ch)) s.add("Other");
    }
    return s;
  }
  function parseIPv4Loose(h) { // decimal, hex, octal, dotted
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return "dotted";
    if (/^0x[0-9a-f]+$/i.test(h)) return "hex";
    if (/^\d{8,10}$/.test(h)) return "decimal";
    if (/^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){1,3}$/i.test(h) && /0x|\.0\d/i.test(h)) return "mixed";
    return null;
  }

  // ---------- main analysis (offline, instant) ----------
  function analyze(raw) {
    const F = []; // findings
    const add = (id, sev, pts, ar, en) => F.push({ id, sev, pts, ar, en });
    let input = String(raw || "").trim().replace(/[\u200b-\u200f\u2060\ufeff]/g, (m) => { add("zw", "danger", 30, ["حروف خفية داخل الرابط", "فيه حروف مخفية (غير مرئية) جوه الرابط، وده أسلوب تمويه."], ["Hidden characters in the link", "The link contains invisible characters, a camouflage trick."]); return ""; });
    if (!input) return { error: "empty" };
    if (/\s/.test(input)) { add("space", "warn", 10, ["مسافات داخل الرابط", "الرابط فيه مسافات، وده مش شكل رابط عادي."], ["Spaces inside the link", "Normal links do not contain spaces."]); input = input.replace(/\s+/g, ""); }
    const schemeMatch = input.match(/^([a-z][a-z0-9+.-]*):/i);
    let hadScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input);
    let scheme = schemeMatch ? schemeMatch[1].toLowerCase() : "";
    if (scheme && !hadScheme && !/^[a-z0-9.-]+:\d+/i.test(input)) {
      if (["javascript", "data", "vbscript", "file", "blob"].includes(scheme)) {
        add("scheme", "danger", 90, ["نوع رابط خطير: " + scheme, "ده مش موقع، ده كود بيشتغل على جهازك. متفتحوش."], ["Dangerous link type: " + scheme, "This is not a website, it runs code on your device. Do not open it."]);
        return finish(input, null, F);
      }
      if (["mailto", "tel", "sms", "intent", "market"].includes(scheme)) { add("scheme2", "warn", 15, ["رابط بيفتح تطبيق (" + scheme + ")", "الرابط ده مش لموقع، بيفتح تطبيق على جهازك."], ["App link (" + scheme + ")", "This link opens an app, not a website."]); return finish(input, null, F); }
    }
    let toParse = hadScheme ? input : "http://" + input.replace(/^\/\//, "");
    let u;
    try { u = new URL(toParse); } catch (e) { return { error: "invalid" }; }
    if (!hadScheme) add("noscheme", "info", 0, ["الرابط من غير http/https", "حللنا الرابط على إنه http://. ده مش مشكلة لوحده."], ["No http/https given", "We analysed it as http://. Not a problem on its own."]);
    if (!["http:", "https:", "ftp:"].includes(u.protocol)) { add("scheme3", "warn", 20, ["بروتوكول غير معتاد: " + u.protocol, "الروابط العادية بتبدأ بـ http أو https."], ["Unusual protocol: " + u.protocol, "Normal links start with http or https."]); }
    const rawHostMatch = toParse.replace(/^[a-z]+:\/\//i, "").split(/[\/?#]/)[0];
    const rawHostNoUser = rawHostMatch.includes("@") ? rawHostMatch.slice(rawHostMatch.lastIndexOf("@") + 1) : rawHostMatch;
    const rawHost = rawHostNoUser.replace(/:\d*$/, "");
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    const uniHost = toUnicodeHost(host);
    const full = u.href;
    const lowerPathQ = decodeSafe(u.pathname + u.search + u.hash).toLowerCase();

    // protocol
    if (u.protocol === "https:") add("https", "good", -3, ["بيستخدم HTTPS", "الاتصال مشفّر. بس ده لا يعني إن الموقع آمن: المحتالين كمان بياخدوا HTTPS."], ["Uses HTTPS", "The connection is encrypted. That does not make the site safe: scammers get HTTPS too."]);
    else if (u.protocol === "http:") add("http", "warn", 12, ["من غير تشفير (HTTP)", "الموقع مش مشفّر. أي بيانات تكتبها (باسورد، بطاقة) ممكن تتسرق في الطريق."], ["No encryption (HTTP)", "Anything you type (password, card) can be intercepted on the way."]);

    // userinfo trick
    if (u.username || u.password || rawHostMatch.includes("@")) {
      const before = decodeSafe(u.username + (u.password ? ":" + u.password : ""));
      const looksLikeDomain = /[a-z0-9-]+\.[a-z]{2,}/i.test(before);
      add("userinfo", looksLikeDomain ? "danger" : "warn", looksLikeDomain ? 60 : 25,
        ["علامة @ في الرابط", "كل اللي قبل علامة @ بيتتجاهل. الموقع الحقيقي هو \"" + uniHost + "\" مش الاسم اللي ظاهر قبلها."],
        ["@ sign in the link", "Everything before @ is ignored. The real site is \"" + uniHost + "\", not the name shown before it."]);
    }

    // IP host
    const ipKind = host.startsWith("[") ? "v6" : parseIPv4Loose(rawHost.toLowerCase()) || (/^\d+\.\d+\.\d+\.\d+$/.test(host) ? "dotted" : null);
    const isIP = !!ipKind;
    if (isIP) {
      const priv = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host);
      add("ip", priv ? "warn" : "danger", priv ? 10 : (ipKind === "dotted" || ipKind === "v6" ? 35 : 50),
        ["الرابط بعنوان IP مش اسم موقع", ipKind === "dotted" || ipKind === "v6" ? "المواقع الحقيقية ليها اسم. العنوان الرقمي (" + host + ") شائع في مواقع التصيد." : "العنوان مكتوب بصيغة رقمية مموهة (" + ipKind + ") عشان يداري إنه IP."],
        ["Link uses an IP address, not a name", ipKind === "dotted" || ipKind === "v6" ? "Real brands use names. A bare address (" + host + ") is common in phishing." : "The address is written in an obfuscated numeric form (" + ipKind + ") to hide that it is an IP."]);
      if (priv) add("privip", "info", 0, ["عنوان شبكة داخلية", "ده عنوان محلي (جهاز على شبكتك)، مش موقع على الإنترنت."], ["Local network address", "This points to a device on a local network, not the public internet."]);
    }

    const labels = host.split(".");
    const reg = isIP ? host : registrable(host);
    const tld = labels[labels.length - 1];
    const sld = isIP ? "" : reg.split(".")[0];
    const subLabels = isIP ? [] : labels.slice(0, labels.length - reg.split(".").length);
    const popular = !isIP && POPULAR.has(reg) && !FREE_HOSTS.some(d => hostEndsWith(host, d)) && !hostEndsWith(host, "googleapis.com") && !hostEndsWith(host, "githubusercontent.com") && !hostEndsWith(host, "amazonaws.com");

    // IDN / homograph
    const isPuny = labels.some(l => l.startsWith("xn--"));
    let homographBrand = null;
    if (!isIP && (isPuny || /[^\x00-\x7f]/.test(rawHost))) {
      const uniLabels = uniHost.split(".");
      let mixed = false, confus = false;
      for (const l of uniLabels) {
        const sc = scriptsOf(l);
        if (sc.size > 1 && sc.has("Latin")) mixed = true;
        if (sc.has("Cyrillic") || sc.has("Greek")) confus = true;
      }
      const asciiSkel = skeleton(uniLabels.join("."));
      for (const b of Object.keys(BRANDS)) {
        const sk = skeleton(uniLabels.join("."));
        if (new RegExp("(^|[.-])" + b + "([.-]|$)").test(sk) && !isLegitFor(b, reg)) { homographBrand = b; break; }
      }
      if (homographBrand) {
        add("homograph", "danger", 80, ["حروف مزيفة بتقلّد " + homographBrand, "الاسم \"" + uniHost + "\" فيه حروف شكلها زي الإنجليزي بس من لغة تانية، عشان يبان زي " + homographBrand + ". ده تصيد شبه مؤكد."], ["Look-alike letters imitating " + homographBrand, "The name \"" + uniHost + "\" uses letters from another alphabet that look like English ones, to pass for " + homographBrand + ". Almost certainly phishing."]);
      } else if (mixed || confus) {
        add("mixedscript", "danger", mixed ? 55 : 40, ["حروف من أكتر من لغة في نفس الاسم", "الاسم \"" + uniHost + "\" فيه حروف شكلها زي الإنجليزي بس مش إنجليزي. أسلوب معروف لتقليد المواقع (Homograph)."], ["Mixed alphabets in the name", "\"" + uniHost + "\" contains letters that look Latin but are not. A known look-alike trick (homograph attack)."]);
      } else {
        add("idn", "warn", 12, ["اسم دومين بحروف غير إنجليزية (IDN)", "الدومين مكتوب بـ Punycode (" + host + "). ممكن يكون عادي، بس اتأكد إنه الاسم اللي تعرفه."], ["Internationalized domain name (IDN)", "Stored as punycode (" + host + "). Can be legitimate, but check it is the name you expect."]);
      }
    }

    if (!isIP) {
      // brand impersonation
      const hostNoTld = labels.slice(0, -1).join(".");
      const skHost = skeleton(hostNoTld);
      const flaggedBrands = new Set();
      for (const b of Object.keys(BRANDS)) {
        if (isLegitFor(b, reg) || homographBrand === b) continue;
        const re = new RegExp("(^|[.-])" + b + "([.-]|$)");
        const inSub = subLabels.some(l => b.length >= 4 ? l.includes(b) : (l === b || l.split("-").includes(b)));
        if (inSub && !flaggedBrands.has(b)) {
          flaggedBrands.add(b);
          add("brandsub", "danger", 55, ["اسم " + b + " في الدومين الفرعي بس", "الدومين الحقيقي هو \"" + reg + "\" وكلمة " + b + " مجرد اسم فرعي قبله. ده أشهر أسلوب تصيد."], ["\"" + b + "\" appears only as a subdomain", "The real domain is \"" + reg + "\"; \"" + b + "\" is just a prefix. The most common phishing trick."]);
        } else if (sld.includes(b) && sld !== b && !flaggedBrands.has(b) && (b.length >= 6 || sld.split("-").includes(b))) {
          const tokenEq = sld.split("-").includes(b);
          const near = lev(sld, b) <= 2;
          const pts = near ? 65 : tokenEq ? 52 : (sld.startsWith(b) || sld.endsWith(b)) ? 42 : 28;
          flaggedBrands.add(b);
          add("brandin", pts >= 40 ? "danger" : "warn", pts, ["دومين بيحط اسم " + b + " جواه", "\"" + reg + "\" مش موقع " + b + " الرسمي (الرسمي: " + BRANDS[b][0] + ")." + (near ? " والاسم قريب جداً من الاسم الأصلي بغلطة صغيرة." : " كلمة الشركة جوه اسم مختلف تبقى خدعة.")], ["Domain embeds the name " + b, "\"" + reg + "\" is not the official " + b + " site (official: " + BRANDS[b][0] + ")." + (near ? " The name is only a tiny typo away from the real one." : " Wrapping a brand name in another name is a trick.")]);
        } else if (!flaggedBrands.has(b) && re.test(skHost) && skeleton(sld) !== sld && sld !== b) {
          flaggedBrands.add(b);
          add("leet", "danger", 55, ["تمويه بالأرقام والرموز لتقليد " + b, "\"" + sld + "\" شكله زي " + b + " لما الأرقام والرموز تتبدل بحروف (مثلاً 0 بدل o). ده تقليد."], ["Number/symbol camouflage imitating " + b, "\"" + sld + "\" reads like " + b + " when digits and symbols are swapped for letters (e.g. 0 for o). A fake."]);
        }
      }
      // typosquat
      if (flaggedBrands.size === 0 && !popular) {
        const cand = [sld].concat(sld.split("-"));
        let best = null;
        for (const b of Object.keys(BRANDS)) {
          if (b.length < 5) continue;
          for (const c of cand) {
            if (c.length < 4) continue;
            const d = Math.min(lev(c, b), lev(skeleton(c), b));
            const lim = b.length >= 8 ? 2 : 1;
            if (d > 0 && d <= lim && c !== b && !isLegitFor(b, reg)) { if (!best || d < best.d) best = { b, d, c }; }
          }
        }
        if (best) add("typo", "danger", 50, ["الاسم قريب جداً من " + best.b + " (غلطة إملائية متعمدة؟)", "\"" + best.c + "\" يختلف عن \"" + best.b + "\" بحرف أو حرفين بس. المحتالين بيسجلوا أسماء كده (Typosquatting)."], ["Name is almost \"" + best.b + "\" (deliberate typo?)", "\"" + best.c + "\" differs from \"" + best.b + "\" by only one or two characters. Scammers register names like this (typosquatting)."]);
      }
      // popular / legit
      if (popular && !F.some(f => f.sev === "danger")) add("popular", "good", -25, ["دومين معروف وموثوق", "\"" + reg + "\" من المواقع المعروفة. (بس لازم الصفحة نفسها تكون الصح، مش بس الدومين.)"], ["Well-known domain", "\"" + reg + "\" is a well-known site. (The specific page still matters, not just the domain.)"]);

      if (!popular && /(^|\.)(gov|edu|mil)(\.[a-z]{2})?$/.test(host) && !F.some(f => f.sev === "danger")) add("official", "good", -12, ["امتداد حكومي أو تعليمي", "الامتدادات gov وedu بتتسجل بشروط ورقابة، فاحتمال التصيد أقل."], ["Government or education suffix", "gov and edu suffixes are restricted, so phishing is less likely."]);
      // TLD
      if (BAD_TLDS.has(tld)) add("tld", "warn", tld === "zip" || tld === "mov" ? 25 : 14, ["امتداد دومين شائع في الاحتيال (." + tld + ")", "الامتداد ." + tld + " رخيص أو مجاني ومستخدم كتير في مواقع الاحتيال. مش دليل لوحده."], ["Domain ending often abused (." + tld + ")", "." + tld + " is cheap or free and heavily used by scammers. Not proof alone."]);
      // free hosting
      const fh = FREE_HOSTS.find(d => hostEndsWith(host, d));
      if (fh) add("freehost", "warn", 10, ["مستضاف على منصة مجانية (" + fh + ")", "أي حد يقدر يعمل صفحة على المنصة دي. الشركات الكبيرة مش بتستخدمها لصفحات الدخول."], ["Hosted on a free platform (" + fh + ")", "Anyone can publish a page there. Big companies do not use it for login pages."]);
      // shortener
      if (SHORTENERS.has(reg) || SHORTENERS.has(host)) add("short", "warn", 22, ["رابط مختصر (" + reg + ")", "الاختصار بيخبي الوجهة الحقيقية. افتحه بحذر أو شوف وجهته الأول بخدمة فك الاختصار."], ["Shortened link (" + reg + ")", "Shortening hides the real destination. Expand it first before opening."]);
      // subdomain depth
      if (subLabels.length >= 4) add("deep", "warn", 18, ["دومينات فرعية كتير (" + subLabels.length + ")", "الاسم الطويل المتشعب بيخبي الدومين الحقيقي في الآخر: \"" + reg + "\"."], ["Many subdomains (" + subLabels.length + ")", "A long chain hides the real domain at the end: \"" + reg + "\"."]);
      else if (subLabels.length === 3) add("deep", "warn", 8, ["دومينات فرعية كتير نسبياً", "الدومين الحقيقي هو \"" + reg + "\"."], ["Several subdomains", "The real domain is \"" + reg + "\"."]);
      // hyphens / digits
      const hy = (sld.match(/-/g) || []).length;
      if (hy >= 3) add("hyphens", "warn", 14, ["شرط كتير في اسم الدومين", "اسم فيه " + hy + " شرط (-) شكله مصطنع، والمواقع الحقيقية نادراً بتبقى كده."], ["Many hyphens in the name", hy + " hyphens look artificial; real brands rarely do this."]);
      else if (hy === 2) add("hyphens", "warn", 6, ["شرطتين في اسم الدومين", "مش دليل لوحده، بس بيتكرر في مواقع التصيد."], ["Two hyphens in the name", "Not proof alone, but common in phishing."]);
      const digits = (sld.match(/\d/g) || []).length;
      if (digits >= 4 && digits / sld.length > 0.3) add("digits", "warn", 8, ["أرقام كتير في اسم الدومين", "اسم الدومين فيه أرقام كتير، وده شائع في الدومينات المولّدة تلقائي."], ["Many digits in the name", "Common in auto-generated domains."]);
      // random / auto-generated (DGA-style) labels: subdomains AND the domain name itself
      const cand = [];
      for (const l of subLabels) cand.push(l);
      if (!popular) cand.push(sld);
      const flagged = [];
      for (const l of cand) { const g = gibberishScore(l); if (g.level) flagged.push({ l, level: g.level }); }
      const strongs = flagged.filter(f => f.level === 2);
      if (strongs.length) {
        const names = flagged.map(f => f.l).slice(0, 3).join("\", \"");
        const pts = Math.min(22 + 3 * (flagged.length - 1), 30);
        add("randlabel", "warn", pts, ["اسم عشوائي بلا معنى في الرابط (\"" + names + "\")", "الجزء ده حروف عشوائية مش كلمة مفهومة، زي الأسماء اللي بتتولّد آلياً (DGA). المواقع الحقيقية بتستخدم أسماء مقروءة زي mail أو docs. وحتى لو الدومين الأساسي قديم أو معروف، الدومين الفرعي ممكن يكون مخترق أو متسجّل للتصيد."], ["Random, meaningless name in the link (\"" + names + "\")", "This part is a jumble of letters like auto-generated (DGA) names. Real services use readable names like mail or docs. Even when the parent domain is old or well-known, a subdomain can be compromised or registered for phishing."]);
        F[F.length - 1].strong = true;
      } else if (flagged.length) {
        const names = flagged.map(f => f.l).slice(0, 3).join("\", \"");
        add("randlabel", "warn", 10, ["اسم شكله عشوائي (\"" + names + "\")", "حروف متتالية بلا معنى واضح، وده بيتكرر في الدومينات المولّدة آلياً. مش دليل لوحده."], ["Name looks random (\"" + names + "\")", "A letter string with no clear meaning, common in auto-generated names. Not proof alone."]);
      }
      // long host
      if (host.length > 45) add("longhost", "warn", 8, ["اسم دومين طويل جداً", "طوله " + host.length + " حرف."], ["Very long domain name", host.length + " characters."]);
    }

    // port
    if (u.port && !["80", "443"].includes(u.port)) add("port", "warn", 12, ["منفذ غير معتاد (" + u.port + ")", "المواقع العادية بتشتغل على المنفذ الافتراضي. المنفذ ده شائع في الخوادم المؤقتة."], ["Unusual port (" + u.port + ")", "Normal sites use default ports. This is common on throwaway servers."]);

    // underscore in hostname (invalid in DNS, appears in sloppy phishing kits)
    if (!isIP && host.includes("_")) add("underscore", "warn", 8, ["شرطة سفلية (_) في اسم الموقع", "الأسماء الرسمية ماينفعش فيها _. وجودها غالباً إعداد ركيك أو دومين مشبوه."], ["Underscore in the site name", "Real domain names cannot contain _. It usually means a sloppy or suspicious setup."]);
    // big encoded blob buried in the query
    const blob = u.search.slice(1).split("&").map(p => p.split("=")[1] || "").find(v => v.length >= 120 && /^[A-Za-z0-9+/_=-]+$/.test(v));
    if (blob) add("blob", "warn", 10, ["بيانات مموّهة مدفونة جوه الرابط", "فيه كتلة مشفّرة طويلة (" + blob.length + " حرف) في الرابط. الروابط العادية مش بتشيل بيانات بالشكل ده."], ["Hidden encoded data inside the link", "A long encoded block (" + blob.length + " chars) sits in the link. Normal links do not carry data like this."]);

    // keywords
    const kwHost = isIP ? [] : KEYWORDS.filter(k => host.includes(k.replace(/=.*$/, "")) && !k.includes("="));
    const kwPath = KEYWORDS.filter(k => lowerPathQ.includes(k));
    const kwAll = Array.from(new Set(kwHost.concat(kwPath)));
    if (kwHost.length) add("kwhost", "warn", Math.min(8 + 4 * kwHost.length, 22), ["كلمات تصيد في اسم الموقع: " + kwHost.slice(0, 4).join("، "), "أسماء المواقع الحقيقية نادراً فيها كلمات زي دي. المحتال بيحطها عشان يطمنك."], ["Phishing words in the site name: " + kwHost.slice(0, 4).join(", "), "Real sites rarely put words like these in their name. Scammers add them to look official."]);
    else if (kwPath.length >= 2) add("kwpath", "warn", 8, ["كلمات حساسة في مسار الرابط: " + kwPath.slice(0, 4).join("، "), "مش مشكلة لوحدها (المواقع الحقيقية بيبقى عندها /login)، بس انتبه لو الدومين غريب."], ["Sensitive words in the path: " + kwPath.slice(0, 4).join(", "), "Not a problem alone (real sites have /login), but be careful if the domain is odd."]);

    // other brand names in path on non-brand domain
    if (!isIP && !popular) {
      for (const b of Object.keys(BRANDS)) {
        if (!isLegitFor(b, reg) && new RegExp("(^|[/=._-])" + b + "([/=._-]|$)").test(lowerPathQ) && !F.some(f => /^brand|leet|homograph|typo/.test(f.id))) { add("brandpath", "warn", 22, ["اسم " + b + " في مسار الرابط على دومين مش بتاعه", "الدومين \"" + reg + "\" مش تابع لـ " + b + "، ووجود الاسم في المسار طريقة لإيهامك."], ["\"" + b + "\" in the path on a domain that is not theirs", "\"" + reg + "\" does not belong to " + b + "; putting the name in the path is a way to mislead you."]); break; }
      }
    }
    // fake domain in path
    const domainInPath = lowerPathQ.match(/(?:^|[\/=?&])((?:[a-z0-9-]+\.)+(?:com|net|org|co|io|eg|info|biz|gov|edu))(?:[\/?&]|$)/);
    if (domainInPath && domainInPath[1] !== host && !hostEndsWith(host, domainInPath[1])) add("domaininpath", "warn", 14, ["اسم موقع تاني مكتوب جوه الرابط (" + domainInPath[1] + ")", "ده أسلوب لإيهامك إنك في الموقع ده، بينما الحقيقة إنت على \"" + host + "\"."], ["Another site's name written inside the link (" + domainInPath[1] + ")", "A trick to make you think you are on that site; you are on \"" + host + "\"."]);

    // redirect params
    if (/[?&](url|redirect|redirect_uri|redirect_url|next|return|returnurl|goto|dest|destination|target|link|continue|r|u)=https?(%3a|:)/i.test(u.search)) add("redirect", "warn", 18, ["الرابط بيحوّلك لرابط تاني", "فيه عنوان تاني جوه الرابط. ممكن يكون إعادة توجيه خبيثة (Open redirect)."], ["Link forwards you to another link", "Another address is embedded in the link. May be a malicious open redirect."]);

    // encoding
    const pct = (u.pathname + u.search).match(/%[0-9a-f]{2}/gi) || [];
    if (pct.length >= 8) add("encoded", "warn", 10, ["ترميز كتير في الرابط", "رموز %XX كتير ممكن تكون بتخبي كلام حقيقي."], ["Heavy percent-encoding", "Many %XX codes may hide the real text."]);
    if (/\/\/.*\/\//.test(u.pathname) && /https?:\/\//i.test(u.pathname)) add("dblslash", "warn", 10, ["عنوان مدفون في المسار", "فيه http:// تاني جوه المسار."], ["Address buried in the path", "Another http:// appears inside the path."]);
    // length
    if (full.length > 150) add("long", "warn", 8, ["رابط طويل جداً (" + full.length + " حرف)", "الروابط الطويلة بتستخدم لإخفاء الجزء المهم."], ["Very long link (" + full.length + " chars)", "Long links are used to bury the important part."]);
    // dangerous files
    const pathLower = u.pathname.toLowerCase();
    if (BAD_EXT.some(e => pathLower.endsWith(e))) add("file", "danger", 40, ["الرابط بينزّل ملف تنفيذي (" + pathLower.slice(pathLower.lastIndexOf(".")) + ")", "ملفات زي دي ممكن تكون فيروس. متنزلش إلا من مصدر رسمي."], ["Link downloads a runnable file (" + pathLower.slice(pathLower.lastIndexOf(".")) + ")", "Files like this can be malware. Only download from official sources."]);
    else if (ARCHIVE_EXT.some(e => pathLower.endsWith(e))) add("archive", "warn", 12, ["الرابط بينزّل ملف مضغوط", "الملفات المضغوطة بتستخدم لإخفاء برامج ضارة."], ["Link downloads an archive", "Archives are often used to hide malware."]);
    // @ in path & such / credentials forms
    if (/(\.php|\.html?|\.asp|\.aspx)$/.test(pathLower) && kwAll.length && !popular) add("formpage", "info", 0, ["صفحة ملف (" + pathLower.split("/").pop() + ")", "مجرد ملاحظة: صفحات تسجيل الدخول المزيفة غالباً بتبقى ملفات بسيطة."], ["Plain file page (" + pathLower.split("/").pop() + ")", "Note only: fake login pages are often simple files."]);

    // combo escalation
    const warnCount = F.filter(f => f.sev === "warn").length;
    if (warnCount >= 3 && !popular) add("combo", "warn", 10, ["علامات مشبوهة كتير مع بعض", "كل علامة لوحدها ممكن تعدي، لكن اجتماعهم بيرفع الخطر."], ["Several warning signs together", "Each alone might pass, but together they raise the risk."]);

    return finish(input, { u, host, uniHost, reg, isIP, popular, hadScheme }, F);
  }
  function vowelRatio(s) { const l = s.replace(/[^a-z]/g, ""); if (!l.length) return 1; return (l.match(/[aeiou]/g) || []).length / l.length; }
  // ---------- gibberish / DGA-style label detection ----------
  const COMMON_SUBS = new Set(("www www1 www2 www3 mail mail1 mail2 email webmail smtp pop pop3 imap exchange owa autodiscover autoconfig ftp sftp ssh ns ns1 ns2 ns3 ns4 dns dns1 dns2 mx mx1 mx2 cdn cdn1 cdn2 static assets media img image images pics photos video videos audio api api1 api2 app apps web web1 web2 dev test test1 testing staging stage beta alpha demo sandbox qa prod admin admin1 portal login signin logon secure account accounts myaccount user users member members profile dashboard panel cp cpanel whm plesk remote access client clients support help helpdesk docs doc documents wiki kb faq blog blogs news press forum forums community shop store market cart checkout pay payment payments billing order orders track tracking status health monitor stats analytics data db database server server1 server2 host node node1 cloud vpn proxy gateway backup archive storage files upload uploads download downloads dl drive share search find translate maps weather calendar events live stream watch play games game music radio tv chat message sms notifications notify alerts push auth oauth sso identity ldap ntp time print scan fax voice phone mobile m wap en ar fr de es it pt ru zh ja ko eg us uk eu home main start site pages content cms wp wordpress joomla drupal crm erp hr finance sales marketing ads jobs careers about contact info legal privacy terms security trust safety abuse postmaster webmaster hostmaster noc ops devops sre infra tech services solutions products projects portfolio gallery lab labs research design studio agency digital git github gitlab registry packages npm docker kubernetes ci build deploy release update console manage control subscribe newsletter rss feed feeds xml json graphql websocket ws realtime meet zoom teams tickets booking reservations travel hotels flights edge cache lb balancer relay inbound outbound").split(" "));
  const COMMON_BIGRAMS = new Set(("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do bu ei ov by rm ep tt oc fa ef cu rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp up lu go ht ru ug ds lt pi rc eg au ck rl dy ks gu hr lv zz mm nn bb dd gg cc rr ub ud ak iz oz ky ny aw ew ix oi oy oa ue ui eu ae oe ya yo ye yu za ze zi zo zu ka ko ku ki je jo ju ja bi bo bu ba").split(" "));
  const BAD_ONSETS = new Set(("bq qb cq qc dq qd fq qf gq qg hq qh jq qj kq qk lq ql mq qm nq qn pq qp rq qr sq qs tq qt vq qv wq xq qx yq qy zq qz jx xj jg gj jv vj jb bj jc cj jd dj jf fj jh hj jk kj jl lj jm mj jn nj jp pj jr rj js sj jt tj jw wj jy yj jz zj zx xz vb bv vc cv vd dv vf fv vg gv vh hv vk kv vm mv vn nv vp pv vw wv vx xv vz zv kg gk zb bz zd dz zg gz zk kz zl lz zm mz zn nz zp pz zr rz zs sz zt tz zw wz zy yz xf fx xh hx xk kx xm mx xn nx xs sx xt tx xw wx xy yx").split(" "));
  const LONGWALKS = ["qwert", "werty", "ertyu", "rtyui", "tyuio", "yuiop", "asdfg", "sdfgh", "dfghj", "fghjk", "ghjkl", "zxcvb", "xcvbn", "poiuy", "oiuyt", "lkjhg", "mnbvc", "12345", "23456", "34567", "45678", "56789"];
  const SHORTWALKS = ["qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm", "zaq", "xsw", "cde", "vfr", "bgt", "nhy", "mju"];
  function gibberishScore(label) {
    if (!/^[a-z0-9-]+$/.test(label) || label.length < 5 || /^\d+$/.test(label) || COMMON_SUBS.has(label) || label.startsWith("xn--")) return { level: 0 };
    const letters = label.replace(/[^a-z]/g, "");
    if (letters.length < 4) return { level: 0 };
    let sig = 0;
    const v = (letters.match(/[aeiouy]/g) || []).length / letters.length;
    if (v < 0.15) sig += 3; else if (v < 0.28) sig += 1;
    let maxCl = 0, cur = 0;
    for (const ch of letters) { if ("aeiouy".includes(ch)) cur = 0; else { cur++; if (cur > maxCl) maxCl = cur; } }
    if (maxCl >= 6) sig += 3; else if (maxCl === 5) sig += 2; else if (maxCl === 4) sig += 1;
    let rare = 0, tot = 0;
    for (let i = 0; i < letters.length - 1; i++) { tot++; if (!COMMON_BIGRAMS.has(letters.slice(i, i + 2))) rare++; }
    const rf = tot ? rare / tot : 0;
    if (rf >= 0.7) sig += 3; else if (rf >= 0.5) sig += 2; else if (rf >= 0.35) sig += 1;
    if (BAD_ONSETS.has(letters.slice(0, 2))) sig += 3;
    const digitMix = /\d/.test(label) && /[a-z]/.test(label);
    if (digitMix) sig += 1;
    if (/(.)\1\1/.test(label)) sig += 1;
    if (LONGWALKS.some(w => label.includes(w))) sig += 5;
    else if (SHORTWALKS.some(w => label.includes(w))) sig += 2;
    const strongAt = digitMix ? 7 : 5, mildAt = digitMix ? 5 : 3;
    return { level: sig >= strongAt ? 2 : sig >= mildAt ? 1 : 0 };
  }
  function decodeSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

  function finish(input, meta, F) {
    const res = { input, meta: meta && { host: meta.host, uniHost: meta.uniHost, reg: meta.reg, isIP: meta.isIP, popular: meta.popular, href: meta.u.href, protocol: meta.u.protocol }, findings: F };
    res.score = 0; recompute(res);
    return res;
  }
  function recompute(res) {
    const hard = res.findings.some(f => ["homograph", "scheme", "blocklist"].includes(f.id));
    let s = res.findings.reduce((a, f) => a + f.pts, 0);
    s = Math.max(0, Math.min(100, s));
    if (hard) s = Math.max(s, 85);
    // a strong gibberish (DGA-style) label can never score "safe"
    if (res.findings.some(f => f.id === "randlabel" && f.strong)) s = Math.max(s, 25);
    res.score = s;
    const dangers = res.findings.filter(f => f.sev === "danger").length;
    const bigDanger = res.findings.some(f => f.sev === "danger" && f.pts >= 50);
    res.verdict = s >= 55 || dangers >= 2 || bigDanger ? "dangerous" : s >= 22 || dangers >= 1 ? "suspicious" : "safe";
    return res;
  }

  // ---------- online checks (optional, need internet) ----------
  function withTimeout(p, ms) { return Promise.race([p, new Promise((_, r) => setTimeout(() => r(new Error("timeout")), ms))]); }
  async function dnsCheck(host) {
    const out = {};
    try {
      const r = await withTimeout(fetch("https://dns.google/resolve?name=" + encodeURIComponent(host) + "&type=A", { headers: { accept: "application/dns-json" } }), 6000);
      const j = await r.json();
      out.status = j.Status; out.answers = (j.Answer || []).filter(a => a.type === 1).map(a => a.data);
      out.ok = true;
    } catch (e) { out.ok = false; }
    return out;
  }
  async function rdapCheck(reg) {
    try {
      const r = await withTimeout(fetch("https://rdap.org/domain/" + encodeURIComponent(reg), { headers: { accept: "application/rdap+json" } }), 8000);
      if (r.status === 404) return { ok: true, notfound: true };
      if (!r.ok) return { ok: false };
      const j = await r.json();
      const ev = (j.events || []).find(e => e.eventAction === "registration");
      const ex = (j.events || []).find(e => e.eventAction === "expiration");
      let registrar = null; try { const ent = (j.entities || []).find(e => (e.roles || []).includes("registrar")); const fn = ent && ent.vcardArray && ent.vcardArray[1].find(x => x[0] === "fn"); registrar = fn && fn[3]; } catch (e) { }
      return { ok: true, created: ev ? ev.eventDate : null, expires: ex ? ex.eventDate : null, registrar };
    } catch (e) { return { ok: false }; }
  }
  function fnv(str) { let h = 0x811c9dc5; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h >>> 0; }
  const SHARDS = 512, shardCache = {};
  async function loadShard(base, n) {
    if (!shardCache[n]) shardCache[n] = withTimeout(fetch(base + "db/s" + n + ".txt", { cache: "force-cache" }), 9000).then(r => { if (!r.ok) throw new Error("x"); return r.text(); }).then(t => { const m = new Map(); t.split("\n").forEach(l => { if (l) { const [h, src] = l.split("\t"); m.set(h, src || "p"); } }); return m; });
    return shardCache[n];
  }
  async function blocklistCheck(res, base) {
    const host = res.meta.host, reg = res.meta.reg;
    const cands = [host]; const parts = host.split("."); const regN = reg.split(".").length;
    for (let i = 1; i <= parts.length - regN; i++) cands.push(parts.slice(i).join("."));
    try {
      const hits = [];
      for (const c of cands) { const sh = await loadShard(base, fnv(c) % SHARDS); if (sh.has(c)) hits.push({ c, src: sh.get(c) }); }
      let meta = null; try { meta = await withTimeout(fetch(base + "db/meta.json", { cache: "no-cache" }).then(r => r.json()), 5000); } catch (e) { }
      return { ok: true, hits, meta };
    } catch (e) { return { ok: false }; }
  }
  async function online(res, base) {
    base = base || "./";
    if (!res.meta || res.meta.isIP) return res;
    const [dns, rd, bl] = await Promise.all([dnsCheck(res.meta.host), res.meta.popular ? Promise.resolve({ ok: false, skipped: true }) : rdapCheck(res.meta.reg), blocklistCheck(res, base)]);
    res.blocklist = bl;
    const add = (id, sev, pts, ar, en) => res.findings.push({ id, sev, pts, ar, en });
    if (bl.ok && bl.hits.length) {
      const exact = bl.hits[0].c === res.meta.host;
      const srcName = bl.hits.some(h => h.src === "o") ? "OpenPhish + Phishing.Database" : "Phishing.Database";
      add("blocklist", "danger", 95, ["الدومين ده موجود في قوائم التصيد المعروفة", "\"" + bl.hits[0].c + "\" مُبلَّغ عنه كموقع تصيد نشط في " + srcName + (exact ? "" : " (على مستوى الدومين الأساسي)") + ". متفتحوش ولا تدخل أي بيانات."], ["Listed in known phishing blocklists", "\"" + bl.hits[0].c + "\" is reported as an active phishing site in " + srcName + (exact ? "" : " (parent-domain listing)") + ". Do not open it or enter any data."]);
    } else if (bl.ok) add("blclean", "good", 0, ["مش موجود في قوائم التصيد المعروفة", "اتفحص ضد ~" + (bl.meta ? bl.meta.count.toLocaleString("en") : "مئات الآلاف من") + " دومين تصيد مُبلَّغ عنه (آخر تحديث: " + (bl.meta ? bl.meta.updated.slice(0, 10) : "؟") + "). ده بيقلل الخطر بس مش ضمان: المواقع الجديدة بتتأخر ساعات في الظهور."], ["Not in known phishing blocklists", "Checked against ~" + (bl.meta ? bl.meta.count.toLocaleString("en") : "hundreds of thousands of") + " reported phishing domains (updated " + (bl.meta ? bl.meta.updated.slice(0, 10) : "?") + "). Lowers risk but is no guarantee: brand-new sites take hours to be listed."]);
    else add("blfail", "info", 0, ["قوائم التصيد مش متاحة دلوقتي", "مقدرناش نحمّل قاعدة البيانات (النت؟). باقي الفحوصات اشتغلت."], ["Blocklists unavailable", "Could not load the database (network?). Other checks still ran."]);
    if (dns.ok) {
      if (dns.status === 3) add("nxdomain", "warn", 25, ["الدومين ده مش موجود على الإنترنت", "مفيش سجل DNS للاسم \"" + res.meta.host + "\". يا إما الرابط غلط أو الموقع اتشال (غالباً بعد ما اتبلّغ عنه)."], ["This domain does not exist", "No DNS record for \"" + res.meta.host + "\". Either the link is mistyped or the site was taken down (often after being reported)."]);
      else if (dns.status === 0 && dns.answers.length) add("dnsok", "info", 0, ["الدومين شغال (DNS)", "بيشاور على: " + dns.answers.slice(0, 3).join(", ")], ["Domain resolves (DNS)", "Points to: " + dns.answers.slice(0, 3).join(", ")]);
    } else add("dnsfail", "info", 0, ["فحص DNS مقدرش يتم", "مفيش اتصال أو الخدمة مش متاحة. باقي الفحوصات اشتغلت."], ["DNS check unavailable", "No connection or service blocked. Other checks still ran."]);
    if (rd.skipped) { /* popular */ }
    else if (rd.ok && rd.notfound) add("rdap404", "info", 0, ["مفيش بيانات تسجيل للدومين", "خدمة RDAP مالقتش سجل. بيحصل مع بعض الامتدادات."], ["No registration record", "RDAP found no record. Happens with some domain endings."]);
    else if (rd.ok && rd.created) {
      const days = Math.floor((Date.now() - new Date(rd.created).getTime()) / 86400000);
      const when = rd.created.slice(0, 10);
      res.age = { days, when, registrar: rd.registrar };
      if (days < 30) add("age", "danger", 40, ["الدومين جديد جداً (" + days + " يوم)", "اتسجل في " + when + ". مواقع التصيد غالباً بتعيش أيام أو أسابيع بعد التسجيل."], ["Brand-new domain (" + days + " days old)", "Registered on " + when + ". Phishing sites usually live days or weeks after registration."]);
      else if (days < 90) add("age", "warn", 22, ["الدومين حديث (" + days + " يوم)", "اتسجل في " + when + "."], ["Recent domain (" + days + " days old)", "Registered on " + when + "."]);
      else if (days < 365) add("age", "warn", 8, ["الدومين عمره أقل من سنة", "اتسجل في " + when + "."], ["Domain under one year old", "Registered on " + when + "."]);
      else add("age", "good", days > 1825 ? -10 : -5, ["الدومين قديم (" + Math.floor(days / 365) + " سنة)", "اتسجل في " + when + ". الدومينات القديمة أقل احتمال تكون تصيد، بس مش ضمان."], ["Established domain (" + Math.floor(days / 365) + " years)", "Registered " + when + ". Older domains are less likely phishing, but it is no guarantee."]);
    } else add("rdapfail", "info", 0, ["عمر الدومين مقدرناش نجيبه", "خدمة بيانات التسجيل (RDAP) مردتش. ممكن تشوفه بنفسك من WHOIS."], ["Domain age not available", "The registration data service (RDAP) did not answer. You can check WHOIS yourself."]);
    recompute(res);
    return res;
  }

  // ---------- deep fetch (opt-in only; goes through a public CORS proxy) ----------
  const PROXIES = [
    { name: "allorigins", make: (u) => "https://api.allorigins.win/get?url=" + encodeURIComponent(u), parse: async (r) => { const j = await r.json(); return { finalUrl: j.status && j.status.url, html: j.contents || "", code: j.status && j.status.response_code }; } }
  ];
  async function deepFetch(href) {
    for (const px of PROXIES) {
      try {
        const r = await withTimeout(fetch(px.make(href)), 25000);
        if (!r.ok) continue;
        const d = await px.parse(r);
        if (d && d.html && d.html.length > 50) { d.proxy = px.name; return d; }
      } catch (e) { }
    }
    return null;
  }
  function analyzePage(res, d) {
    const add = (id, sev, pts, ar, en) => res.findings.push({ id, sev, pts, ar, en });
    const html = String(d.html || "");
    const low = html.toLowerCase();
    let pageHost = res.meta.host;
    try { if (d.finalUrl) pageHost = new URL(d.finalUrl).hostname.toLowerCase(); } catch (e) { }
    // redirect to a different site
    if (d.finalUrl) {
      try {
        const fu = new URL(d.finalUrl);
        if (fu.hostname.toLowerCase() !== res.meta.host) {
          add("redirected", "warn", 18, ["الرابط بيحوّل لموقع تاني", "الرابط بيوصل في الآخر لـ \"" + fu.hostname + "\" مش \"" + res.meta.host + "\". التحويلات بتتستخدم لتشتيت الانتباه عن الوجهة الحقيقية."], ["Link redirects to a different site", "It finally lands on \"" + fu.hostname + "\", not \"" + res.meta.host + "\". Redirects hide the real destination."]);
          const sub = analyze(d.finalUrl);
          for (const f of sub.findings) if (f.pts >= 10 && !res.findings.some(g => g.id === f.id)) res.findings.push({ id: f.id + "2", sev: f.sev, pts: Math.round(f.pts * 0.7), ar: [f.ar[0] + " (في وجهة التحويل)", f.ar[1]], en: [f.en[0] + " (in redirect target)", f.en[1]] });
        } else add("noredirect", "info", 0, ["مفيش تحويل لموقع تاني", "الرابط بيفتح نفس الدومين."], ["No redirect to another site", "The link stays on the same domain."]);
      } catch (e) { }
    }
    if (d.code && d.code >= 400) add("httperr", "warn", 8, ["الصفحة ردت بخطأ (" + d.code + ")", "الصفحة مش شغالة دلوقتي. مواقع التصيد بتموت بسرعة بعد ما تتبلّغ."], ["Page returned an error (" + d.code + ")", "The page is not responding properly. Phishing pages die fast once reported."]);
    // password field: the smoking gun on a suspicious domain
    const hasPw = /<input[^>]*type\s*=\s*["']?password/i.test(html);
    if (hasPw) add("pwfield", "danger", 30, ["الصفحة بتطلب كلمة سر", "الصفحة الفعلية فيها خانة باسورد. على دومين مشبوه ده أقوى دليل تصيد: باسوردك مايتكتبش إلا في الموقع الرسمي."], ["The page asks for a password", "The fetched page contains a password field. On a suspicious domain this is the strongest phishing sign: only enter your password on the official site."]);
    // forms posting elsewhere
    const actionRe = /<form[^>]*action\s*=\s*["'](https?:\/\/[^"']+)/gi;
    let m, extAction = null;
    while ((m = actionRe.exec(html))) { try { const h = new URL(m[1]).hostname.toLowerCase(); if (h !== pageHost) { extAction = h; break; } } catch (e) { } }
    if (extAction) add("formext", "warn", 15, ["الفورم بيبعت بياناتك لموقع تاني", "النموذج في الصفحة بيرسل المدخلات لـ \"" + extAction + "\" مش للموقع نفسه."], ["The form sends your data to another site", "The page's form posts to \"" + extAction + "\", not the site itself."]);
    // iframes (hidden ones are a cloaking trick)
    const iframes = (low.match(/<iframe/g) || []).length;
    if (iframes) {
      const hidden = /display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0|height\s*=\s*["']?0/.test(low);
      if (hidden) add("iframe", "warn", 10, ["الصفحة فيها إطار مخفي (iframe)", "فيه إطار مخفي بيحمّل محتوى تاني. أسلوب مستخدم في التمويه والاختراق."], ["Page embeds a hidden iframe", "A hidden frame loads other content. Used for cloaking and drive-by tricks."]);
      else add("iframe", "info", 0, ["الصفحة بتضمّن صفحة تانية جواها (iframe)", "وجود iframe مش مشكلة لوحده، بس بيتستخدم أحياناً في التمويه."], ["Page embeds another page (iframe)", "An iframe alone is not a problem, but it is sometimes used for cloaking."]);
    }
    // obfuscated scripts
    if (/eval\s*\(|atob\s*\(|fromCharCode|(\\x[0-9a-f]{2}){4,}/i.test(html)) add("obfus", "warn", 12, ["كود مموّه في الصفحة", "الصفحة فيها جافاسكريبت مشفّر أو متخبي (eval/atob/ترميز hex). المواقع المحترمة مش بتخبي كودها."], ["Obfuscated code in the page", "The page hides JavaScript (eval/atob/hex encoding). Respectable sites do not hide their code."]);
    // title brand mismatch
    const tMatch = low.match(/<title[^>]*>([^<]{0,120})<\/title>/);
    if (tMatch) {
      const title = tMatch[1];
      for (const b of Object.keys(BRANDS)) {
        if (new RegExp("(^|[^a-z])" + b + "([^a-z]|$)").test(title) && !BRANDS[b].some(dom => pageHost === dom || pageHost.endsWith("." + dom))) {
          add("titlebrand", "warn", 16, ["عنوان الصفحة بيذكر " + b + " والموقع مش بتاعهم", "عنوان الصفحة فيه اسم " + b + " بينما الدومين \"" + pageHost + "\" لا يخصهم. تقليد محتوى."], ["Page title mentions " + b + " but the site is not theirs", "The page title name-drops " + b + " while the domain \"" + pageHost + "\" does not belong to them. Content imitation."]);
          break;
        }
      }
    }
    // login-like page (title or password field, not stray words in the body)
    const titleText = tMatch ? tMatch[1] : "";
    if (hasPw || /(log ?in|sign ?in|تسجيل الدخول)/i.test(titleText)) add("loginpage", "info", 0, ["الصفحة صفحة دخول", "الصفحة فيها محتوى تسجيل دخول. اتأكد مليون مرة إنك على الدومين الرسمي."], ["This is a login page", "The page has sign-in content. Triple-check you are on the official domain."]);
    recompute(res);
    return res;
  }

  const api = { analyze, online, recompute, toUnicodeHost, registrable, lev, skeleton, punyDecode, BRANDS, deepFetch, analyzePage };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.PhishCheck = api;
})(typeof window !== "undefined" ? window : globalThis);
