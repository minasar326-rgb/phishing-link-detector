# Phishing Link Detector (كاشف روابط التصيد)
Paste a link, get safe / suspicious / dangerous with an explanation of every check. The link is never opened.

Checks: URL structure, IP/obfuscated hosts, @ tricks, homograph/IDN (punycode decoding, mixed scripts), brand impersonation, typosquatting, leet camouflage, random/gibberish (DGA-style) subdomains and domain names (pronounceability, rare bigrams, impossible onsets, keyboard walks - so a random subdomain on an old legitimate domain can never score "safe"), risky TLDs, shorteners, free hosts, keywords, redirects, dangerous files, live DNS, domain age (RDAP), and a daily-updated database (~390k domains) from Phishing.Database (MIT) and OpenPhish.

An optional deep check fetches the actual page (via a public CORS proxy, only on demand and with a warning): redirect destination, password fields, external form targets, hidden iframes, obfuscated scripts, brand names in the page title. Per-verdict action advice in Arabic and English.

Files: `checks.js` (engine), `app.js`/`index.html`/`style.css` (UI), `scripts/build_db.py` + `.github/workflows/update-db.yml` (daily database refresh).
