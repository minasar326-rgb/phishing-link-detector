#!/usr/bin/env python3
"""Builds the sharded phishing-domain database used by the detector.
Sources: Phishing.Database (MIT) active domains + OpenPhish community feed."""
import urllib.request, json, os, re, datetime, sys
from urllib.parse import urlsplit
SHARDS = 512
def fnv(s):
    h = 0x811c9dc5
    for ch in s:
        h ^= ord(ch)  # same as JS charCodeAt for BMP; hosts are ASCII/punycode
        h = (h * 0x01000193) & 0xffffffff
    return h
def get(u):
    req = urllib.request.Request(u, headers={"User-Agent": "phishing-link-detector-db-builder"})
    return urllib.request.urlopen(req, timeout=120).read().decode("utf-8", "ignore")
dom = {}
valid = re.compile(r'^[a-z0-9.-]+$')
try:
    for l in get("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/refs/heads/master/phishing-domains-ACTIVE.txt").splitlines():
        l = l.strip().lower()
        if l and valid.match(l) and "." in l and len(l) < 120: dom[l] = "p"
except Exception as e:
    print("phishing.database failed", e); sys.exit(1)
try:
    for l in get("https://openphish.com/feed.txt").splitlines():
        h = (urlsplit(l.strip()).hostname or "").lower()
        if h and valid.match(h) and "." in h: dom[h] = "o"
except Exception as e:
    print("openphish failed (continuing)", e)
if len(dom) < 1000: sys.exit("too few entries, aborting")
buckets = [[] for _ in range(SHARDS)]
for d, src in dom.items(): buckets[fnv(d) % SHARDS].append(d + ("\t" + src if src != "p" else ""))
os.makedirs("db", exist_ok=True)
for i, b in enumerate(buckets):
    b.sort()
    open(f"db/s{i}.txt", "w").write("\n".join(b) + "\n")
json.dump({"count": len(dom), "updated": datetime.datetime.utcnow().isoformat() + "Z", "shards": SHARDS}, open("db/meta.json", "w"))
print("entries", len(dom))
