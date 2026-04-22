#!/usr/bin/env python3

import re
import sys
import json
import math
import argparse
import urllib.parse
from datetime import datetime
from collections import defaultdict

R="\033[91m";G="\033[92m";Y="\033[93m";M="\033[95m";C="\033[96m";BO="\033[1m";DIM="\033[2m";RS="\033[0m"

BRANDS = [
    "paypal","amazon","google","microsoft","apple","facebook","instagram",
    "twitter","linkedin","netflix","spotify","dropbox","github","gitlab",
    "slack","zoom","adobe","oracle","salesforce","chase","wellsfargo",
    "bankofamerica","citibank","hsbc","barclays","binance","coinbase",
    "kraken","metamask","gmail","outlook","yahoo","icloud","steam",
    "discord","twitch","tiktok","whatsapp","telegram","office365",
]

BAD_TLDS = {".tk",".ml",".ga",".cf",".gq",".top",".xyz",".club",".online",
            ".work",".click",".link",".win",".loan",".download",".stream"}

FREE_HOSTS = {"000webhostapp.com","weebly.com","wordpress.com","blogspot.com",
              "firebaseapp.com","netlify.app","pages.dev","vercel.app",
              "azurewebsites.net","ngrok.io","glitch.me","wix.com"}

PHISH_KW = ["login","signin","secure","verify","account","update","confirm",
            "banking","credential","password","wallet","recover","suspend",
            "alert","unusual","limited","urgent","billing","invoice",
            "payment","refund","prize","winner","claim"]

SHORTENERS = ["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","short.io","is.gd"]

HOMOGLYPHS = {"0":"o","1":"l","rn":"m","vv":"w",
              "\u0430":"a","\u0435":"e","\u043e":"o","\u0440":"p","\u0441":"c"}

def entropy(s):
    if not s: return 0.0
    freq = defaultdict(int)
    for c in s: freq[c] += 1
    n = len(s)
    return -sum((v/n)*math.log2(v/n) for v in freq.values())

def levenshtein(a, b):
    if len(a) < len(b): a, b = b, a
    row = list(range(len(b)+1))
    for ca in a:
        nr = [row[0]+1]
        for j, cb in enumerate(b):
            nr.append(min(row[j+1]+1, nr[j]+1, row[j]+(ca!=cb)))
        row = nr
    return row[-1]

def normalize(url):
    return url if url.startswith(("http://","https://")) else "http://"+url

def analyze(url):
    url = normalize(url)
    p   = urllib.parse.urlparse(url)
    host = p.netloc.lower().split(":")[0]
    path = p.path
    query = p.query
    findings = []
    score = 0

    def hit(check, sev, detail, pts):
        nonlocal score
        findings.append({"check":check,"sev":sev,"detail":detail})
        score += pts

    if p.scheme == "http":
        hit("no-https","MEDIUM","unencrypted",15)

    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host):
        hit("raw-ip","HIGH",f"host is IP {host}",30)

    parts = host.rstrip(".").split(".")
    n_sub = len(parts) - 2
    if n_sub >= 3:
        hit("excess-subdomains","MEDIUM",f"{n_sub} subdomain levels",10*min(n_sub-2,3))

    for tld in BAD_TLDS:
        if host.endswith(tld):
            hit("bad-tld","MEDIUM",tld,20); break

    for fh in FREE_HOSTS:
        if host.endswith(fh):
            hit("free-hosting","MEDIUM",fh,20); break

    domain = parts[-2] if len(parts)>=2 else parts[0]
    seen_brands = set()
    for brand in BRANDS:
        if brand in seen_brands: continue
        dist = levenshtein(domain.lower(), brand)
        sim  = 1 - dist/max(len(brand),len(domain))
        if 0 < dist <= 2 and sim >= 0.7:
            hit("typosquat","HIGH",f"'{domain}' ~ '{brand}' (dist={dist})",35)
            seen_brands.add(brand)
        elif brand in domain.lower() and domain.lower() != brand:
            hit("brand-embed","HIGH",f"'{brand}' in domain '{domain}'",35)
            seen_brands.add(brand)

    for fake, real in HOMOGLYPHS.items():
        if fake in host:
            hit("homoglyph","CRITICAL",f"'{fake}'→'{real}' in host",40)

    kws = [k for k in PHISH_KW if k in url.lower()]
    if kws:
        hit("phish-kw","MEDIUM",",".join(kws[:8]),5*min(len(kws),4))

    if len(url) > 100:
        hit("long-url","LOW",f"{len(url)} chars",10)

    if any(s in host for s in SHORTENERS):
        hit("shortener","MEDIUM",host,15)

    subdomain = ".".join(parts[:-2]) if len(parts)>2 else ""
    if subdomain:
        e = entropy(subdomain)
        if e > 3.5:
            hit("high-entropy","HIGH",f"entropy={e:.2f} (DGA?)",25)

    enc = path.count("%") + query.count("%")
    if enc >= 5:
        hit("heavy-encoding","MEDIUM",f"{enc} percent-encoded chars",15)

    if "@" in url:
        hit("at-in-url","HIGH","@ redirect trick",30)

    if domain.count("-") >= 2:
        hit("many-hyphens","LOW",f"{domain.count('-')} hyphens",10)

    for brand in BRANDS:
        if (host.startswith(brand+".") or host.startswith("www."+brand+".")) and \
           not host.endswith((brand+".com",brand+".org",brand+".net",brand+".co")):
            hit("brand-subdomain","CRITICAL",f"'{brand}' as subdomain over {parts[-1]}",45)
            break

    score = min(score, 100)
    findings.sort(key=lambda x:{"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x["sev"],4))

    if score >= 70:   risk = "CRITICAL"
    elif score >= 50: risk = "HIGH"
    elif score >= 30: risk = "MEDIUM"
    elif score >= 10: risk = "LOW"
    else:             risk = "SAFE"

    return {"url":url,"host":host,"score":score,"risk":risk,"findings":findings}

RCOL = {"CRITICAL":R,"HIGH":M,"MEDIUM":Y,"LOW":C,"SAFE":G}
SCOL = {"CRITICAL":R,"HIGH":M,"MEDIUM":Y,"LOW":C}

def print_result(r):
    col = RCOL.get(r["risk"],"")
    bar = "█"*(r["score"]//5) + "░"*(20-r["score"]//5)
    print(f"\n{'─'*60}")
    print(f"  {r['url'][:75]}")
    print(f"  {col}{BO}{r['risk']:8}{RS} {r['score']:3}/100  {col}{bar}{RS}")
    for f in r["findings"]:
        sc = SCOL.get(f["sev"],"")
        print(f"  {sc}[{f['sev']}]{RS}  {BO}{f['check']}{RS}  {DIM}{f['detail']}{RS}")

def html_report(results, path):
    crit = sum(1 for r in results if r["risk"]=="CRITICAL")
    high = sum(1 for r in results if r["risk"]=="HIGH")
    cards = ""
    for r in results:
        col = {"CRITICAL":"#f44","HIGH":"#f73","MEDIUM":"#fa0","LOW":"#4cf","SAFE":"#2d9"}.get(r["risk"],"#888")
        sev_colors = {"CRITICAL":"#f44","HIGH":"#f73","MEDIUM":"#fa0","LOW":"#4cf"}
        finds = "".join(
            '<div style="padding:3px 0;border-top:1px solid #141824;font-size:.78rem">'
            f'<span style="color:{sev_colors.get(f["sev"],"#aaa")};font-weight:700">'
            f'[{f["sev"]}]</span> {f["check"]} <span style="color:#445566">— {f["detail"]}</span></div>'
            for f in r["findings"]
        ) or '<div style="color:#2d9;padding-top:4px">clean</div>'
        cards += f'<div style="background:#0d1525;border:1px solid #1a2535;border-radius:10px;padding:18px;margin-bottom:12px">' \
                 f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">' \
                 f'<span style="color:#5577aa;font-size:.82rem;word-break:break-all">{r["url"][:80]}</span>' \
                 f'<span style="background:{col};color:#fff;padding:3px 10px;border-radius:5px;font-size:.75rem;font-weight:700;white-space:nowrap;margin-left:8px">{r["risk"]} {r["score"]}</span>' \
                 f'</div>{finds}</div>'
    with open(path,"w") as f:
        f.write(f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>PhishRadar</title>
<style>*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#060810;color:#aabbcc;font-family:'JetBrains Mono',monospace;padding:32px;font-size:13px}}
h1{{font-size:1.7rem;font-weight:900;background:linear-gradient(135deg,#b03aff,#ff3a9e);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:4px}}
.ts{{color:#2a3a4a;font-size:.8rem;margin-bottom:24px}}
.g{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}}
.c{{background:#0d1525;border:1px solid #1a2535;border-radius:8px;padding:16px}}
.c .v{{font-size:1.8rem;font-weight:700}}.c .l{{color:#2a3a4a;font-size:.72rem;margin-top:2px}}
</style></head><body>
<h1>PhishRadar</h1>
<p class="ts">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} — {len(results)} URLs</p>
<div class="g">
<div class="c"><div class="v" style="color:#b03aff">{len(results)}</div><div class="l">ANALYZED</div></div>
<div class="c"><div class="v" style="color:#f44">{crit}</div><div class="l">CRITICAL</div></div>
<div class="c"><div class="v" style="color:#f73">{high}</div><div class="l">HIGH</div></div>
<div class="c"><div class="v" style="color:#2d9">{sum(1 for r in results if r["risk"]=="SAFE")}</div><div class="l">SAFE</div></div>
</div>{cards}</body></html>""")
    print(f"{G}[+]{RS} {path}")

DEMO = [
    "http://paypa1-secure-login.tk/account/verify?token=abc123",
    "https://google.com",
    "http://192.168.1.100/admin/login.php",
    "https://amaz\u043en.com/signin",
    "http://update-banking-credentials-urgent.online/login",
    "https://secure-paypal-support.000webhostapp.com/verify",
    "https://github.com",
    "https://login.microsoftonline.com.verify-account.xyz/oauth2",
    "https://netflix.com/account",
    "http://bit.ly/3xK9mN",
]

def main():
    parser = argparse.ArgumentParser(prog="detector.py")
    parser.add_argument("urls", nargs="*")
    parser.add_argument("-f","--file", help="file with one URL per line")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--html")
    parser.add_argument("--json")
    parser.add_argument("-q","--quiet", action="store_true", help="score only")
    args = parser.parse_args()

    urls = list(args.urls)
    if args.demo: urls = DEMO
    if args.file:
        with open(args.file) as f:
            urls += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    if not urls:
        parser.print_help(); sys.exit(0)

    results = []
    for url in urls:
        r = analyze(url)
        results.append(r)
        if args.quiet:
            col = RCOL.get(r["risk"],"")
            print(f"  {col}{r['risk']:8}{RS}  {r['score']:3}/100  {url[:70]}")
        else:
            print_result(r)

    print(f"\n{'─'*60}")
    from collections import Counter
    counts = Counter(r["risk"] for r in results)
    for risk in ("CRITICAL","HIGH","MEDIUM","LOW","SAFE"):
        if counts[risk]:
            print(f"  {RCOL[risk]}{risk:8}{RS}  {counts[risk]}")

    if args.html: html_report(results, args.html)
    if args.json:
        with open(args.json,"w") as f: json.dump(results,f,indent=2)
        print(f"{G}[+]{RS} {args.json}")

if __name__ == "__main__":
    main()
