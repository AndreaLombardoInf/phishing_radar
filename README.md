# PhishRadar

URL phishing analyzer. 15 heuristic checks, zero external dependencies.

## Requirements

Python 3.8+ stdlib only.

## Usage

```
python detector.py [urls...] [options]

Options:
  -f, --file  FILE    one URL per line
  --demo              run with 10 built-in sample URLs
  --html      FILE    write HTML report
  --json      FILE    write JSON results
  -q, --quiet         score + risk only, no per-check breakdown
```

## Examples

```bash
python detector.py --demo
python detector.py "http://paypa1-login.tk/verify"
python detector.py -f urls.txt --html report.html --json out.json
python detector.py --demo -q
```

## Checks

| ID | Severity | Trigger |
|----|----------|---------|
| no-https | MEDIUM | HTTP scheme |
| raw-ip | HIGH | IP address as host |
| bad-tld | MEDIUM | .tk .ml .ga .cf .gq .xyz .top .click ... |
| free-hosting | MEDIUM | netlify.app, 000webhostapp.com, firebase, ngrok... |
| typosquat | HIGH | Levenshtein dist ≤2 to known brand, similarity ≥70% |
| brand-embed | HIGH | brand name substring in domain (paypal-secure.com) |
| brand-subdomain | CRITICAL | brand as subdomain over non-canonical TLD |
| homoglyph | CRITICAL | Cyrillic or lookalike chars (а е о р с → a e o p c) |
| excess-subdomains | MEDIUM | ≥3 subdomain levels |
| high-entropy | HIGH | Shannon entropy >3.5 on subdomain (DGA indicator) |
| phish-kw | MEDIUM | login, verify, secure, wallet, credential, urgent... |
| long-url | LOW | >100 chars |
| shortener | MEDIUM | bit.ly, tinyurl, goo.gl, t.co... |
| heavy-encoding | MEDIUM | ≥5 percent-encoded chars in path/query |
| at-in-url | HIGH | @ in URL (redirect trick) |
| many-hyphens | LOW | ≥2 hyphens in domain part |

## Scoring

Additive, capped at 100.

| Score | Risk |
|-------|------|
| 70–100 | CRITICAL |
| 50–69 | HIGH |
| 30–49 | MEDIUM |
| 10–29 | LOW |
| 0–9 | SAFE |

## Brands monitored (40+)

paypal, amazon, google, microsoft, apple, facebook, instagram, twitter, linkedin, netflix, spotify, dropbox, github, gitlab, slack, zoom, adobe, oracle, salesforce, chase, wellsfargo, bankofamerica, citibank, hsbc, barclays, binance, coinbase, kraken, metamask, gmail, outlook, yahoo, icloud, steam, discord, twitch, tiktok, whatsapp, telegram, office365

## Output

JSON schema per URL:
```json
{
  "url": "...",
  "host": "...",
  "score": 85,
  "risk": "CRITICAL",
  "findings": [
    {"check": "typosquat", "sev": "HIGH", "detail": "'paypa1' ~ 'paypal' (dist=1)"}
  ]
}
```
