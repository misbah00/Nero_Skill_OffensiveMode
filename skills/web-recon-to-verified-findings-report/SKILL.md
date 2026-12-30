---
name: "Web Recon to Verified Findings Report"
description: "Use when running an external attack-surface recon on a domain and you need to turn raw enumeration output into verified, severity-rated findings with a reproducible artifact layout."
tags: ["recon","subdomain-enumeration","tls","dangling-cname","reporting","nuclei","nmap"]
source: "auto"
created: "2026-12-20T20:46:16.061Z"
updated: "2026-12-20T20:46:16.061Z"
---
# Web Recon to Verified Findings Report

## When to use

You are doing black-box external recon on a target domain (subdomain enumeration, HTTP probing, TLS/cert review, info-disclosure checks) and the deliverable is a written report, not just a shell session. Use this when you need:

- A repeatable enumeration pipeline that merges multiple passive + active sources.
- A verification discipline so scanner output (nuclei, etc.) is confirmed before it becomes a finding.
- A stable artifact layout (`hosts_all.txt`, `raw/`, `findings/F-XX-*.md`, `REPORT.md`, `UNTESTED.md`) so the engagement is auditable and resumable.

Do not use for authenticated app testing or exploitation work.

## Prerequisites

- `curl`, `dig` (or a DoH endpoint), `jq`, `openssl`, `nmap` (with `ssl-enum-ciphers`), `nuclei`.
- A working directory per target, e.g. `loot/<target>/` with `raw/` and `findings/` subdirs.
- A wordlist for DNS brute force (a few hundred common labels is enough).
- Awareness of your own source IP: aggressive probing gets you WAF-blocked (see Pitfalls).

## Steps

### 1. Set up the artifact tree first

```bash
mkdir -p loot/<target>/{raw,findings}
```

Everything you fetch goes into `raw/` with a descriptive filename. Never re-run a scan without saving its output — the report is built from `raw/`, not from memory.

### 2. Passive subdomain enumeration

Pull from multiple CT log sources and merge:

```bash
curl -s 'https://crt.sh/?q=%25.<target>&output=json' -o raw/crt_<target>.json
jq -r '.[].name_value' raw/crt_<target>.json | tr '\n' '\n' | sort -u
curl -s 'https://api.certspotter.com/v1/issuances?domain=<target>&include_subdomains=true&expand=dns_names' \
  -o raw/certspotter_<target>.json
```

Also query the sibling TLDs (e.g. `.co.id` and `.id`) separately — CT logs are per-name and cross-TLD hosts are routinely missed by a single query.

### 3. Active DNS brute force over DoH

Use DNS-over-HTTPS so results are not poisoned by a local resolver and so you can script it cleanly:

```bash
while read w; do
  dig +short "$w.<target>" @1.1.1.1 | sed "s|^|$w.<target>\t|"
done < wordlist.txt > raw/dnsbrute.tsv
```

Keep the raw TSV; dedupe into `hosts_all.txt` later.

### 4. Harvest hostnames from HTML and JS

Fetch the main site and its JS bundles, then grep for hostnames:

```bash
curl -sL 'https://www.<target>/' -o raw/www.html
curl -sL 'https://www.<target>/' | grep -oE 'https?://[a-zA-Z0-9._-]+' | sort -u
# for each JS bundle found:
curl -sL '<bundle-url>' -o raw/js/<name>.js
grep -oE '[a-zA-Z0-9._-]+\.<target>' raw/js/*.js | sort -u
```

This is where internal-sounding hosts (`jenkins`, `docs`, `kibana`, `airflow`, `splunk`, `push`) and third-party config (Firebase project IDs, API keys) surface. Also check public help-center / article JSON endpoints for embedded hostnames.

### 5. Resolve and probe

```bash
# resolve
dig +short <host> > raw/hosts_resolved.txt
# probe: status + size, one line per host
while read h; do
  printf '%s\t' "$h"
  curl -s -o /dev/null -m 10 -w '%{http_code}\t%{size_download}\n' "https://$h/"
done < hosts_all.txt > raw/http_probe.tsv
```

Record status **and** body size. A uniform `403` with an identical small body across many hosts is an edge/WAF block, not a per-host result.

### 6. Dangling CNAME detection

For each host, compare the CNAME target against whether it resolves:

```bash
dig +short CNAME <host>
dig +short <cname-target>   # empty => dangling
```

A dangling CNAME is a **Low** finding until you actually claim the target. Write it up as "dangling, claim untested" and list the claim attempt in `UNTESTED.md`.

### 7. TLS and certificate review

Enumerate ciphers per host:

```bash
nmap -Pn -p443 --script ssl-enum-ciphers <host> -oN raw/tls_<host>.txt
```

Check cert subject/SAN vs the hostname you connected to:

```bash
echo | openssl s_client -connect <host>:443 -servername <host> 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

Flag: TLS 1.1 still enabled, 3DES/SWEET32 (`64-bit block cipher 3DES vulnerable to SWEET32`), and wildcard certs (`*.example.co.id`) served on hosts outside the wildcard's scope.

### 8. Scanner pass, then confirm

Run nuclei with SSL/tech templates and save raw output:

```bash
nuclei -l hosts_all.txt -t ssl/ -o raw/nuclei.txt
```

**Every nuclei hit must be re-confirmed with an independent tool before it becomes a finding.** In practice nuclei flagged `weak-cipher-suites:tls-1.1` on two hosts; `nmap ssl-enum-ciphers` confirmed TLS 1.1 + 3DES on both, which is what went into the report.

### 9. Targeted info-disclosure checks

- Exposed monitoring UIs (e.g. Uptime Kuma) — fetch root, record version and any monitor names/maintenance schedules.
- Public helpdesk APIs (Zendesk-style) — enumerate article counts and any staff emails returned.
- Client-side config in JS bundles (Firebase project IDs, API keys).
- Open datastore paths: try `https://<project>.firebaseio.com/.json` and a handful of common child paths.
- Source maps: request `<bundle>.js.map` for each bundle.
- CORS: send `Origin: https://evil.example` and `Origin: https://www.<target>` and compare `Access-Control-Allow-Origin`; also send `OPTIONS`.

### 10. Write the artifacts

- `findings/F-NN-<slug>.md` — one file per finding: title, severity, affected host(s), evidence (command + output snippet), impact, remediation.
- `REPORT.md` — verdict table (POSITIVE / NEGATIVE / UNTESTED per category), findings index, infrastructure summary (NS, MX, SPF/DMARC/CAA, stack fingerprint), and a note on any blocking that limited testing.
- `UNTESTED.md` — everything you could not test and why (WAF block, filtered ports, no claim attempt). This is mandatory; it prevents the report from implying coverage you do not have.
- `hosts_all.txt` — the deduped host list, so counts in the report are reproducible.

## Verification

Before a claim goes in the report:

| Claim | Confirm with |
|---|---|
| Weak TLS / 3DES | `nmap --script ssl-enum-ciphers` (not openssl alone) |
| Cert mismatch | `openssl s_client -servername <host>` + SAN list |
| Dangling CNAME | `dig +short CNAME` then `dig +short <target>` empty |
| Host reachable | `curl -w '%{http_code} %{size_download}'`, and re-check from a second IP if 403 |
| Info disclosure | fetch the endpoint yourself and paste the response |
| Negative result | distinguish 404 (absent) from 403 (blocked) — 403 is UNTESTED, not NEGATIVE |

Sanity-check totals: host count in `REPORT.md` must equal `wc -l hosts_all.txt`; every `F-NN` file must be listed in the report index.

## Pitfalls

- **Edge WAF rate-limiting.** After roughly 40 requests the edge started returning a uniform `403` with a small fixed body size to the source IP, and it persisted for 15+ minutes across browsers. Every host behind that edge became untestable mid-engagement. Pace your probing, and if you see identical 403 + identical body size across unrelated hosts, stop and switch IP rather than recording 403s as findings.
- **`403` is not `404`.** `.git/`, `.env`, `package.json` returning 403 means the edge blocked the path — record as UNTESTED, not as "file absent".
- **Local openssl may lack TLS 1.1.** `openssl s_client -tls1_1` failed with `no protocols available` on a modern build. Use `nmap ssl-enum-ciphers` as the authority for legacy-protocol claims.
- **Scanner output is a lead, not a finding.** Nuclei's TLS hits needed nmap confirmation; unconfirmed scanner output in a report is how false positives get shipped.
- **Dangling CNAME ≠ takeover.** Report the dangling chain as Low and put the claim attempt in `UNTESTED.md` unless you actually claimed it.
- **Static CORS headers.** An `Access-Control-Allow-Origin` that echoes nothing and is identical for two different origins is a static config, not a misconfiguration — test at least two origins plus `OPTIONS` before calling it.
- **CT logs are per-name.** Query each TLD variant separately or you will miss cross-TLD hosts.
- **Don't lose the raw output.** The report's credibility is the `raw/` directory; re-running scans after a WAF block may be impossible.
