---
name: "External Recon Sweep with Evidence-Backed Reporting"
description: "Use when Nero runs an external attack-surface recon on a domain and needs a reproducible pipeline that produces per-host DNS/HTTP/TLS/header matrices, per-finding files, and a report where every claim traces to a raw artifact."
tags: ["recon","subdomain-enumeration","attack-surface","reporting","cloudflare","tls","dns-hygiene"]
source: "auto"
created: "2026-12-20T05:45:52.905Z"
updated: "2026-12-20T05:45:52.905Z"
---
# External Recon Sweep with Evidence-Backed Reporting

## When to use

- You are asked to enumerate and assess the external attack surface of a domain (subdomains, DNS hygiene, TLS, HTTP headers, exposed services).
- You need a deliverable that separates **verified findings**, **negative results**, and **untested areas**, with raw evidence on disk.
- The target is partly behind a CDN/WAF (Cloudflare Managed Challenge) and you must not fabricate content you could not read.

Do not use for authenticated app testing or for a single-host port scan.

## Prerequisites

- A working directory per target, e.g. `loot/<target>/` with `raw/` and `findings/` subdirectories.
- `dig`/DoH resolver, `openssl`, `curl`, `nmap`, `whois`/reverse-IP lookup, `jq`.
- Subdomain sources: certificate transparency (certspotter), passive DNS (hackertarget), plus a DoH wordlist brute.
- A text-extraction proxy (e.g. `r.jina.ai`) for pages that return a WAF challenge body.
- Explicit scope and a no-state-change rule: only GET/HEAD, plus non-mutating probes (OPTIONS preflight, SMTP RCPT test, anonymous FTP login, banner grabs).

## Steps

### 1. Lay out the workspace first

```
mkdir -p loot/<target>/{raw,findings}
```

Every later command writes its stdout into `raw/` so the report can cite it.

### 2. Subdomain enumeration with source fallback

Collect from multiple sources and union them:

- certspotter + hackertarget for passive CT/pDNS data
- a DoH wordlist brute (a few hundred common labels is enough)
- If `crt.sh` returns 502, do not block on it — record the failure and continue with the other sources.

Write the deduplicated result to `hosts.txt` (one host per line).

### 3. Resolution matrix

For each host resolve A / AAAA / CNAME and store as TSV:

```
host<TAB>record_type<TAB>ttl<TAB>value
```

Save to `resolved.tsv`. Keep the raw dig output in `raw/`.

### 4. DNS hygiene per apex

```
dig +short MX <domain>
dig +short TXT <domain>            # SPF
dig +short TXT _dmarc.<domain>     # DMARC
dig +short CAA <domain>
```

Record: MX target vs. actual mail host, SPF mechanism (`~all` vs `-all`), DMARC policy (`p=none` is a finding), missing CAA. Also compare the MX target against the host you later find serving mail — a mismatch (e.g. MX points at a cloud SMTP provider while a separate host runs cPanel) is itself a finding.

### 5. HTTP matrix

For every host, one row in `http.tsv`:

```
host<TAB>status<TAB>size<TAB>ip<TAB>server<TAB>redirect_location
```

Use `curl -sS -o /dev/null -w '%{http_code}\t%{size_download}\t%{remote_ip}\t%{redirect_url}'` plus a header dump. Flag `000` (connection failure) explicitly — it is a result, not a gap.

### 6. TLS matrix

For every host and every TLS port you find open:

```
openssl s_client -connect host:443 -servername host </dev/null 2>/dev/null \
  | openssl x509 -noout -issuer -dates -ext subjectAltName
```

Store issuer, notBefore/notAfter, SAN list in `tls.tsv`. Also run a verify pass (`Verify return code`) so you can distinguish a valid chain from a self-signed or expired one. Save the full chain to `raw/`.

Look for: expired certs, self-signed certs, and **name mismatch** — a cert whose SAN belongs to the hosting provider rather than the target (a strong signal of shared hosting).

### 7. Header matrix

One row per host, columns for HSTS, X-Frame-Options, X-Content-Type-Options, CSP, Referrer-Policy, Permissions-Policy, Access-Control-Allow-Origin. Save to `headers.tsv`.

Notes worth recording as findings:
- `X-Frame-Options: ALLOW-FROM ...` is obsolete and ignored by modern browsers; check whether CSP has `frame-ancestors` as a replacement.
- `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Headers: *` on preflight.

### 8. WAF / challenge detection and the read fallback

If a response carries `cf-mitigated: challenge` (or a ~5 KB 403 body), the body is **not** application content. Count these hosts and record them as blocked.

To read the real page, fetch through a text-extraction proxy:

```
curl -sS https://r.jina.ai/https://<host>/path
```

Use this only for read-only content retrieval, and label anything sourced this way in the report.

### 9. Service probing on non-CDN hosts

For hosts that resolve to a real origin IP (not the CDN), run a targeted scan and grab banners into `raw/`:

- SMTP 25/587 — banner, then an RCPT test to confirm open relay or not (a `550` is a **negative** finding, record it as such).
- IMAP/POP 993/995 — cert + banner.
- FTP 21 — anonymous login attempt; note read-only vs. writable (a `553` on upload is a result).
- MySQL 3306 — banner and whether the ACL rejects your source IP.
- DNS 53 — `version.bind` / `hostname.bind` CHAOS TXT queries leak server version and hostname.
- SSH 22 — banner only.
- cPanel/WHM 2082/2083/2086/2087 and webmail 2095/2096 — check whether the login page and its `Set-Cookie` are served over plain HTTP, and whether cookies lack `Secure`.

### 10. Reverse IP and vhost checks

- Reverse-IP the origin address to see co-tenancy; a large shared-hosting count explains provider-named certs and shared DNS servers.
- Test the default vhost: request the origin IP with a mismatched `Host:` header, then with the target `Host:`. A different status/size proves name-based vhosting and confirms the origin is not the CDN edge.

### 11. API surface checks (read-only)

- CORS: send two different `Origin` values and an `OPTIONS` preflight; confirm whether the ACAO is reflected or wildcard.
- Enumerate JSON endpoints that answer without auth; note any internal error text leaked in responses.
- If a parameter is not found after a bounded search (values, names, headers, body shapes, path styles), stop and record it as untested rather than guessing.

### 12. Subdomain takeover check

For each host, compare the CNAME target against known dangling patterns and confirm the target does not resolve/serve. Record a clean sweep as an explicit negative finding.

### 13. Write findings as one file each

```
findings/F-01-<slug>.md
findings/F-02-<slug>.md
...
```

Each file: ID, severity, host:port, title, evidence path under `raw/`, reproduction command, impact, remediation. Severity scale used: MEDIUM / LOW / INFO, plus a `NEGATIF` marker for verified non-issues.

### 14. Write REPORT.md and UNTESTED.md

`REPORT.md` contains:
- date/time (UTC) and target
- asset summary and host map
- verdict tables per category (positive / negative / untested)
- findings table (ID, severity, host, title)
- methodology notes, including which sources failed (e.g. crt.sh 502) and which hosts were WAF-blocked

`UNTESTED.md` contains:
- hosts behind the WAF challenge and why content could not be read
- every category that was never exercised (e.g. injection classes when no app page was ever downloaded)
- probes that returned inconclusive results (e.g. DB ACL rejecting the tester IP, parameter not located)

### 15. Final consistency pass

Re-count hosts, findings, and raw files and confirm the numbers in the report match the filesystem. Then persist a short episode summary of the engagement.

## Verification

- Every row in the findings table maps to a file in `findings/` and at least one artifact in `raw/`.
- Counts agree: `wc -l hosts.txt`, `ls findings | wc -l`, `ls raw | wc -l` match the report.
- Status distribution in `http.tsv` sums to the host count.
- CORS claims are backed by two distinct origins plus a preflight response.
- Negative findings (no open relay, no takeover) have the actual rejection response saved, not just an assertion.
- No state change: re-fetch a read-only endpoint and compare a hash before/after if the target exposes one.

## Pitfalls

- **Treating a WAF 403 body as page content.** A ~5 KB challenge page is not the app. Detect `cf-mitigated: challenge`, count it, and use the text-extraction proxy for reads only.
- **Blocking on a dead CT source.** crt.sh returning 502 for the whole session is normal; fall back to certspotter + hackertarget + DoH brute and note the gap.
- **Assuming the MX host is the mail server.** MX can point at a cloud SMTP provider while a different host runs cPanel/webmail. Check both.
- **Misreading a provider cert as a target cert.** A SAN naming the hosting provider is a finding (shared hosting), not a scanner error — confirm with reverse IP.
- **Calling a `000` status a failure.** Connection refused/timeout is a result; record it.
- **Over-claiming injection testing.** If no application page was ever downloaded, XSS/SQLi/CSRF are UNTESTED, not "clean".
- **Guessing at an unfound parameter.** After a bounded search, write it down as untested instead of inventing a value.
- **Forgetting the negative findings.** Verified non-issues (no open relay, no takeover) are deliverables and belong in the table with their evidence.
- **Cookie flags on plain HTTP.** A `Set-Cookie` without `Secure` on a port served over HTTP is a real finding; capture the raw response headers as proof.
