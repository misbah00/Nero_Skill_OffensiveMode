---
name: "readonly-recon-findings-ledger"
description: "Run and document a passive/read-only web recon engagement so findings, negative results, evidence, and an untested backlog stay consistent and verifiable."
tags: ["recon","reporting","cors","email-posture","js-bundle","evidence-hygiene"]
source: "auto"
created: "2026-12-24T15:41:48.123Z"
updated: "2026-12-24T15:41:48.123Z"
---
# Read-only Recon: Findings Ledger & Verification Pass

## When to use
- You are doing a low-impact / no-authorization-yet recon engagement on a domain and must stay read-only (GET/HEAD, no payloads, no POST to forms, no brute).
- You need a deliverable tree (`REPORT.md`, `findings/`, `raw/`, `UNTESTED.md`) that a reviewer can trust, including *negative* results.
- You are finishing a backlog pass and must not leave stale claims in the report.

## Prerequisites
- Working dir with `loot/<target>/{raw,findings}/`, `REPORT.md`, `UNTESTED.md`.
- Tools: bash, curl, dig, openssl, nuclei (info/low templates), jq, grep.
- Record a posture line up front: scope/authorization state, method (passive + GET/HEAD only), rate (low), and the raw-artifact path.

## Steps

### 1. Keep a numbered findings ledger
- One file per item: `findings/F-NN-<slug>.md` (sequential, never renumber).
- Sections per file: severity in the title (`F-15-spf-at-10-lookup-limit.md`), what was observed, exact evidence path under `raw/`, and an explicit `## Untested` list.
- **Negatives get files too** (`F-17-actuator-bypass-negative.md`, `F-18-nuclei-scan-negative-cloud-tenant-info.md`). This is what proves coverage.
- Every claim points at an evidence file: `raw/ev_*.txt` (greppable per-check logs), `raw/js/` for bundles, `raw/dkim/*.der`, `raw/nuclei_scan_www.txt`, saved HTML pages.

### 2. Report skeleton that survives review
`REPORT.md` contains:
- Date range (UTC), target, method, posture/authorization caveat.
- Host/DNS/CDN/TLS/headers overview table.
- **Verdict table per category with three columns: Positive / Negative tested / Untested.** Categories seen: CORS, headers, DNS+mail, takeover, software-version/CVE, auth routes, bundles.
- A final `## Catatan kejujuran / keterbatasan` section listing failed data sources and things requiring credentials.

`UNTESTED.md` is the backlog others (or a later pass) run: grouped by Enumerasi / Aktif read-only / Butuh kredensial, each line stating the exact command intent.

### 3. High-yield read-only checks (commands that worked)
- **CORS wildcard + credentials:** hit the endpoint with two *different* bogus origins **and** `Origin: null` **and** a preflight, so a cached single response can't fool you. Report reflection + `access-control-allow-credentials: true` as one finding; report trust of `*.target.com` (non-target origin returns 400) as a separate, lower-severity finding. Save output to `raw/ev_cors_<host>.txt`.
- **Route existence via error shape:** distinguish a real route from a proxy default by the auth error (e.g. `403 MissingAuthenticationToken` = no route vs `401` = route exists). Probe `/users`, `/users/`, `/users/1`, `/users/me` and record which differ.
- **Actuator bypass sweep:** one loop over ~30 variants (`/actuator;/env`, `%2e`, `//`, `..;`, uppercase `/ACTUATOR/env`, `/env`, `/h2-console`, `/jolokia`) × each candidate host; log status + content-type per line to `raw/ev_actuator_sweep.txt`; state the negative plainly.
- **JS bundle mining:** download first-party bundles into `raw/js/<host>/`, grep for key/secret patterns, and separately extract new hostnames and `/api/...` paths. Expect `0 secrets but N new hosts`; promote new hosts into the host list and re-probe them.
- **SPF lookup count:** count `include:` + `a:`/`mx:`/`exists:`/`redirect=` tokens; exactly 10 is a reportable LOW (next include = permerror).
- **DKIM selectors:** iterate a common selector list; on a hit, fetch `selector._domainkey` TXT, decode the key, and read modulus size from the DER (`openssl` + `rsa -text`) to report 1024-bit as LOW.
- **HSTS preload:** check the domain against hstspreload.org and record `preloaded` as *verified, not a gap* (avoids a false positive).
- **TLS:** confirm 1.0/1.1 refusal, that TLS1.2 only offers ECDHE-GCM/AES-GCM, and TLS1.3 works.
- **Nuclei:** run info/low templates only, log to `raw/nuclei_scan_www.txt`; a tenant-id INFO hit is informational, 0 CVEs is a negative finding. Note template/engine warnings (e.g. `sonic/ast` unsupported version) so the result isn't over-claimed.

### 4. Consistency pass (the step that actually catches errors)
After editing findings, re-derive every number in the report:
```bash
ls findings | wc -l                      # finding count claimed in REPORT.md
grep -rn "11 file\|tidak diunduh\|belum di-scan" REPORT.md UNTESTED.md
du -sh raw; find raw -type f | wc -l     # artifact counts
```
Fix stale lines immediately (e.g. "bundle tidak diunduh" after bundles were downloaded; wrong file count after adding F-12..F-18). Then `grep` the verdict table for any category mentioned in a new finding and make sure the row was updated.

### 5. Close-out summary to the user
Table mapping each UNTESTED backlog item → result → status (`selesai` / `NEGATIF` / `temuan baru` / `tetap gagal` / `terverifikasi`), then artifact inventory, then an explicit "still out of reach" list (needs credentials, sources down, hosts not scanned).

## Verification
- Every `F-NN` file cited in `REPORT.md` exists on disk; `ls findings | wc -l` matches the stated count.
- Every count/size in the report (`raw/` file count, MB, bundle count, host count) re-measured, not remembered.
- Each positive finding has its `raw/ev_*.txt`; each negative finding states the variant count and the hosts tested.
- No stale sentence remains after new work; `grep` for the old phrasing returns nothing.
- Report never claims exploitation; CORS/header/email observations are labeled as configuration observations.

## Pitfalls
- **Stale narrative:** editing `findings/` without re-grepping `REPORT.md` leaves contradictory claims; this happened twice and had to be patched.
- **Cache / single-origin CORS artifacts:** one bogus origin can coincide with a cached response — always test two origins, `Origin: null`, and preflight.
- **False positive on HSTS:** preloaded status is fine; don't report it as a gap.
- **Over-claiming CVE coverage:** nuclei covering only the apex host and never revealing software versions means "0 CVEs" is *not* a clean bill — say so in the CVE row.
- **Enumeration sources silently failing:** crt.sh 502/404, OTX 403, Wayback 503 look like empty results; log each source's status code and mark enumeration as partial.
- **Proxy masking:** 403 HTML to every actuator variant means a proxy block, not an app fix; record it as negative with the fingerprint.
- **HTTP method discipline:** an empty `POST` to a login form or token endpoint is an observation, not validation — keep it out of findings severity and note that auth logic is untested.
