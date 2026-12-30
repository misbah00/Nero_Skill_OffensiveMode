---
name: "recon-finding-report-pipeline"
description: "Use when running a scoped, evidence-backed web/DNS recon engagement on a target domain and you need to turn raw probe output into per-finding files, a REPORT.md verdict map, and an UNTESTED.md gap list that survives verification."
tags: ["recon","bug-bounty","reporting","cors","subdomain-enumeration","dns","subdomain-takeover","evidence-hygiene"]
source: "auto"
created: "2026-12-24T14:22:36.033Z"
updated: "2026-12-24T14:22:36.033Z"
---
# Recon Finding & Report Pipeline

Convert ad-hoc recon probes into a durable, auditable engagement artifact set: `raw/` evidence -> `findings/F-NN-*.md` -> `REPORT.md` -> `UNTESTED.md`, with every number traceable to a file on disk.

## When to use

- You are doing host/subdomain enumeration, header triage, CORS checks, DNS posture analysis, or takeover candidate review for a target domain.
- You need findings that a triager or client can audit: each claim traceable to a raw capture, with an explicit list of what was *not* tested.
- The engagement has no written authorization/scope on record, so you must stay strictly passive read-only.

Do **not** use this for active exploitation, authenticated testing, or any engagement where you cannot bound yourself to safe methods.

## Prerequisites

- A working directory for the target, e.g. `loot/<target>/` with `raw/`, `findings/` subdirs.
- HTTP client with raw header/body capture (`curl -sS -D -`), plus `php`/`python`/`awk` for aggregation.
- `dig`/`getent` for resolution, `openssl s_client` for TLS checks.
- A host list source (passive enumeration, or files already collected in `raw/`).
- **Scope discipline:** if no authorization is recorded, restrict to passive collection + `GET`/`HEAD`/`OPTIONS` read-only requests. No payloads, no POST, no brute force, no data dumping. State this boundary explicitly in the report.

## Steps

### 1. Fix the artifact layout first

Create before probing so output never gets lost:

```bash
mkdir -p loot/<target>/raw loot/<target>/findings
```

Raw files that worked well:

| File | Content |
|---|---|
| `hosts_total.txt` | unique candidate hostnames |
| `resolved.tsv` / `resolved_page2.tsv` | host -> IP |
| `http_probe.tsv` | host, status, server, title |
| `tls.tsv` | host, TLS verify result |
| `headers.tsv` | per-host security headers |
| `cors.tsv` / `cors_page2.tsv` | per-host ACAO/ACAC per test origin |
| `pathprobe.tsv` | host+path status matrix |
| `ev_cors_*.txt` | full header+body captures for CORS evidence |
| `m2m_oidc.json`, `m2m_jwks.json` | OIDC discovery / JWKS documents |
| `ipg_*.json` | any JSON API responses retained as evidence |

### 2. Enumerate and resolve

Deduplicate hostnames, then resolve each and keep resolved/unresolved counts separately. A dead host with **no** CNAME is not a takeover candidate; a CNAME pointing at a dead target *is* a candidate.

Record counts as you go (`total unique`, `resolved`, `unresolved`, `cname` entries) — these become the headline numbers in `REPORT.md` and must be reproducible from the TSVs.

### 3. HTTP/TLS/header triage

For each resolved host capture status, `server`, `x-amz-bucket-region`, `via`/`x-amz-cf-pop` (CloudFront), and HSTS / `X-Frame-Options` / `X-Content-Type-Options` / CSP presence. Aggregate into coverage stats, e.g. "97 probed hosts, 14 with HSTS/XFO/XCTO, 7 with CSP".

### 4. CORS testing that produces defensible evidence

For every candidate host, test at least three request shapes and store the raw response of each:

```bash
# 1) arbitrary external origin
curl -sS -D - -o /dev/null -H 'Origin: https://evil.example' "https://$H/some/path"
# 2) a second, *different* origin to prove reflection is not a static value
curl -sS -D - -o /dev/null -H 'Origin: https://attacker.test' "$U"
# 3) null origin
curl -sS -D - -o /dev/null -H 'Origin: null' "$U"
# 4) preflight
curl -sS -D - -o /dev/null -X OPTIONS \
  -H 'Origin: https://evil.example' \
  -H 'Access-Control-Request-Method: GET' "$U"
```

Decisive checks:

- **Reflected origin + `Access-Control-Allow-Credentials: true`:** compare the ACAO value across the two distinct origins. If it echoes each origin verbatim, it is reflection, not a whitelist. This is the only configuration worth rating above LOW.
- **`ACAO: *` with credentials absent:** note as informational/LOW. Do not treat wildcard ACAO as credentials leak unless ACAC is also true.
- **Wildcard subdomain trust:** send `Origin: https://evil.example` to hosts that appear to trust `*.target.com`. Capture the body — these stacks often answer `400` with an explicit message such as `Origin https://evil.example is prohibited.` or `Null origin is prohibited`. A rejection body that names the origin is itself good evidence of a whitelist check (LOW/INFO), whereas silence is not.
- **ACAO present on an error response:** check headers on `403`/`404` too, not just `200`. Wildcard ACAO + permissive preflight on an `AccessDenied` S3/CloudFront response is still worth a LOW finding, and preflight `Access-Control-Allow-Headers: ALL` strengthens it.
- **Falsification:** if every path returns `404`, say so. Rate the finding on configuration, and explicitly state that no data-bearing endpoint was found.

Always store the full capture (`headers + body`) to `raw/ev_cors_<host>_<origin>.txt` before writing the finding.

### 5. Header spoofing and trust-boundary probes

Send `X-Forwarded-For` and `True-Client-IP` with a known-geo IP (e.g. `8.8.8.8` -> US, `1.2.3.4` -> AU) and compare reflected geo/region in the response. Difference in geo output between the two = header accepted = low/INFO trust-boundary finding, not a vulnerability by itself.

### 6. Public metadata and portal surfaces

Fetch and store as raw JSON/HTML:

- OIDC discovery (`/.well-known/openid-configuration`) and JWKS on auth hosts; note grant types advertised (e.g. `client_credentials`) and whether signing keys are public (public keys are expected — rate INFO, do not inflate).
- Public login portals, payment/checkout gateways, developer/partner portals: record missing HSTS/XFO/CSP and cross-domain redirect chains to identity providers.
- Client-side configs (Cognito `userPoolId`/`clientId`, auth URLs) — these are identifiers, not secrets. Say so plainly in the finding to avoid false-positive inflation.

### 7. DNS posture

Collect and record:

- DMARC policy (`_dmarc.<target>` TXT), SPF record and include count + terminal qualifier (`~all` is softfail), DNSSEC status, and whether a CAA record exists. Absence of CAA is an INFO finding, not a hole.

### 8. Subdomain takeover review (including the negative result)

For every CNAME, resolve the target. Classify: target alive (not takeover), target dead with dangling CNAME (candidate), dead host with no CNAME (not a candidate). Write it up as a **negative finding** with counts — a documented "no candidate found across N names, M CNAMEs -> K live targets" is a valid deliverable and prevents the next person from redoing the work.

### 9. Write the finding files

One file per finding, `findings/F-NN-<slug>.md`, containing: title, severity, affected host(s), what was sent, what came back (verbatim header/body excerpt), why it matters, exploitation limits, and the exact raw file that proves it. Keep each finding short (~20-30 lines) and never cite a number that is not in a raw file.

### 10. Write `REPORT.md` and `UNTESTED.md`

`REPORT.md`: asset summary, host map, a table of verdicts per category (including negatives like F-10), and an explicit **authorization/scope statement** plus the passive-only method boundary.
`UNTESTED.md`: enumeration sources that failed (with status codes), unparsed JS bundles, untested auth flows, and anything you deliberately skipped for scope reasons.

## Verification

Before declaring done, prove the artifacts exist on disk and the numbers reconcile:

```bash
ls -la loot/<target>/ loot/<target>/findings/
wc -l loot/<target>/raw/http_probe.tsv loot/<target>/raw/tls.tsv \
      loot/<target>/raw/headers.tsv loot/<target>/raw/cors.tsv \
      loot/<target>/raw/pathprobe.tsv
grep -c . loot/<target>/raw/hosts_total.txt
```

Check that every host count in `REPORT.md` matches a corresponding file line count, and that every finding links to a raw evidence file that is non-empty.

## Pitfalls

- **Tool confusion: memory vs file.** A write intended as a file once landed in the assistant's memory store, leaving `findings/` empty while the summary claimed success. Always `ls -la findings/` and `wc -c` the files before reporting completion; re-write with the actual file-writing tool if the directory is empty.
- **Severity inflation.** Reflected-origin-with-credentials is MEDIUM; `ACAO: *` without credentials, spoofable geo headers, public JWKS, missing CAA, and missing security headers are LOW/INFO. Public Cognito IDs and JWKS are not secrets.
- **Wildcard ACAO on 403/404.** Present headers on error responses; a wildcard ACAO on an S3 `AccessDenied` is still a finding, but only if you also confirm credentials handling.
- **Reflection vs whitelist.** A single test origin cannot distinguish them. Always test two distinct origins plus `null`.
- **Claiming takeover risk from dead hosts.** Dead hosts without a dangling CNAME are not candidates. Resolve every CNAME target and report the negative honestly.
- **Broken enumeration sources.** crt.sh, OTX, Wayback and similar often return 502/404/403/503. Record the failure and affected page coverage in `UNTESTED.md` instead of silently implying full enumeration.
- **Silent scope creep.** With no written authorization, adding POSTs, payloads, brute force or data extraction converts a reportable recon into an unauthorized attack. Keep to passive + read-only and document the boundary in `REPORT.md`.
