---
name: "Cloudflare Pages SPA/API black-box assessment"
description: "Use when black-box pentesting a Cloudflare Pages + Functions SPA with a custom /api backend, to map routes, auth gates, CORS/origin allow-lists, rate limiting and error-handling differentials without tripping soft-404s."
tags: ["pentest","web","cloudflare-pages","recon","cors","rate-limiting","api","spa"]
source: "auto"
created: "2026-12-18T18:50:05.497Z"
updated: "2026-12-18T18:50:05.497Z"
---
# Cloudflare Pages SPA/API Black-Box Assessment

A repeatable workflow for assessing a SPA hosted on Cloudflare Pages with a Functions/`/api/*` backend (D1/SQLite, custom CMS). Emphasizes techniques that avoid false negatives caused by SPA soft-404s and Cloudflare edge behavior.

## When to use

- Target serves an SPA (`/`, `/admin`, `/blog`, ...) behind Cloudflare Pages and exposes `/api/*` endpoints.
- You need a fast, evidence-backed map of: routes, public vs session-gated endpoints, CORS/origin allow-list behavior, rate-limit semantics, request-size limits, and error-handling differentials.
- You are doing black-box work and cannot read source, but want a defensible report with raw artifacts.

## Prerequisites

- `curl` (HTTP/2), `openssl` (TLS probing), `jq`, `xargs`, `sha256sum`/`shasum`.
- A writable artifact dir: `loot/<target>/raw/` for every raw response, `loot/<target>/REPORT.md` for findings.
- Ability to resolve DNS via DoH when the local resolver is unreliable.
- Discipline: hash mutable public state *before* and *after* testing.

## Steps

### 1. Artifact layout and state baseline

```bash
mkdir -p loot/<target>/raw
curl -s https://<target>/api/site-content -o loot/<target>/raw/site-content.before.json
sha256sum loot/<target>/raw/site-content.before.json | tee loot/<target>/raw/state.before.sha256
```

Every probe writes a file into `raw/`. The report cites files, not memory.

### 2. Headers and stack fingerprint

Collect full headers for each interesting path (`/`, `/admin`, a public API path, a bogus path):

```bash
for p in / /admin /api/site-content /does-not-exist; do
  echo "### $p"
  curl -sS -D - -o /dev/null "https://<target>$p"
 done | tee loot/<target>/raw/headers.txt
```

Record presence/absence of: `content-security-policy`, `x-frame-options` / `frame-ancestors`, `permissions-policy`, `strict-transport-security`, `x-content-type-options`, `referrer-policy`, `access-control-allow-origin`, cookie flags (`HttpOnly`, `Secure`, `SameSite`). Missing CSP/XFO on `/admin` is a clickjacking *candidate* — mark as untested-in-browser, not confirmed.

Note the `103 Early Hints` + `200` pattern; parse the final status, not the first line.

### 3. DNS and TLS without a local resolver

Use DoH JSON API to get A/AAAA/MX/TXT/NS/CNAME/CAA:

```bash
for t in A AAAA MX TXT NS CNAME CAA; do
  echo "--- $t"
  curl -s -H 'accept: application/dns-json' \
    "https://cloudflare-dns.com/dns-query?name=<target>&type=$t" | jq -r '.Answer[]? | "\(.type) \(.data)"'
 done | tee loot/<target>/raw/dns.txt
```

Missing MX/TXT/CAA and DNSSEC status are findings in their own right. Enumerate Cloudflare Pages aliases (`main.`, `dev.`, `staging.`, `preview-1.`, ... `<app>.pages.dev`) — all returning an identical `404` "Deployment Not Found" page means they are *not* separate deployments; say so explicitly to close the finding.

TLS: probe negotiated protocol/cipher and cert SANs/expiry with `openssl s_client -connect <target>:443 -servername <target> -tls1_2` and `-tls1_3`. Rejecting TLS 1.0/1.1 is expected; record cert validity window and wildcard SANs.

### 4. Route enumeration — defeat the soft-404 first

**This is the single most important step.** SPA hosts often return `200` with the homepage body for every unknown path. Any status-code-based discovery is invalid until proven otherwise.

Test:
```bash
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' https://<target>/does-not-exist
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' https://<target>/
```

If identical → enumeration must use **body hashing**, not status:

```bash
curl -s https://<target>/ | sha256sum   # baseline hash
for p in /admin /profile /tools /blog /contact /page /api /login; do
  h=$(curl -s "https://<target>$p" | sha256sum | cut -d' ' -f1)
  echo "$p $h"
done
```

A hash equal to baseline = soft-404. A different hash = real route (or real error page). Also confirm extension behavior (`/x.html` → `308` to `/x`).

### 5. API surface map and auth-gate matrix

Separate public from session-gated endpoints, then test each mutating endpoint without a cookie:

```bash
for m in GET POST PUT DELETE; do
  for p in /api/site-content /api/blogs/public /api/blogs /api/logs /api/admins /api/me /api/logout; do
    code=$(curl -s -o /dev/null -w '%{http_code}' -X $m "https://<target>$p")
    echo "$p $m -> $code"
  done
done | tee loot/<target>/raw/auth_matrix.txt
```

Interpretation rules that worked:
- `401 {"error":"Sesi berakhir..."}` = route exists, session-gated.
- `404 {"error":"Rute tidak ditemukan."}` = method/route not implemented (distinct message from soft-404).
- `401` uniformly across payload classes (`'`, `admin'--`, `' OR 1=1--`, null byte, non-string) = no SQLi signal; timing variance ~1 ms across payloads confirms.
- A `DELETE` returning `404` while `POST` returns `401` means the method is simply not routed — don't report as auth bypass.

Cookie/token tampering checks: send garbage, empty, SQLi-shaped, and `alg:none`-style JWT cookies; uniform `401` = no client-side trust. Also test `/api/logout` without a session (succeeds and clears cookie = low/expected).

### 6. CORS / Origin allow-list probing

Check ACAO on static HTML vs `/api/*` separately:

```bash
curl -s -D - -o /dev/null -H 'Origin: https://evil.example' https://<target>/api/site-content
curl -s -D - -o /dev/null -H 'Origin: https://evil.example' -X POST https://<target>/api/login
curl -s -D - -o /dev/null -X OPTIONS -H 'Origin: https://evil.example' -H 'Access-Control-Request-Method: POST' https://<target>/api/login
```

Then attempt bypasses: prefix (`https://<target>.evil`), userinfo (`https://<target>@evil`), port (`https://<target>:8443`), uppercase, `null`, and Host/X-Forwarded-Host spoofing:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Origin: https://evil' -H 'X-Forwarded-Host: evil' https://<target>/api/login
curl -s -o /dev/null -w '%{http_code}\n' -H 'Origin: https://evil' -H 'Host: evil' https://<target>/api/login
```

If the allow-list is static (Host/XFH spoof yields `403`), record that. `ACAO: *` on static HTML only is informational; on `/api/*` it would be serious.

### 7. Error-handling differential (`Origin: null` trick)

Malformed/absent `Origin` on mutating endpoints frequently crashes the origin check *before* routing, producing `500` on routes that are actually `404`. Use it as a route oracle:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X PUT https://<target>/api/nonexistent
curl -s -o /dev/null -w '%{http_code}\n' -X PUT -H 'Origin: null' https://<target>/api/nonexistent
```

`404` clean vs `500` with `Origin: null` proves the origin check runs first and throws. Report as a robustness/low-severity info leak (routing oracle), not as RCE-class.

Also check method handling: `HEAD` may return `404` while `GET` returns `200` — Cloudflare/Functions routing asymmetry worth noting.

### 8. Characterize rate limiting (per-username vs per-IP)

The distinction changes brute-force risk materially. Test sequentially, then in parallel, then cross-username:

```bash
# sequential on one username
for i in $(seq 1 10); do curl -s -o /dev/null -w '%{http_code} ' -X POST -d "username=probe_a&password=x" https://<target>/api/login; done; echo

# parallel distinct usernames
seq 1 30 | xargs -P 30 -I{} curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST -d "username=probe_{}&password=x" https://<target>/api/login | sort | uniq -c
```

Observed pattern to look for: same username → `401`×5 then `429` (per-username lockout); 30–40 parallel **distinct** usernames → all `401` (no per-IP limit). Capture the `429` body and confirm no `Retry-After` header:

```bash
curl -sS -D - -X POST -d 'username=admin&password=x' https://<target>/api/login
```

Wait out the lockout before retesting `admin`; use throwaway usernames for the rest of the engagement.

### 9. Request-size boundary (413)

Binary-search the accepted field length rather than guessing:

```bash
for n in 1000 2000 3000 4000 4096 4097; do
  u=$(printf 'a%.0s' $(seq 1 $n))
  echo "$n -> $(curl -s -o /dev/null -w '%{http_code}' -X POST -d "username=$u&password=x" https://<target>/api/login)"
done
```

Then narrow to the exact byte:

```bash
lo=3000; hi=4000
while [ $((hi-lo)) -gt 1 ]; do
  mid=$(((lo+hi)/2)); u=$(printf 'a%.0s' $(seq 1 $mid))
  c=$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "username=$u&password=x" https://<target>/api/login)
  if [ "$c" = "413" ]; then hi=$mid; else lo=$mid; fi
done
echo "boundary: $lo accepted, $hi rejected"
```

Report the exact boundary and note it is a platform limit (Pages Functions body size), not app logic.

### 10. Injection and XSS negative checks

- **SQLi:** identical `401` for `'`, `admin'--`, `' OR 1=1--`, null byte, and non-string types; flat timing → negative. If a timing payload is possible (`randomblob(...)`), confirm no measurable delta.
- **Reflected XSS:** inject a marker into every query param and form field, grep the response for it. Zero reflections = negative.
- **Stored XSS:** inspect the renderer for escaping and URL sanitization (`safeUrl` blocking `javascript:`); note that CMS-driven fields require a session and mark as untested, not safe.

```bash
grep -o 'data-cms="[^"]*"' index.html | sort -u
grep -n '_honey\|novalidate\|cf-honey' index.html   # honeypot / client-only validation
```

A hidden `_honey` field + `novalidate` indicates client-side-only contact validation and a honeypot — note bot-protection design, and that the contact destination is unpublished (so no email exfil surface).

### 11. Source/artifact leak sweep

```bash
for p in /.git/config /.env /_worker.js /wrangler.toml /schema.sql /app.js.map /backup.zip; do
  echo "$p -> $(curl -s -o /dev/null -w '%{http_code} %{size_download}' https://<target>$p)"
done
```

Beware: SPA soft-404 returns `200` HTML for all of these. **Hash the body** and compare to the homepage baseline (step 4) before declaring a leak. All matching baseline = negative.

### 12. Integrity check and report

```bash
curl -s https://<target>/api/site-content -o loot/<target>/raw/site-content.after.json
sha256sum loot/<target>/raw/site-content.after.json
diff <(jq -S . raw/site-content.before.json) <(jq -S . raw/site-content.after.json) && echo "state unchanged"
```

Report structure that worked: a table of `Category | Verdict`, then per-category evidence pointing at `raw/` filenames. Explicitly list **Untested** items (session-only SQLi, stored XSS via CMS, realistic brute force) and state that Untested ≠ Safe. Disclose any testing that exceeded scope (e.g., hundreds of fake-credential POSTs, transient `429` on a real username) in a "state integrity" note.

## Verification

- Route map is valid only if every discovered path's body hash differs from the soft-404 baseline hash.
- Auth-gate results are valid only if the `404` error message differs from the soft-404 HTML body.
- Rate-limit conclusion requires both a sequential single-username run *and* a parallel distinct-username run.
- Every reported finding must have a corresponding file in `raw/` and a reproducible one-liner in the report.
- Before/after hash of public mutable state must match; if not, disclose.

## Pitfalls

- **Soft-404 invalidates status-based enumeration.** Always hash bodies. This is the #1 source of false positives (fake `.git`/`.env` "leaks") and false negatives.
- **`Origin: null` masks `404` as `500`.** Route oracles must be re-run with a clean request before concluding a route exists.
- **`HEAD` ≠ `GET`** on Functions routes; don't infer GET support from HEAD (or vice versa).
- **Rate limiting poisons later tests.** Once a username is locked, all subsequent probes on it return `429`; use fresh usernames and re-baseline with a single clean request after any burst.
- **Parallel vs sequential bursts give different results** (5-then-429 sequential; 30–40 parallel all-401) — run both, or you will mislabel per-IP limiting.
- **Host/SNI spoofing is blocked at the edge.** `Host: evil` yields an edge `403` HTML page before the app sees it; don't confuse with app-level rejection.
- **`103 Early Hints`** appears before the real status; parse the final response line.
- **Client-only validation** (`novalidate`, honeypot `_honey`) is not a server-side control; verify server behavior separately before reporting.
- **Don't over-claim missing headers.** Absent CSP/XFO is a clickjacking *candidate* until demonstrated in a browser.
- **Long-running bursts have side effects** (account lockout, log noise, D1 writes). Record and disclose them; keep the before/after state hash.
