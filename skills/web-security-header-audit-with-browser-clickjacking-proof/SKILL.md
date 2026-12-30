---
name: "Web Security Header Audit with Browser Clickjacking Proof"
description: "Use when auditing HTTP security headers, CORS/Origin handling, clickjacking exposure, and cache/access-control behavior of a web target and producing an evidence-backed report."
tags: ["security-headers","clickjacking","cors","origin-parsing","recon","reporting","cloudflare-pages"]
source: "auto"
created: "2026-12-18T19:20:13.402Z"
updated: "2026-12-18T19:20:13.402Z"
---
## When to use

When asked to assess a web application's HTTP security headers end-to-end: missing XFO/CSP/HSTS, CORS/Origin allow-list behavior, clickjacking feasibility (with browser proof), header-injection/open-redirect classes, cache/cookie posture, and header-based access-control spoofing. Works especially well against Cloudflare Pages / edge-fronted apps where `/cdn-cgi/*` and edge error pages behave differently from origin responses.

## Prerequisites

- Target base URL and a small authenticated/anonymous route inventory (HTML pages, `/admin`, `/api/*`, assets, redirects, soft-404s).
- `curl`, `python3`, `grep`, `sha256sum`.
- Browser tooling for the clickjacking proof: `browser_navigate`, `browser_wait`, `browser_snapshot`.
- A local static server (e.g. python http.server) to host a same-machine iframe test page when browser tooling cannot run arbitrary JS.
- A working evidence directory, e.g. `loot/<target>/raw/headers/canon/` and `loot/<target>/HEADERS.md`.

## Steps

### 1. Capture a baseline state hash first

Pick one cheap, read-only endpoint and hash it before and after all probing so you can prove the assessment was non-destructive:

```bash
curl -sS https://TARGET/api/site-content | sha256sum
```

Record the digest in the report and re-check at the end.

### 2. Build a route × header matrix (the core artifact)

Enumerate a canonical route list (HTML pages, admin, assets, API GET/POST/DELETE/OPTIONS, redirects 301/308, wrong host, wildcard host, soft-404s) and assert per response:

- status code
- `strict-transport-security`, `content-security-policy`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, `permissions-policy`, `cross-origin-resource-policy`, `cross-origin-opener-policy`, `cross-origin-embedder-policy`, `access-control-allow-origin`, `access-control-allow-credentials`, `vary`, `cache-control`, `etag`

Write a small Python or bash harness that emits a tab-separated matrix and save it as `raw/headers/canon/matrix.tsv`. Avoid brittle inline one-liners with nested parens; keep the route list in a JSON/py file instead (see Pitfalls). Then aggregate presence/absence into a single table: which headers are present on HTML, on assets, on `/api/*`, on 4xx/5xx, and on edge error pages.

Key checks while reading the matrix:
- Is `X-Frame-Options` or CSP `frame-ancestors` present anywhere?
- Is HSTS sent on the `301 http→https` response itself?
- Are `nosniff` / `Referrer-Policy` present on HTML/assets but oddly missing on `/api/*`?
- Does `ACAO: *` appear on HTML/assets, and is `ACAC` ever present? (`*` without credentials is informational, with `ACAC` it is a finding.)

### 3. Static feasibility of clickjacking

For the sensitive UI (usually `/admin`), pull the HTML and check:

```bash
grep -nE '<script|<iframe|onclick=|onload=|style=' admin.html
grep -nE 'contentSecurityPolicy|theme.customCss|customJs' admin.html   # injection points for any future CSP
curl -sS https://TARGET/admin/assets/js/effects.js | head -50   # look for window.top / frameElement frame-busters
```

Record: external origins referenced (fonts, CDNs), count of inline `<script>` blocks and inline handlers/styles, and whether any frame-busting JS exists. This determines CSP feasibility and whether framing is a real finding.

### 4. Dynamic clickjacking proof in a real browser

Serve a minimal local page that frames the target and reports whether the child loaded:

```html
<iframe id="f" src="https://TARGET/admin" width="1000" height="800"></iframe>
<script>
  document.getElementById('f').onload = () => { document.title = 'framed-ok'; };
</script>
```

If the browser tool cannot run inline screenshots reliably, navigate to the local probe and use wait + snapshot to confirm the title/status and that the frame content rendered. Capture a screenshot of the rendered admin shell inside the frame (`browser_snapshot` state, then copy the screenshot into evidence as `raw/clickjack_admin_proof.png`). Confirm the parent can read the frame's load state — that plus the absence of XFO/`frame-ancestors` and absence of frame-buster JS is the MEDIUM-severity proof.

### 5. Check whether JSON/script endpoints are abusable

Serve a probe page that loads a JSON API response via `<script src>` and records whether `onerror` fires and whether any global was defined. This distinguishes usable JSONP-style hijacking (would need reflection/valid JS) from a harmless parse error. Combine with a `GET` with `Accept: text/html` to the API to confirm content-type is still `application/json` and not HTML-reflected.

### 6. CORS and Origin allow-list testing

First find the accepted origin(s): send requests from the legitimate origin, then vary host and scheme, using a **fresh username each attempt** to avoid rate-limit contamination:

- `https://TARGET` → expect accepted (401 on an authed endpoint means the Origin passed)
- `http://TARGET` → note whether accepted
- `https://www.TARGET`, port variants (`:80`, `:443` swapped), sibling subdomains, host-is-suffix (`TARGET.evil-origin.example`) → expect 403
- bypass shapes: `https://TARGET@evil`, `https://evil#@TARGET`, Unicode/uppercase scheme, trailing dot, `//evil`, backslash, `?x=`
- header spoofing: `X-Forwarded-Host`, `X-Host`, absolute-URI request target, SNI/Host mismatch

Treat 403 as rejected, 401 as accepted. If you see 429, stop and re-run with a unique identifier; 429 is not a verdict.

### 7. Origin parser edge cases (malformed origins)

Send deliberately malformed `Origin` values to mutation endpoints, OPTIONS, and a nonexistent route:

- `Origin: null`, `Origin: NULL`, `Origin: http://`, whitespace-only, duplicate `Origin` headers
- observe 500s → evidence of an unhandled parse error before URL validation

Document status, body, and which methods/routes trigger it. This is typically a LOW informational finding (availability/alerting noise), but it is worth reporting distinctly from CORS bypass results.

### 8. Remaining header-adjacent checks

- **Open redirect / header injection:** `X-Forwarded-Host`, `X-Host`, `//evil`, `\evil`, `%2F%2Fevil`, `?x=`, CRLF in query (`%0d%0aSet-Cookie`, `%0aLocation`). Verify the `Location` header is not quoted from request input and query is encoded.
- **Request smuggling shape:** conflicting `Content-Length` + `Transfer-Encoding`.
- **Header-based access control:** spoof `X-Forwarded-For`, `X-Real-IP`, `X-Originating-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-Admin` and confirm responses stay 401 and `/admin` body is unchanged.
- **Cache & cookies:** `Cache-Control: no-store` on all `/api/*`; cookie flags (`HttpOnly`, `SameSite=Strict`, `Secure`, `Max-Age=0` on logout); web-cache-deception shapes like `/admin/x.css`.
- **Methods & indexing:** `HEAD` vs `GET` status mismatch, `OPTIONS /` CORS headers, `robots.txt` soft-404, `/admin` lacking `X-Robots-Tag`/meta robots.
- **Edge surface:** fetch `/cdn-cgi/trace`, `/cdn-cgi/rum`, and edge error pages (403 error 1000, 400, 530) separately — the edge may send a different header set (and HSTS may still be absent there).

### 9. Write the report

Produce `loot/<target>/HEADERS.md` with:
- per-category verdict table: Positif (finding) / Negatif (tested, absent) / Untested — with one-line evidence each
- concrete remediation order, typically: (1) `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'`, (2) HSTS with preload consideration, (3) validate/duplicate-Origin handling before `new URL()` to avoid 500s, (4) CSP for inline handlers, (5) consider Permissions-Policy/COOP/CORP
- evidence paths for the matrix, raw captures, and clickjacking screenshot

Update the umbrella `REPORT.md` verdict table to point at the header results so the engagement stays consistent.

## Verification

- Re-run the baseline hash: must equal the pre-assessment digest (`sha256sum` of the read-only endpoint).
- Matrix file exists and covers every route with a non-empty status.
- Clickjacking proof: screenshot shows the sensitive UI rendered inside the iframe, and the parent read the load state.
- CORS verdicts each have a recorded status code with no 429 ambiguity.
- Report verdict table has no category left with an empty Positif/Negatif/Untested column.

## Pitfalls

- **Rate limiting masks results:** rapid repeats return 429 and look like "not accepted". Use a fresh username/session per allow-list attempt and re-run any 429 row.
- **`Origin: null` / malformed origins cause 500s** on OPTIONS and mutation routes — these are parser crashes, not CORS bypasses; report separately and do not claim origin bypass from a 500.
- **Brittle inline harnesses:** long inline Python `-c` with nested tuples/parens breaks (`SyntaxError: closing parenthesis ')' does not match ...`). Put route lists and per-route options in a JSON or standalone script file.
- **Wrong-host / wildcard host** and **soft-404 pages** all return 200/404 with the homepage or admin shell; don't mistake a soft-404 body for a real page. Check body identity/status.
- **`HEAD` may 404 while `GET` is 200** — record the discrepancy rather than assuming a broken route.
- **Edge vs origin headers differ.** Cloudflare edge error pages (`/cdn-cgi/*`, 403/400/530) can carry a different set than app routes; assess both.
- **`ACAO: *` on HTML/assets without `ACAC` is not a credentialed CORS finding**; verify `ACAC` is never sent before escalating.
- **Clean up the local test server** (`kill` the http.server on the probe port and confirm connection refused) so no listener is left behind, and copy the screenshot into the evidence tree before the browser session ends.
- **Do not run real-credential overlay/drag-drop clickjacking** as part of the header audit; note it as untested.
