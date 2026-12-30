# Nero_Skill_OffensiveMode

The **offensive-mode** skill set for [Nero](https://github.com/misbah00/Nero) — 24 reusable
workflows for authorized security assessments: recon, evidence handling, exploitation proof,
reporting, smart-contract auditing, and Android dynamic analysis.

Each skill is a single `SKILL.md` with YAML front matter (`name`, `description`, `tags`) and a
body that states when to use it, prerequisites, numbered steps, verification, and pitfalls.

> **Authorized testing only.** These skills assume you have written authorization or a published
> scope for the target. They document *how* to test and *how to prove* a result; they are not a
> licence to test anything.

## Install

Nero loads skills from `~/.nero/skills/<profile>/<slug>/SKILL.md`. The `offensive` profile is the
only one that sees these.

```bash
git clone https://github.com/misbah00/Nero_Skill_OffensiveMode.git
mkdir -p ~/.nero/skills/offensive
cp -r Nero_Skill_OffensiveMode/skills/* ~/.nero/skills/offensive/
```

Verify:

```bash
ls ~/.nero/skills/offensive | wc -l     # expect 24
```

Then make sure Nero is running the offensive profile:

```bash
nero config set profile offensive
# or per-session: NERO_PROFILE=offensive nero
```

Skills are scoped per profile: the `dev` and `defensive` profiles will not see them, and
`create_skill` refuses to write into a profile other than the active one.

## What is inside

24 skills, grouped by what they are for.

### Evidence and engagement state

| Skill | What it covers |
|---|---|
| `offensive-evidence-ledger` | The standard `loot/<target>/` layout (`raw/`, `findings/`, `evidence/`, `orig/`, `manifest.json`), the capture → finding → link → verify workflow, SHA-256 integrity checks, and the `CHANGES.md` rollback rule. Every claim must point at a file that can be re-proved. |
| `dual-graph-engagement-state` | Structured engagement state instead of ad-hoc notes: the global **Asset Graph** (`root_domain → subdomain → ip → service → app → endpoint`, deterministic dedup) and the per-task **Exploration Graph** (`goal \| intent \| fact \| finding \| hint` nodes, `spawns \| derived_from \| yields \| proves \| blocks` edges, anchors, coverage, cross-worker trace search) via the `nero-evidence` MCP server. |

### Recon (read-only)

| Skill | What it covers |
|---|---|
| `readonly-recon-findings-ledger` | Passive/read-only recon that keeps findings, **negative** results, evidence and an untested backlog consistent. Negatives get their own files — that is what proves coverage. |
| `readonly-recon-posture-and-cve-triage` | Low-impact recon plus an honest answer on whether anything maps to a CVE: CORS posture, header posture, fingerprinting, DNS. |
| `recon-finding-report-pipeline` | Raw probe output → `findings/F-NN-*.md` → `REPORT.md` verdict map → `UNTESTED.md` gap list, with every number traceable to a file. |
| `external-recon-sweep-with-evidence-backed-reporting` | Per-host DNS/HTTP/TLS/header matrices, per-finding files, and a report where every claim traces to a raw artifact. |
| `web-recon-to-verified-findings-report` | External attack-surface recon turned into verified, severity-rated findings: subdomain enumeration, TLS, dangling CNAME, nuclei/nmap output. |
| `web-security-header-audit-with-browser-clickjacking-proof` | HTTP security headers, CORS/Origin allow-list behaviour, clickjacking feasibility with a browser proof, cache/cookie posture, header-based access-control spoofing. |
| `cloudflare-pages-spa-api-black-box-assessment` | Black-box assessment of a Cloudflare Pages + Functions SPA with a custom `/api` backend: route mapping, auth gates, origin allow-lists, rate limiting, error differentials — without tripping soft-404s. |
| `cf-challenged-recon-render-proxy-cpanel-brute-force` | Reading content behind a Cloudflare Managed Challenge via a render proxy, and cPanel/WHM login testing without hydra while detecting per-IP firewall blocks. |
| `chromium-electron-version-fingerprinting-and-cve-mapping` | Determine which Chromium build an Electron app actually ships and map it against known Chrome CVEs. |

### Exploitation and proof

| Skill | What it covers |
|---|---|
| `active-web-exploitation-and-proof` | Confirming a vulnerability class (SQLi, command injection, file upload/RFI, XSS, SSRF, auth bypass) and producing a reproducible proof with captured evidence. Includes sqlmap confirmation and verdict calibration. |
| `auth-bypass-and-session-attacks` | Login, session, JWT, CORS, CSRF, IDOR and role/access-control boundaries. Proves CSRF/CORS with two distinct origins plus an OPTIONS preflight, not a single header. |
| `mysql-injection-and-database-pivot` | From confirmed SQLi to scoped extraction, privilege assessment and a controlled database pivot — with evidence and rollback. |
| `post-exploitation-and-lateral-movement` | After initial access: privilege escalation, credential harvesting, persistence assessment, lateral movement, clean rollback with evidence hashes. |
| `closing-untested-pentest-items-with-poc-evidence-and-verdict` | Converting an "untested/assumed" backlog into confirmed findings (or negatives) with reproducible evidence, and updating the report verdict tables without corrupting the engagement docs. |
| `pentest-untested-category-closure-finding-write-up` | Systematic closure of cheap-to-test categories: subdomain takeover, CORS, rate limits, cookie/framing headers, SRI, Firebase rules, error disclosure — with `positif` / `negatif` / `belum diuji` verdicts. |

### Smart contracts

| Skill | What it covers |
|---|---|
| `immunefi-bounty-scoping` | Turning a bug-bounty program's Rules/Impacts text into an eligibility checklist, reward math, and a repo attack-surface map before hunting. |
| `solidity-bug-bounty-audit-exclusion-hotfix-recon` | Mapping prior audit findings to exclusion-clause eligibility, and mining post-audit hotfixes for residual risk. |
| `upgradeable-solidity-audit-accounting-access-control-triage` | Auditing a delegatecall proxy + module protocol: accounting invariants, access control, reentrancy, upgrade initializers. |

### Network and environment

| Skill | What it covers |
|---|---|
| `warp-socks-pool-ip-rotation` | Building a free, rootless Cloudflare WARP SOCKS5 pool with rotating egress IPs. |
| `warp-socks5-pool-for-per-ip-block-bypass` | Using that pool when a per-IP firewall block (cPHulk/CSF) stops testing: endpoint probing, pool manager, retry accounting, burn detection. |
| `waydroid-host-readiness-assessment-for-android-dynamic-analy` | Checking whether a Linux host can run Waydroid and enumerating exactly which prerequisites are missing. |
| `waydroid-android-dynamic-testing-bring-up` | Bringing up or repairing a Waydroid/Lineage x86_64 Android container: adb authorization, `am start`, install/pull, screenshots, root frida-server + Java hooking. |

## How a skill is structured

```markdown
---
name: "skill-slug"
description: "Use when ... — one sentence on the trigger."
tags: ["recon","cors","reporting"]
---

# Title

## When to use
## Prerequisites
## Steps
## Verification
## Pitfalls
```

Nero injects the `description` into the prompt so the agent can pick the right skill, then loads
the body when it decides to use it.

## Sanitisation

The published copies were edited before release:

- Real engagement targets, hostnames and client identifiers were replaced with neutral
  placeholders (`example.com`, `example.co.id`, `target.tld`, `host.tld`).
- Specific egress IPs and per-target header names were generalised.
- Audit finding prefixes and contract file names were renamed to generic ones.
- No credentials, tokens, cookies or personal paths are present.

The workflows themselves are unchanged.

## Related

- [misbah00/mcp](https://github.com/misbah00/mcp) — the `nero-evidence` MCP server (20 tools) and
  the evidence CLI/proxy that several of these skills call.
- [misbah00/Nero](https://github.com/misbah00/Nero) — the agent that loads these skills.

## License

MIT
