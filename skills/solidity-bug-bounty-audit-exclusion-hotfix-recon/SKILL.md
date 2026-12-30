---
name: "Solidity Bug Bounty Audit-Exclusion & Hotfix Recon"
description: "Use when auditing a Solidity/DeFi target for a bug bounty or security review and you must (a) map prior audit findings to exclusion-clause eligibility and (b) mine post-audit hotfixes for residual risk."
tags: ["solidity","smart-contract","bug-bounty","audit-reports","pdftotext","git-archaeology","defi","recon"]
source: "auto"
created: "2026-12-19T15:22:57.112Z"
updated: "2026-12-19T15:22:57.112Z"
---
# Solidity Bug Bounty: Audit-Exclusion & Hotfix Recon

A repeatable method for turning a protocol's prior audit PDFs and post-audit git history into a shortlist of *eligible* attack surface. The goal is to answer two questions fast:

1. Which findings are already **Acknowledged/Mitigated** (usually excluded from bounty scope, so not worth chasing)?
2. Which **post-audit hotfixes** point at areas the auditors missed (high-value leads)?

## When to use

- You are hunting a DeFi/Solidity protocol (e.g. staking, DVT, restaking) that ships `contracts/audits/*.pdf` and uses a bug-bounty program with a "prior audits / known issues" exclusion clause.
- A recent release or hotfix landed **after** the last audit and you want to find the bug that slipped through.
- You need to confirm a candidate bug is *not* one of the acknowledged findings before investing in a PoC.

## Prerequisites

- Full clone **with tags and history** (`git log`, `git tag` work). Shallow clones break commit lookups.
- `pdftotext` (poppler-utils). Confirm with `pdftotext -v`.
- `grep`/`rg`, `wc`.
- The project's test runner (Hardhat/Mocha in this class of repo) and package manager; check `package.json` / `Justfile` for the actual invocation.

## Steps

### 1. Inventory the audits
```bash
ls -la contracts/audits/
```
Note each file's date and version in the name (e.g. `2026-04-10_Quantstamp_v2.0.0.pdf`). The newest report is the most relevant for exclusion analysis.

### 2. Extract text from every PDF
```bash
for f in contracts/audits/*.pdf; do
  pdftotext "$f" "${f%.pdf}.txt"
done
```
This works on Quantstamp-style reports. Record the tool version printed by `pdftotext -v` for reproducibility.

### 3. Sanity-check extraction
```bash
for f in contracts/audits/*.txt; do echo "$f: $(wc -l < "$f") lines"; done
```
A report that yields only a handful of lines means the PDF is image-based and needs OCR; otherwise proceed.

### 4. Parse the findings summary table
Audit summaries list severity counts and status. Grep for the status vocabulary and the finding-ID block:
```bash
grep -nE "Fixed:|Acknowledged:|Mitigated|Total Findings|High severity|Medium severity|Informational" contracts/audits/<newest>.txt
```
Typical header line: `Total Findings ... Fixed: 10 Acknowledged: 9`. That tells you how many items are effectively unfixed.

### 5. Build a finding-ID -> title -> severity -> status map
List the finding rows (AUD-1, AUD-2, ...) with their titles and status badges:
```bash
grep -nE "^[A-Z]{2,}-[0-9]+|• (High|Medium|Low|Informational)" contracts/audits/<newest>.txt
```
Rule of thumb for exclusion analysis: **`Acknowledged` and `Mitigated` = client accepted the risk / not fully fixed = usually ineligible under bounty exclusion clauses.** `Fixed` = patched, so the bug is gone in the audited commit.

### 6. Read the detail sections for anything touching your target area
```bash
sed -n '<start>,<end>p' contracts/audits/<newest>.txt
```
Pull full text around each finding ID you care about (e.g. EB/vUnit, liquidation, migration) to understand the exact code path the auditors examined.

### 7. Identify the audited commit and what changed since
```bash
git tag --list 'v*'          # releases incl. the audited version
git log --oneline -40
```
If the report names a commit hash, try `git show <hash>`. In shallow/mirrored repos this can fail (see Pitfalls). Fall back to the audited **tag** and diff forward from it.

### 8. Hunt post-audit hotfix commits (highest-value leads)
Scan commit subjects after the audited tag for words like `hotfix`, `fix:`, `guard`, `migration`:
```bash
git log --oneline <audited-tag>..HEAD | grep -iE "hotfix|fix:|guard|migrat|deploy"
```
A `hotfix ... guards` commit dated *after* the audit is a strong signal: the auditors did not catch it, so sibling paths may still be vulnerable.

### 9. Read the hotfix diff and its attestation artifact
```bash
git show <hotfix-commit>
```
Also read deployment attestations that accompany hotfixes (they name exactly which modules were swapped and why):
```bash
cat deployments/mainnet/hotfix-deployment-attestation.json
```

### 10. Pin down the exact guard and search for unguarded siblings
The hotfix often patches only one condition. Grep the contracts for the guard and nearby logic:
```bash
grep -rn "validatorCount == 0" contracts/
grep -rn "vUnits" contracts/modules contracts/libraries
```
If the fix only clears state when `validatorCount == 0`, check every other branch that mutates the same storage (`add`, `remove`, `liquidate`, `migrate`) for a missing guard. Those sibling paths are prime candidates.

### 11. Establish a green baseline
Run the project's test suite (Hardhat/Mocha — check `package.json` scripts or `Justfile`) and record the pass count (e.g. `593 passing`). A known-good baseline is required before you start modifying state or writing a PoC.

### 12. Cross-reference the candidate against acknowledged findings
Before writing an exploit, confirm your candidate is not literally AUD-4 / AUD-18 / etc. in the report. If it is an `Acknowledged` item, it is excluded and should be dropped.

## Verification

- Every PDF produced a plausible `.txt` (hundreds/thousands of lines, not ~0).
- Summary-table grep reproduces the report's own counts (e.g. `21 findings`, `9 Acknowledged`, `2 High Fixed`).
- `git log <tag>..HEAD` shows you the post-audit window; hotfix commits are listed with dates.
- The hotfix diff shows the guard you then grep for in the source.
- Baseline test suite passes before any experimentation.
- Your candidate maps to an **unfixed** area and is **not** an acknowledged finding.

## Pitfalls

- **pdftotext tables are messy.** Finding tables split across many lines; a single grep misses rows. Grep multiple keywords (`Acknowledged`, `Mitigated`, `Fixed`, severity words) and cross-check counts against the executive summary.
- **Reported commit hash may not resolve.** `git show fcfde8c` can return `fatal: Not a valid object name` when the clone is shallow or the hash belongs to a different history. Don't trust the hash — anchor on the audited **tag** and diff forward, and correlate with PR numbers in commit messages.
- **`Acknowledged` is not `Fixed`.** Acknowledged = client accepted residual risk. Under most bounty exclusion clauses these are ineligible; treat them as out of scope, not as free bugs.
- **Hotfixes are surgical.** The patch may only cover `validatorCount == 0` (or one module) while sibling branches remain unguarded — always enumerate all paths mutating the same storage (add/remove/liquidate/migrate).
- **Truncated tool output hides context.** Long `sed`/`git show` output gets cut; read targeted line ranges instead of dumping entire files.
- **Don't skip the baseline.** Modifying contracts or tests without a recorded pass count makes it impossible to tell a real regression from a pre-existing failure.
- **Version drift.** The newest audit (v2.0.0) may not match current `HEAD`; always confirm which version the findings apply to before declaring a bug "unfixed."
