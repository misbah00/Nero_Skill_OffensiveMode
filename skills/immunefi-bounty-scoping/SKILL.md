---
name: "immunefi-bounty-scoping"
description: "Use when triaging an Immunefi-style bug bounty program (a staking/cluster protocol and similar) to convert the Rules/Impacts text into an eligibility checklist, reward math, and a repo attack-surface map before hunting for vulnerabilities."
tags: ["bug-bounty","immunefi","smart-contracts","scope-analysis","recon","solidity","eligibility"]
source: "auto"
created: "2026-12-19T15:00:54.765Z"
updated: "2026-12-19T15:00:54.765Z"
---
# Immunefi Bug Bounty Scoping (reward math + eligibility traps)

## When to use

- A user asks "how do I find a vulnerability in <project>" for a target that runs an Immunefi (or similar) bounty.
- You need to decide whether a bug is worth writing up: payout ceiling vs. floor, aggregate pool cap, and whether the finding is already excluded as a known issue.
- You are about to spend time on a Solidity repo and want to avoid work that is dead on arrival (documented behavior, audited-but-unfixed issues, non-primitive assets).

Do **not** start code review until the reward math and exclusion list are written down. The terms change what is worth hunting.

## Prerequisites

- Browser with navigation + rendered snapshot tools (Immunefi scope tables render client-side; raw HTTP fetch of the bounty page is not enough).
- `git`, and read access to the target org (public repos are the norm).
- A separate clone directory for the target. Never clone a target repo into an unrelated working repo.
- The program's own site / docs URL (for the "documented behavior" exclusion sweep).

## Steps

### 1. Pull the three Immunefi pages, rendered

Program overview, scope, and rules live on different paths:

```
https://immunefi.com/bug-bounty/<slug>/
https://immunefi.com/bug-bounty/<slug>/scope/
https://immunefi.com/bug-bounty/<slug>/information/
```

For each: `browser_navigate` then `browser_snapshot`. The snapshot gives you link targets (the repo link on the scope page points at the org's GitHub), which you need to find the source tree. Record from `scope/`:

- Max bounty, PoC required (yes/no), KYC required, Vault/escrow type.
- Assets in scope (count + addresses), plus any "Primacy of Impact" entry (which means the asset list is not exhaustive for that impact class).
- Funds at risk figure.
- Impacts in scope table (count + rows).

### 2. Convert the Rules text into a piecewise reward function

Most programs use the shape "N% of funds directly affected, floor F, ceiling C". Add the breakpoints.

Worked example: Critical smart-contract = 10% of funds directly affected, floor $50,000, ceiling $250,000.

```
funds_affected <  $500,000    -> $50,000   (floor binds, F/N)
$500,000 .. $2,500,000        -> 10% linear
funds_affected >  $2,500,000   -> $250,000  (ceiling binds, C/N)
```

Then compare with the published "Funds at risk": if 10% of funds-at-risk exceeds the ceiling, the ceiling binds for essentially every fund-touching Critical. That tells you the marginal effort is in *classifying* the impact correctly, not in maximizing drained value beyond the breakpoint.

Also extract the **valuation timestamp** (usually the report submission date/time, not payout date). Note it explicitly — a report is priced at submission.

### 3. Check the aggregate token pool against the ceiling

Many programs cap the whole pool in project tokens rather than USD.

```
pool_usd ≈ token_amount × token_price_at_submission
```

If `pool_usd < ceiling`, the pool — not the per-report ceiling — is the real limit, and late submissions get whatever is left. State both numbers; this is a genuine gap many researchers miss.

### 4. List every eligibility-killing clause as a hard gate

The Rules block is where reports die. Write these as a checklist, not prose:

| Clause | Practical gate |
|---|---|
| Repeatable attack limitation | Only the **initial** attack vector pays. "Loop it 100×" is not a multiplier. Upgradable/pausable/killable status does not change this. |
| Exclusions based on previous audits | Any issue in a published audit report is ineligible — **even if unfixed**. |
| Documentation exclusion | Anything described on the project docs site is ineligible. |
| Branch exclusion | "Any branch of the specified repository" — known issues are not only on `main`. |
| PoC requirement | Functional PoC is a condition precedent for Critical/High/Medium/Low smart-contract reports; non-compliant PoC = zero reward, not reduced reward. |
| Disclosure embargo | No public disclosure before the grants committee authorizes it. |
| KYC / sanctions / privileged-address rules | Check the information page; centralized admin-key abuse is usually out of scope. |

The audit + docs + all-branches exclusion is the single most expensive clause: it means a candidate must be searched against the 
known-issue corpus *before* you write a PoC.

### 5. Turn "Impacts in scope" into proof obligations

Each row is a required demonstration, not a theme. Typical rows and what the PoC must show:

- Direct theft of user funds (at rest / in motion) → balance delta in attacker address, on a fork, from the vulnerable contract.
- Permanent freezing of funds → state proves no withdrawal path ever succeeds (not merely "I can grief once").
- Protocol insolvency → sum of liabilities > sum of assets in the accounting model.
- Unclaimed-yield theft/freeze → same as above but limited to the yield bucket.

Use the row's own wording in the final severity argument; adjudicators grade against that table.

### 6. Map the repo (recon only, do not hunt yet)

```bash
git clone https://github.com/<org>/<repo> loot/<slug>/repo
```

Then enumerate the tree via GitHub URLs or local clone:

```
<repo>/README.md
<repo>/contracts/
<repo>/contracts/modules/
<repo>/contracts/audits/      # or docs/; find where audit reports live
```

For modular/oracle-storage designs (this shape), each module under `contracts/modules/` is an entry point but shared state lives in central storage libraries. Enumerate modules, then confirm by reading source which storage contract each module reads — do not assume per-module isolation.

On GitHub, navigate directly to the subdirectory URLs (`.../tree/main/contracts`, then `.../tree/main/contracts/modules`) rather than relying on one giant snapshot; snapshot output is truncated and links get cut off.

### 7. Build the known-issue register before any hunting

```bash
git branch -r                      # exclusion covers ALL branches
ls contracts/audits docs 2>/dev/null
```

Scrape the docs site for behavior the code documents about itself. For each audit finding record: title, severity, file/function, status (fixed/unfixed). Unfixed findings still block a reward per the exclusion clause — list them anyway as "banned".

### 8. Invariant-first candidate generation

Per module, write the accounting invariants the code must preserve:

- balance conservation: sum of cluster balances == contract ETH/token balance minus accounted fees
- fee index monotonicity
- no-negative cluster balance after any sequence of deposit/withdraw/liquidate
- operator fee accrual bounded by deposited funds

Check whether the team already fuzzes these (an `echidna`/invariant test dir and a test runner in the repo). If a harness exists, treat it as baseline: your candidate is interesting only when it breaks an invariant the harness does **not** cover.

### 9. Gate before writing the PoC

Run every candidate through the register (step 7), the exclusion checklist (step 4), and the proof obligation (step 5). Only candidates that pass all three get a PoC. PoC format: reproducible against a mainnet fork at a pinned block, explicit before/after balances, single initial vector (no multiplier framing).

### 10. Severity and payout estimate

Plug funds-affectable into the piecewise function from step 2, then take `min(per_report_payout, remaining_pool_value)`. Report the estimate with the caveat that "funds directly affected" is adjudicated by the program, and that adjudicators can narrow it to funds actually reachable in the vulnerable contract.

## Verification

Before you tell a user the target is worth pursuing, confirm:

- [ ] Scope page snapshot shows asset addresses and impact count (not a login wall).
- [ ] Reward function has both breakpoints computed from the Rules text, not assumed.
- [ ] Pool cap converted to USD and compared with the ceiling.
- [ ] Valuation timestamp identified.
- [ ] Exclusion gates written as a checklist covering audits, docs, **all branches**, repeatable attacks, PoC, disclosure embargo.
- [ ] Repo tree enumerated; module entry points listed from actual files.
- [ ] Known-issue register exists before any PoC work starts.

## Pitfalls

- **Marketing numbers ≠ scope numbers.** The project site's TVL/validator counts were internally inconsistent across sections ($15B+ vs $16B+, 120k vs 69k). Use the program page's "Funds at risk" for reward math; treat site copy as unverified claims.
- **"Unfixed" does not mean eligible.** The exclusion clause covers audit findings that remain unfixed. This is the most common wasted-effort trap.
- **Branch blindness.** Checking only `main` misses the clause's full reach.
- **PoC as optional.** For smart-contract scopes it is a condition precedent across every severity, including Low. No PoC, no partial payout.
- **Counting exploit iterations.** Repeatable-attack clauses pay the initial vector only, regardless of upgradability/pausability.
- **Snapshot truncation.** Long GitHub pages get cut mid-link; navigate to the specific subdirectory path and re-snapshot.
- **Client-rendered scope tables.** A plain fetch may return HTTP 200 with no asset/impact data; always snapshot after navigation.
- **"Funds at risk" is not the payout.** It only feeds the percentage formula; ceiling and pool cap still apply.
- **Plan ≠ findings.** A scoping session produces a register and a target list, not a vulnerability. Say so plainly rather than implying coverage.
- **Language.** Answer in the user's language (the session was Indonesian) but keep quoted clause names in English so they can be matched to the program page.
