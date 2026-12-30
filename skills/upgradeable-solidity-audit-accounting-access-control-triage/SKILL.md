---
name: "Upgradeable Solidity Audit: Accounting & Access-Control Triage"
description: "Use when auditing or re-auditing a proxy/module Solidity protocol (e.g. staking/cluster contracts) to triage prior findings and systematically probe accounting invariants, access control, reentrancy, and upgrade initializers."
tags: ["solidity","smart-contract-audit","proxy","accounting-invariants","reentrancy","access-control","defi","known-issues"]
source: "auto"
created: "2026-12-19T15:52:44.752Z"
updated: "2026-12-19T15:52:44.752Z"
---
# Upgradeable Solidity Audit: Accounting & Access-Control Triage

A repeatable workflow for security-reviewing a delegatecall proxy + module protocol where modules share storage and only the proxy enforces `onlyOwner`. Built from an audit pass on a staking/cluster network.

## When to use

- You are auditing (or re-auditing) a Solidity protocol deployed as a proxy that delegates to several modules.
- Prior audit reports exist and you must avoid re-reporting acknowledged/fixed issues while checking for regressions.
- The protocol tracks multi-role accounting: per-operator balances, DAO totals, cluster deviations, and packed numeric types.
- Upgrade initializers (`reinitializer`) and staged storage layouts are in play.

## Prerequisites

- Local checkout of the contracts repo plus test suite (Foundry/Hardhat).
- Prior audit report dumps (markdown/text) in the repo or pasted in the workspace.
- Read access to the full `contracts/` tree, upgrade scripts, and deployment tooling.
- Terminal tools: `grep`, `rg`, `git`, test runner.

## Steps

### 1. Establish a green test baseline

Run the test suite first so any later breakage is attributable.

```bash
# background the run if the suite is slow
<test-runner> test 2>&1 | tee /tmp/audit-baseline.log
# confirm green count, e.g. "593 tests passed"
```

### 2. Build a known-issues register before hunting

Extract every prior finding ID, title, severity, and status so you can filter duplicates.

```bash
grep -nE "AUD-[0-9]+" <report>.md | head -50
# then pull the detail blocks:
awk '/^AUD-[0-9]+/{p=1} p' <report>.md | less
```

Record each finding as `ID | title | severity | Fixed|Acknowledged` and note the remediation commit hash or rollback plan when stated. Treat `Acknowledged` findings as **intentional design**; do not report them again, but do verify the accepted risk still holds (e.g. "oracles update roots 3x/day, update is permissionless, residual risk accepted for v2.0.0").

### 3. Map entry points and state-write sites

```bash
# all external state-changing entry points per module
grep -rn "external" contracts/modules/*.sol | grep -E "function |payable"

# who writes the critical accounting fields
grep -rn "ethDaoBalance" contracts/
grep -rn "operatorEthVUnits\|daoTotalEthVUnits\|clusterEB$" contracts/
```

For each accounting variable, list every write and classify as: authority-gated, permissionless, or internal-derivation. Anything permissionless that moves value is a candidate.

### 4. Verify proxy access control is complete

Delegatecall modules typically carry **no access modifiers of their own**; the only guard is the proxy's `onlyOwner` on each forwarding function. Read the proxy and confirm every privileged function forwards through a modifier.

```bash
grep -n "function update\|function withdraw\|_delegate" contracts/Network.sol
```

Look for a forwarding function that dispatches to a module *without* `onlyOwner` (or a module entry function callable directly). A single missing modifier is High/Critical because the module runs in proxy storage context.

Also inspect the proxy fallback/delegate assembly: it must not return to Solidity code after `calldatacopy`/`delegatecall` (memory is fully overwritten).

### 5. Check reentrancy guard is shared across modules

The critical question: does each module's `nonReentrant` use the same storage slot? If the guard lives per-module in a local variable or an ordinary storage slot that can collide, cross-module reentrancy leaks.

```bash
# read the guard library and its storage namespace
grep -rn "REENTRANCY\|keccak256(" contracts/libraries/ReentrancyGuardLib.sol contracts/libraries/storage/StorageReentrancy.sol
```

Confirm:
- Status constants `NOT_ENTERED=1`, `ENTERED=2` (or equivalent) and that a revert is raised on re-entry.
- The status lives at a **custom hashed slot** (`keccak256("namespace") - 1`) so it cannot be clobbered by module structs.
- Every value-moving module entry point carries `nonReentrant`.

### 6. Trace accounting invariants and loop exits

Establish the invariant, e.g.:

```
daoTotalEthVUnits == Σ(operatorEthVUnits)
```

Then walk every loop that updates operator and DAO totals side by side and look for `continue`/early-exit paths that skip one side:

```bash
grep -n "continue;" contracts/modules/Clusters.sol
```

Concrete bug pattern seen: inside an operator-removal loop, if an operator has no ETH snapshot the code `continue`s *after* the DAO has already been debited for that operator. The DAO total shrinks while the operator balance is untouched, breaking the invariant and stranding/subsidizing deviation accounting. For each `continue`, write down which counters were already mutated and which were skipped.

Validate with a unit test that constructs the edge cluster (explicit effective-balance cluster, liquidated then reactivated, then validators removed to `validatorCount == 0`) and asserts the invariant holds.

### 7. Inspect deviation / effective-balance cleanup paths

When a protocol uses a deviation-only model:

- Liquidation settles cluster deviation against global totals and clears snapshot pointers.
- Reactivation intentionally restores prior EB weighting from `clusterEB.vUnits`.
- The **cleanup path** (`validatorCount == 0`) must not treat leftover `clusterEB.vUnits` as *new* deviation and subtract it a second time from global totals.

Read the validator-removal branch line by line and check whether the residue is subtracted once or twice, and whether baseline (`ethValidatorCount`) is handled by comments vs. actual code. Comments saying "baseline removed" are claims, not proof — verify the arithmetic.

### 8. Check upgrade initializers

```bash
grep -rn "reinitializer\|initialize" contracts/upgrades/ contracts/upgrades/**/*.sol
```

For each initializer confirm: it is `onlyOwner`, its `reinitializer(version)` is one higher than any previously used version, and every new state variable is set before any function can read it.

### 9. Validate candidates cheaply before writing up

For each suspected issue:
1. Confirm it is not covered by the known-issues register (step 2).
2. Write a focused Foundry test reproducing the state sequence (undercharge window, remove-and-reregister, cleanup after liquidation).
3. Re-run the full suite to prove the change is isolated.

## Verification

- Baseline suite count matches after each read-only phase (e.g. 593 passing).
- For every privileged proxy function, `grep` shows `onlyOwner` on the forwarding line.
- Guard storage resolves to a single constant custom slot used by all modules.
- A reproducing test flips the accounting invariant from `true` to `false` on the vulnerable path and back after the fix.
- Candidate report is cross-checked against every known-issue ID and status.

## Pitfalls

- **Re-reporting accepted risk.** Several deviation/EB behaviors (e.g. residue retained across liquidate→reactivate, stale cluster updates) are documented as `Acknowledged` or `Fixed`; check the register first or you will duplicate low-severity noise.
- **Trusting comments over code.** Comments like "Do NOT subtract baseline" describe intent; the actual `continue` branch can still violate the invariant.
- **Assuming per-module reentrancy safety.** The guard only works if all modules share one custom storage slot; verify the namespace hash, not just the modifier.
- **Missing proxy-only guards.** Modules are guarded solely by proxy `onlyOwner`; a single unguarded forwarding function is critical even if the module function itself looks harmless.
- **Packed-type precision.** Packing helpers revert on `MaxValueExceeded` / `MaxPrecisionExceeded` (value % scale != 0); reasoning about truncation is wrong if the reverts fire first.
- **Skipped snapshots in loops.** `continue` after a partial DAO debit is the highest-value pattern to test because it silently breaks the sum-of-operators invariant without reverting.
- **Interleaved sibling risk.** When auditing the same protocol across sessions, keep the register and invariant list persisted so a later pass does not contradict an earlier accepted finding.
