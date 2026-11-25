# REPORT — Round 17: capstone (full-pipeline regression + expanded self-attack suite)

## TL;DR

A consolidation round, not a new class. After rounds 10–16 nearly tripled the confirmer's
coverage, this round proves the whole system still operates correctly end-to-end with no verdict
drift, and grows the tool's self-attack suite to cover every server-side strategy added since
round 10. Grand total unchanged: **20 CONFIRMED / 30 REFUTED / 3 INCONCLUSIVE across 53
candidates**. Self-test **17/17**.

## Full-pipeline regression — no drift

- **Frontend corpus** (34 candidates, chromium+firefox+webkit, `--isolate --reset-between`):
  9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE. Per-id verdict+strength diff vs the frozen
  `sample_results/results.jsonl`: **NONE**.
- **Server-side corpus** (19 candidates): 11 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE; all 19
  re-validate against the evidence contract.
- Run health across both: zero reset failures, zero strategy errors, zero retries.

So every verdict reached across sixteen prior rounds still reproduces exactly on the current
code, and the two corpora together confirm the system is coherent as a whole, not just per-round.

## Expanded self-attack suite (15 → 17 checks)

`selftest.py` searches the negative space — it tries to force the tool into a false CONFIRMED or
false REFUTED and asserts it refuses. Two checks were added for the classes introduced since
round 10:

1. **No server-side strategy confirms without a live observed signal.** Each of the eleven
   server-side sinks (SQLi login, UNION SQLi, SSTI, NoSQL, XXE, SSRF, IDOR, weak credential,
   change-password, forged JWT, open redirect) is run through `confirm()` against an **offline**
   context; every one must degrade to STRONG_STATIC INCONCLUSIVE. A CONFIRMED there would mean a
   strategy can claim an exploit it never observed — the exact false-CONFIRMED failure the
   contract exists to prevent.
2. **DoS sinks are never CONFIRMED by the harness.** The three resource-exhaustion holds
   (b2bOrder vm, yaml bomb, XXE expansion) must never come back CONFIRMED — they are cataloged as
   reachable-not-detonated, and confirming them is gated to an authorized isolated run.

Both pass, locking in the guarantees for the whole expanded surface.

## Why a capstone round

The confirmer's value is that a CONFIRMED is always an observed exploit and a REFUTED always
carries positive evidence. Every class added since round 10 widened the surface where those
guarantees must hold. This round makes them machine-checked (the new self-tests) and proves the
accumulated verdicts have not silently drifted (the regression). That is the honest way to "build
a robust system": verify the whole, not just each increment.

## What changed

- `sinkconfirm/selftest.py`: +2 checks (server-side offline-INCONCLUSIVE; DoS-never-CONFIRMED).
- No change to the generator, any strategy, any verdict, the contract, or the oracle.

## Remaining

The one structural item still open is generalizing the pattern-based Stage-1-B generator into a
real server-tier taint engine so it discovers these sink shapes anywhere in the source rather
than at known locations — a multi-round build. Optional smaller adds: CSRF; the authorized-
isolated DoS confirmations.
