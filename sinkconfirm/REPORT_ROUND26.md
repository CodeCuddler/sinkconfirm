# Round 26 — a new confirmed vulnerability (NoSQL `$where` injection)

First tally change since round 23. Rounds 24 and 25 hardened the handoff (an integrity gate, then
candidate-regeneration determinism); round 26 returns to the harness's core job and **confirms a
new vulnerability**, promoting a long-standing honest INCONCLUSIVE into a CONFIRMED finding with
live observed evidence.

**Grand total: 34 → 35 CONFIRMED, 27 → 26 INCONCLUSIVE** (REFUTED 30, total 91 unchanged). Juice
Shop coverage 21 → 22 of 116 challenges.

## The gap this closed

The server-side scanner (Stage-1B) surfaces *sink shapes* by signature; a shape is not a vuln, so
by default `confirm_discovered_sink` holds each one as INCONCLUSIVE "discovered … sink shape",
*never* CONFIRMED and *never* dismissed as safe. A shape is only promoted when someone writes a
**prover** for it. One such held shape was:

```
routes/showProductReviews.ts:36
  db.reviewsCollection.find({ $where: 'this.product == ' + id })   // id from req.params.id
```

triaged `where_injection` with the note *"A `$where` clause runs server-side JS — HIGH signal;
needs a live injection prover."* That note was a standing TODO: the harness knew the shape was
dangerous but refused to claim a vuln without observing one.

## The prover

`_confirm_nosql_where_showreviews` mirrors the existing track-order `$where` prover exactly:

1. benign lookup — `GET /rest/products/1/reviews` — count rows;
2. always-true injection — `GET /rest/products/1 || 1==1/reviews` → `$where: 'this.product == 1 || 1==1'`
   (9 chars, under the app's 40-char truncation) — count rows;
3. **confirm only** when the injected response returns strictly more rows than benign (and > 1),
   which means the server evaluated attacker-supplied JS inside the Mongo `$where`.

Observed live against Juice Shop:

| request | `$where` evaluated | rows |
|---|---|---|
| benign `…/products/1/reviews` | `this.product == 1` | **2** (product 1 only) |
| injected `…/products/1 \|\| 1==1/reviews` | `this.product == 1 \|\| 1==1` | **29** (every product) |

The verdict is CONFIRMED with `OBSERVED` evidence (`nosqli_where_exfiltration`) and a reproducible,
**read-only** PoC — it reads reviews that should not have been returned; nothing is written or
modified.

## What was deliberately NOT done

The same sink has a **denial-of-service** path: a `sleep()` payload trips Juice Shop's
`noSqlCommandChallenge` via elapsed query time. The harness **does not** detonate DoS to prove a
finding — that policy is explicit and tested. The prover uses only the non-destructive
exfiltration differential, and the live self-attack check *"DoS sinks are never CONFIRMED by the
harness (cataloged, not detonated)"* still passes. A reachable-but-destructive DoS stays
INCONCLUSIVE, as it should.

## Honesty guardrails exercised

- **Exactly one verdict changed.** A full live server-side pass (`--isolate --reset-between`) flipped
  only `X_f5ee0688` (INCONCLUSIVE → CONFIRMED); the other 42 verdicts are byte-identical. The frozen
  baseline was patched surgically — verdict-bearing fields only (`verdict`, `headline_strength`,
  `evidence`, `poc`, `strategy`, `notes`), preserving the canonical 3-engine provenance. Server-side
  confirmation is API-based and engine-independent, so browser-engine metadata is orthogonal to the
  verdict.
- **A new self-attack trap.** The suite grew from 17→18 live (9→10 offline): *"promoted `$where` NoSQL
  provers never CONFIRM without a live differential (offline → held INCONCLUSIVE)."* Offline, with no
  target, the prover must fall back to the held shape, never fabricate a confirmation. It does.
- **No false CONFIRMED is reachable** from the new path: if the id is coerced to a number (non-injectable
  build) the injected lookup yields 0 rows (< benign), and a rejected/erroring request yields non-200 —
  both → INCONCLUSIVE. Confirmation strictly requires an observed positive differential.
- **Everything re-agrees.** Scoreboard regenerated (Juice Shop 22/116; grand 35C/30R/26I),
  `verify_harness.py --deep` → 22/22, all 91 records re-validate under the contract.

## Files changed this round

- `sinkconfirm/sinkconfirm/strategies_serverside.py` — `_confirm_nosql_where_showreviews` + dispatch branch
- `sinkconfirm/sinkconfirm/selftest.py` — new `$where`-prover offline-safety trap
- `sinkconfirm/sample_results/results.serverside.jsonl` — one record promoted (surgical)
- `sinkconfirm/CONSOLIDATED_SCOREBOARD.md`, `sinkconfirm/scoreboard.py` (caveat 12→13)
- `MANIFEST.json`, `HANDOFF.md`, `sinkconfirm/REPORT_ROUND26.md` (new)

## Natural next moves

- **More promotions, same pattern.** The remaining `mongo_query_with_req` shapes (address, basket,
  wallet, order, payment, deluxe, delivery, orderHistory, updateUserProfile) are operator-injection
  candidates; each needs a prover that drives a `$ne`/`$gt`-style operator and observes an
  object-level authorization break — only promote the ones with a genuine, non-destructive observable.
  Several are legitimately owner-scoped and should stay held.
- **New targets** needing a runtime not present here (PHP: DVWA/bWAPP/Mutillidae; Java: WebGoat).
- **Harness mechanics:** configurable target port; a `--round` bump helper to replace the by-hand
  MANIFEST/tarball edits rounds 24–26 did manually.
