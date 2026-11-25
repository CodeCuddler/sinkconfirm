# REPORT — Round 19: pattern-based generalization, phase 2 (triage + first promotion)

## TL;DR

Phase 2 makes the discovery scanner more precise and closes the **discover → promote → confirm**
loop for the first time. A new `$where` signature catches a NoSQL *exfiltration* sink the curated
set missed (`track-order`), and a live prover promotes it from a held discovery to **CONFIRMED
(observed)**. An ownership-scope triage separates routine owner-scoped lookups from higher-signal
leads. Grand total: **21 CONFIRMED / 30 REFUTED / 26 INCONCLUSIVE across 77 candidates** (NoSQL
now confirmed ×2). Curated verdicts unchanged; self-test 17/17.

## 1. The scanner now catches a sink the curated set missed

`routes/trackOrder.ts` runs `db.ordersCollection.find({ $where: \`this.orderId === '${id}'\` })`.
The request value reaches `$where` via a local (`const id = … req.params.id`), so the same-line
`req.*` signature from phase 1 never flagged it. A new precise signature —

    mongo_where:  \.(find|findOne|update|remove)\(\s*\{\s*\$where

— flags any `$where` clause (a `$where` runs server-side JS and is dangerous regardless of how
the value arrived). This is the generalization paying off: the scanner found a real exploitable
sink that no hand-written rule had been written for.

## 2. First promotion: discover → prove → CONFIRM

`confirm_discovered_sink` now routes the track-order `$where` sink to a dedicated prover,
`_confirm_nosql_where_trackorder`:
- benign id `sc-nonexistent-…` → 1 order row;
- always-true injection `' || 'a'=='a` → 3 order rows (HTTP 200).
Strictly more rows than the benign lookup, and > 1 — the server evaluated attacker JS in the
Mongo `$where` and returned all orders. **CONFIRMED (observed)**, `noSqlOrdersChallenge` class,
read-only. The discovered hold became a real verdict; NoSQL is confirmed ×2 (reviews multi-update
from round 15 + this exfiltration).

A promoted CONFIRMED is classified by its real class (NoSQL injection), not as "discovered" — the
scoreboard's discovered bucket counts only *unverified* shapes.

## 3. Ownership-scope triage (precision)

The 16 datastore-query discoveries from phase 1 were all held identically, mixing routine
owner-scoped lookups with genuine leads. Each is now annotated:
- `owner_scoped` — the selector also keys on `UserId`/`SessionId`/`owner` (e.g.
  `CardModel.findOne({ where:{ id:req.params.id, UserId:req.body.UserId } })`): likely legitimate,
  LOW signal. ×10.
- `request_selector` — request-derived selector, no ownership key: HIGHER signal. ×6.
- `where_injection` — a `$where` clause: HIGH signal. ×3 ( track-order promoted; 2 held).

The confirmer's hold blocker states the signal level, so a reviewer sees the 6 higher-signal
leads apart from the 10 low-signal lookups. Triage *annotates* — it never dismisses: every one
stays STRONG_STATIC INCONCLUSIVE, never "safe".

## Integrity

- 19 curated candidate IDs byte-identical; curated verdicts reproduce exactly (11 CONFIRMED /
  5 REFUTED / 3 INCONCLUSIVE).
- 43/43 records re-validate against the evidence contract.
- Self-test 17/17 (the offline-INCONCLUSIVE and DoS-never-CONFIRMED guards still hold; the
  promoted prover only fires live).
- Full `--isolate --reset-between` pass clean.

## Numbers

Server-side corpus 40→43 (the `mongo_where` signature added 3 `$where` sites). Server-side tally:
12 CONFIRMED / 5 REFUTED / 26 INCONCLUSIVE (24 discovered: 1 promoted CONFIRMED + 23 held; plus 3
DoS holds). Grand total 21 / 30 / 26 across 77 candidates.

## What changed

- `sinkaudit-stage1b/sinkaudit_serverside.py`: `mongo_where` signature; ownership-scope `triage`
  annotation on datastore-query discoveries.
- `sinkconfirm/strategies_serverside.py`: `_confirm_nosql_where_trackorder` prover; triage-aware
  hold blockers in `confirm_discovered_sink`.
- `sinkconfirm/scoreboard.py`: a promoted (CONFIRMED) discovered sink is classified by its real
  class, not as "discovered".

## Remaining (phase 3+)

- Promote more discovered sinks (the 6 `request_selector` leads; the 2 remaining `$where` sites)
  by writing their provers.
- Add intra-function taint (request value → local → sink) to the broad datastore signature so it
  catches request-derived selectors assigned via a local, and to auto-downgrade truly constant
  selectors.
- The DoS holds remain authorized-isolated-only.
