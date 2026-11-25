# REPORT — Round 21: third target DVGA (GraphQL) — new protocol, new confirmed class (RCE)

## TL;DR

Added **DVGA** (Damn Vulnerable GraphQL App) as the third target app — a new protocol surface
(GraphQL, `POST /graphql`) and a new confirmed class (**OS command injection / RCE**). 2 CONFIRMED
(observed) + 1 authorized-scope DoS hold, reset between each via vlab's golden snapshot, all under
the same `ConfirmResult` evidence contract. Grand total across 3 target apps / 4 corpora: **27
CONFIRMED / 30 REFUTED / 27 INCONCLUSIVE across 84 candidates**.

## Stand-up

DVGA (Flask + SQLite, from the `vlab` suite) was bundled (clone @ pinned `a961308` + deps) and
run directly (`python app.py`, gevent, :5013). Two DVGA-specific wrinkles, both handled:
- **Seed-once patch**: upstream re-seeds (drops + repopulates the DB) on every boot; vlab's patch
  makes it seed only when `dvga.db` is absent, so the golden-snapshot reset is stable.
- **venv-first PATH**: DVGA seeds via `os.popen("python3 setup.py")`; the process `PATH` must put
  the venv first or the system `python3` (missing deps) silently fails to build the DB. Launching
  with `PATH=<venv>/bin:$PATH` fixes it.

Reset = stop the gevent server on :5013 → restore the golden `dvga.db` → restart → health-check.

## Confirmations

| id | class | query | observed |
|---|---|---|---|
| DVGA_introspection | GraphQL introspection (info disclosure) | `{__schema{types{name}}}` | full schema, 29 types, returned to an unauthenticated client |
| DVGA_cmd_injection | OS command injection → RCE | `{ systemDebug(arg:"; id") }` | `resolve_system_debug` builds `ps {arg}` and runs it via `os.popen`; the injected `id` returned **uid=0(root)** |
| DVGA_dos_batching | Denial of service (hold) | nested/batched queries | no depth/cost limit — reachable DoS/brute-force amplifier; held, not detonated (authorized-scope policy) |

The command injection is grounded in `core/views.py:352` → `core/helpers.py:9` (`os.popen(cmd)`).
Introspection is confirmed by the live schema dump. The DoS hold is consistent with how the
harness treats resource-exhaustion everywhere.

## Honesty notes

- DVGA's `resolve_search` uses SQLAlchemy ORM `.filter(...like(...))` — parameterized, so it is
  **not** SQL injection; the confirmer does not claim it. Only observed effects are confirmed.
- The RCE PoC injects a benign `id`; nothing is modified. The golden-snapshot reset restores the
  DB between candidates regardless.
- All 3 DVGA records re-validate against the evidence contract.

## What changed

- New `vlab-integration/dvga_confirm.py` (GraphQL confirmer; portable via `DVGA_RT`/`DVGA_GOLDEN`/
  `SINKCONFIRM_PKG` env vars) and README update.
- New frozen `sinkconfirm/sample_results/results.dvga.jsonl`.
- `sinkconfirm/scoreboard.py`: DVGA corpus + class labels. Now 4 corpora across 3 target apps.
- No change to earlier targets' verdicts, the contract, or the oracle.

## Remaining / next targets

NodeGoat & Pixi (Node + MongoDB) are next — they need `mongod` + `node_modules` (fetched by
`vlab/bundle/bundle.sh`), and their NoSQL injection maps directly onto the discovery engine's
`$where` prover from round 19. The PHP apps (DVWA/bWAPP/Mutillidae) need MariaDB and are more
browser/session-oriented. Each new target is a `<env>_confirm.py` + `results.<env>.jsonl` + a
CORPORA row, reusing this same contract and the vlab reset.
