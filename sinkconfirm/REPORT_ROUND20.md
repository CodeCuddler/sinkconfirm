# REPORT — Round 20: a second target (VAmPI, from vlab) under the same evidence contract

## TL;DR

The harness confirmed vulnerabilities on a **second, entirely different target** for the first
time: **VAmPI**, a deliberately-vulnerable REST API (Flask + SQLite) from the `vlab` suite, with
its own golden-snapshot reset. **4 CONFIRMED (observed)**, reset between each, all under the same
`ConfirmResult` evidence contract as the Juice Shop work. This proves the harness is not
Juice-Shop-specific. Grand total across three targets: **25 CONFIRMED / 30 REFUTED / 26
INCONCLUSIVE across 81 candidates**.

## The target and how it was stood up

`vlab` (delivered separately as `vlab-9.zip`) is 9 intentionally-vulnerable apps under a uniform
lifecycle contract (install/seed/snapshot/reset/repair/status) with a deterministic
golden-snapshot reset API, built to be driven by an agent. I picked **VAmPI** first: a pure HTTP
API (no browser needed), the smallest stack, and a direct map onto the server-side vuln classes
this harness already reasons about.

This container has no systemd (vlab's native install assumes it), so VAmPI was stood up directly:
bundle (clone @ pinned commit `f16052d` + download wheels) → venv → `gunicorn config:vuln_app`
on `127.0.0.1:5000` with `vulnerable=1` → seed via `/createdb` → capture a golden clean SQLite
snapshot. The reset shim reproduces vlab's semantics without systemd: **stop gunicorn → restore
the golden DB → restart → health-check** (~2s).

## The four confirmations (all OBSERVED, non-destructive)

| id | class | endpoint | observed effect |
|---|---|---|---|
| VAMPI_edx | Excessive data exposure | `GET /users/v1/_debug` | returned all 3 users **with cleartext passwords** (e.g. name1:pass1) to an unauthenticated caller |
| VAMPI_massassign | Mass assignment (priv-esc) | `POST /users/v1/register` | a client-supplied `admin:true` produced an account whose admin flag is true |
| VAMPI_userenum | Username enumeration | `POST /users/v1/login` | "Password is not correct…" for an existing user vs "Username does not exist" for an unknown one |
| VAMPI_bfla_pwchange | Broken function-level authz | `PUT /users/v1/{username}/password` | an attacker's token changed victim `name2`'s password (HTTP 204); the victim then authenticated with the attacker-chosen password (account takeover) |

Each was grounded in VAmPI's source first (`api_views/users.py`), then observed live. The BFLA
PoC proves takeover two ways (victim re-login succeeds with the attacker-set password).

## Same contract, new target

`vlab-integration/vampi_confirm.py` imports `sinkconfirm.result.ConfirmResult` and builds every
verdict through its honest constructors, so the no-false-CONFIRMED / no-false-REFUTED invariants
are identical to the Juice Shop confirmer. All 4 records re-validate. The only thing that changed
per target is the reset mechanism (vlab golden snapshot vs Juice Shop relaunch) and the
target-specific probes — exactly the seam a multi-target harness should have.

## Scoreboard is now multi-target

`scoreboard.py` CORPORA gained a VAmPI row; `CONSOLIDATED_SCOREBOARD.md` and the scoreboard
artifact now show three targets. Juice Shop's verdicts are untouched (21 confirmed there; VAmPI
adds 4).

## What changed

- New `vlab-integration/vampi_confirm.py` (portable via `VAMPI_RT`/`VAMPI_GOLDEN`/`SINKCONFIRM_PKG`
  env vars) + `vlab-integration/README.md` (stand-up + add-a-target recipe).
- New frozen `sinkconfirm/sample_results/results.vampi.jsonl`.
- `sinkconfirm/scoreboard.py`: VAmPI corpus + class labels.
- The `vlab/` tree is not bundled here (separate `vlab-9.zip`); the VAmPI runtime venv is
  reinstallable from vendored wheels.

## Remaining / next targets

The pattern generalizes to the rest of vlab: DVGA (GraphQL), NodeGoat & Pixi (Node + MongoDB —
NoSQL injection, fitting the discovery engine's NoSQL provers), and the PHP apps
(DVWA/bWAPP/Mutillidae, which need MariaDB and are more browser/session-oriented). Each is a new
`<env>_confirm.py` + `results.<env>.jsonl` + a CORPORA row, reusing this same contract and the
vlab reset.
