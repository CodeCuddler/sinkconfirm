# Round 24 — verification + a handoff-integrity gate

No new vulnerability class and no new verdict this round. After five rounds of adding target
apps (VAmPI → DVGA → Pixi → NodeGoat) and a per-lab coverage table, round 24 does two things:
it **proves the shipped state still holds end-to-end on a fresh host**, and it **mechanizes the
cross-session trust checks** that every new session was otherwise re-deriving by hand into one
offline command — `verify_harness.py`.

The grand total is unchanged — **34 CONFIRMED / 30 REFUTED / 27 INCONCLUSIVE across 91
candidates, 6 corpora / 5 target apps** — but it is now *proven*, not merely restated.

## 1. Clean reproduction on a fresh host

Stood the whole harness up from the round-23 tarball on a host that differed again, and
`setup.sh`'s reproducibility machinery absorbed it with no edits:

- **Host:** Node v22.23.5 (above the Angular `^22.22.3` gate, so the sed patch was a no-op),
  Python 3.13.18, npm 10.9.9. `lsof` present, `ss` absent, `fuser` present.
- **Stand-up:** juice-shop root deps reinstalled from the lockfile (1315 packages, 56s), frontend
  deps reinstalled, **sqlite3 native addon rebuilt** (the round-7 fix doing its job), Juice Shop
  booted on `:3000` first try (~2s).
- **Browser engines:** only Chromium was provisioned at `/opt/pw-browsers`; Firefox and WebKit
  executables were absent. The tool degraded **honestly** — `BrowserOracle.available_engines()`
  reported `['chromium']` and `--engines auto` ran chromium-only, which is exactly the path round 8
  guarantees reproduces identical verdicts on.

### Full live regression — zero drift on both Juice Shop corpora

| corpus | candidates | result | per-id diff vs frozen baseline |
|---|---|---|---|
| Frontend DOM-XSS | 34 | 9 CONFIRMED / 25 REFUTED | **NONE** (vs `results.chromium-only.jsonl`) |
| Server-side | 43 | 12 CONFIRMED / 5 REFUTED / 26 INCONCLUSIVE | **NONE** (vs `results.serverside.jsonl`) |

Both ran under `--isolate --reset-between`. Run health: **77/77 resets `ok=True`**, 0
`reset_failed`, 0 `strategy: error`. Every CONFIRMED carries its PoC; every REFUTED carries
positive refutation evidence.

### Live self-attack suite: 17/17

`python3 -m sinkconfirm.selftest --target http://localhost:3000 --juice-shop ../juice-shop`
passed all 17 checks against the running target — including the four that matter most and need a
live browser: the oracle does **not** false-positive on a benign `?q=` search, it **does** observe
the real payload (true positive), it resists the **cross-contamination** trap (token A fired on
the page but token B — never stored — was correctly **not** confirmed), and it finds the
single-pass sanitizer bypass rather than false-REFUTING the live stored-XSS.

## 2. New deliverable — `verify_harness.py` (handoff-integrity gate)

`sinkconfirm/selftest.py` attacks the **tool** (can it be forced into a false CONFIRMED / false
REFUTED?). The gap it leaves is that nothing attacks the **handoff**: given only the extracted
tarball, is every frozen artifact still mutually consistent *before* a new session trusts the
numbers or builds on them? A zero-memory reader (this session included) had to re-derive that by
hand. `verify_harness.py` turns it into one **offline** command with a hard PASS/FAIL and a
non-zero exit on any failure:

| check | asserts |
|---|---|
| **1 CONTRACT** | every frozen result across all 6 corpora re-validates through `ConfirmResult.validate()` — the no-false-CONFIRMED / no-false-REFUTED invariants still hold for all 91 records |
| **2 TALLY** | the summed verdict tally **and** each per-lab `confirmed` count equal `MANIFEST.json`'s declared numbers (grand + per-lab + all-labs rollup) |
| **3 SCOREBOARD** | `scoreboard.py` regenerates `CONSOLIDATED_SCOREBOARD.md` **byte-identical** to the committed copy — the human-readable ledger is the honest render of the results |
| **4 BIJECTION** | for the two corpora that ship a `candidates.jsonl`, the verdict set and the candidate set are the **same ids** — no orphan verdict, no dropped candidate, no duplicate |
| **5 SELFTEST** | the dependency-free offline self-attack checks still pass |

Every check is offline and needs no `node_modules`, no running target, and no network — it reads
only files already in the tarball plus the project's own Python. The gate reuses
`scoreboard.py`'s `CORPORA` and `KNOWN_VULNS` as the **single source of truth**, so adding a
corpus there automatically brings it under verification here — the verifier can't silently drift
from the real corpus list.

Result on this tarball: **20/20 checks green.**

### Proven to have teeth (fault injection)

A verifier that only ever says PASS is worthless, so it was tested against three injected
corruptions on a throwaway copy; each tripped exactly the right check and exited non-zero, and
restoring the file returned it to green:

| injected fault | caught by | collateral | exit |
|---|---|---|---|
| flip a REFUTED → CONFIRMED (no observed PoC) | **CHECK 1** (contract) | cascades to CHECK 2 (tally) + CHECK 3 (scoreboard), as it should — a corrupt corpus is untrusted whole | 1 |
| set `MANIFEST` CONFIRMED=99, results untouched | **CHECK 2** only | none — surgical | 1 |
| drop one candidate from `candidates.jsonl` | **CHECK 4** only | none — surgical | 1 |

`setup.sh` now runs the gate as a final **non-fatal** step (a clean stand-up is never blocked by
it, but a new session sees immediately whether the frozen numbers still hold together).

## Files changed this round

- **new:** `verify_harness.py` (tarball root), `sinkconfirm/REPORT_ROUND24.md`
- **changed:** `setup.sh` (final integrity gate), `MANIFEST.json` (round 24, stage entry, tool
  registration, refreshed environment block — tally numbers unchanged), `HANDOFF.md`

## What this does and doesn't claim

It does **not** re-open or change any verdict — the backlog is still about *coverage* (vuln
classes and target apps), not any undecided candidate. What it adds is a cheap, repeatable,
fault-proven answer to the one question a handoff reader asks first: *can I trust the numbers in
this tarball?* Now that answer is `python3 verify_harness.py`, not an afternoon of re-derivation.

## Natural next moves (unchanged from round 23, plus one)

1. **New targets** that need a runtime not present this session: the PHP apps
   (DVWA/bWAPP/Mutillidae — MariaDB + PHP) and Java **WebGoat**. Each gets a `<env>_confirm.py`,
   a `results.<env>.jsonl`, a `scoreboard.py` CORPORA row, and a `KNOWN_VULNS` entry — at which
   point `verify_harness.py` covers it automatically.
2. **Generalize the Stage-1-B server-tier engine** beyond its pattern-matched signatures.
3. **Harness mechanics:** make the target port configurable end-to-end; a `--round` bump helper
   that updates `MANIFEST.json` and renames the next tarball.
4. **Extend `verify_harness.py`** with an opt-in `--deep` that regenerates the Stage-1 candidates
   and asserts byte-identical IDs (the handoff claims this is "verified each round" — mechanizing
   it would close the loop on candidate determinism too).
