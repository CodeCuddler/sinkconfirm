# REPORT — Round 8: verified clean reproduction on a third host + launch-kill hardening

## TL;DR

The round-7 tarball was stood up from scratch on a **third distinct host** and the **full
34-candidate confirmation pass** was run against OWASP Juice Shop under `--isolate
--reset-between`. The environment reproduced deterministically, and **every verdict matched the
frozen baseline with zero drift**. No confirmation or verdict logic was touched. One latent
gap of the same class round 7 fixed was found by inspection and corrected in `setup.sh`.

- **Tally: 9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE** (unchanged).
- **Per-id diff vs `sinkconfirm/sample_results/results.jsonl` (the frozen baseline): NONE** —
  identical verdict and evidence strength for all 34 candidates.
- **Run health: 34/34 resets `ok=True`** (~5.3s each, DB wiped every time), **0** `reset_failed`,
  **0** `strategy: error`, **0** retries. Full pass: **6m14s**.
- Evidence completeness re-checked: every CONFIRMED carries a PoC; every REFUTED carries
  positive refutation evidence.

## The host differed again — and setup.sh absorbed it with no edits

| | round-7 build host | round-8 host (this) |
|---|---|---|
| Node | v22.22.2 | **v22.22.0** (still < Angular `^22.22.3` gate → sed patch applied) |
| Python | 3.12.3 | **3.13.15** |
| npm | 10.9.7 | 10.9.4 |
| port finders | lsof present | lsof + fuser present, **`ss` absent** |
| `node_modules` | shipped empty | shipped empty (reinstalled from lockfiles) |
| sqlite3 native addon | absent | absent → `npm rebuild sqlite3` built it |

`setup.sh` ran clean start to finish: reinstalled juice-shop root (1313 pkgs) + frontend
(695 pkgs) from the lockfiles, re-applied the Angular CLI node-version patch, ran
`npm rebuild sqlite3` ("rebuilt dependencies successfully"), reused the shipped
`build/` + `frontend/dist/`, verified Chromium, and brought Juice Shop up on `:3000` on the
first readiness attempt. The round-7 fixes (sqlite3 rebuild; lsof-independent per-candidate
reset) did exactly their job on a host that again lacked what the original build host had.

Network was full-domain this round, so every download succeeded on the first attempt. No
`EGRESS.md` changes were needed; it remains accurate.

## The one correction: setup.sh launch-kill is no longer lsof-only

Round 7 made the **per-candidate reset** (`target.py::_kill`) tool-independent — it finds the
PID listening on the target port via `lsof → ss → fuser → a pure-/proc scan`. But `setup.sh`'s
**own launch step** still freed `:3000` with `lsof -i:3000 -sTCP:LISTEN -t` alone, one layer
up. That is the identical single-tool dependency, and it would fail the identical way on a
fresh host without lsof: a stale listener on `:3000` would not be killed, and the launch would
hit "port in use". It was invisible on the round-7 and round-8 hosts only because lsof happened
to be installed.

`setup.sh` now defines a `_listeners_3000` shell function that mirrors `target.py`'s chain:

1. `lsof -i:3000 -sTCP:LISTEN -t` (preferred when present)
2. `ss -ltnp` + port/pid extraction
3. `fuser 3000/tcp`
4. a pure-`/proc` scan (`/proc/net/tcp[6]` LISTEN inodes → `/proc/<pid>/fd` owner) via an
   inline `python3` block — always available, since the tool itself is Python.

Verified against the live server: both the lsof path and the tool-free `/proc` path returned
the same server PID. On a host with lsof the behavior is unchanged; on one without it, the
launch now frees the port instead of silently no-op'ing. This is the only code change in
round 8, and it is outside the confirmation/verdict path.

## How this was produced (reproduce it)

```
tar xzf sinkconfirm-harness-round8.tar.gz && cd sinkconfirm-harness-round8
bash setup.sh
cd sinkconfirm && python3 -m sinkconfirm \
  --candidates ../candidates/juice-shop-frontend/candidates.jsonl \
  --touchpoints ../candidates/juice-shop-frontend/touchpoints.linked.json \
  --juice-shop ../juice-shop \
  --target http://localhost:3000 --isolate --reset-between \
  -o results.jsonl
```

Then diff `results.jsonl` against `sample_results/results.jsonl` by candidate id — verdict and
evidence strength should be identical for all 34. `sample_results/` remains the frozen
baseline; the top-level `results.jsonl` / `results.md` are this round's regenerated run output.

## What is NOT changed

- No verdict moved. No `strategies.py` / `runtime.py` / `result.py` / contract change.
- `target.py`, `EGRESS.md`, the Stage-1 generator, and the candidate corpus are byte-unchanged.
- The open gaps are still coverage/environment, not undecided candidates: multi-engine
  (Firefox/WebKit) confirmation remains untested here (Chromium only), and the vuln classes
  Stage 1 cannot emit (prototype pollution, DOM clobbering, server-side injection) still need a
  different upstream generator feeding this same evidence/oracle machinery.
