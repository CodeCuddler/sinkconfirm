# sinkconfirm — evidence-graded vulnerability confirmation

[![verify](https://github.com/CodeCuddler/sinkconfirm/actions/workflows/verify.yml/badge.svg)](https://github.com/CodeCuddler/sinkconfirm/actions/workflows/verify.yml)

A two-stage pipeline that turns **static taint-analysis candidates** into **honest, evidence-backed
verdicts**: `CONFIRMED`, `REFUTED`, or `INCONCLUSIVE` (with a named blocker).

Static analyzers are noisy; most "findings" are never verified. This project is about the step
after the scanner: proving which candidates are real, proving which are not, and refusing to
over-claim on the rest.

> **Scope & ethics.** This is defensive research tooling. The runtime confirmer only drives
> loopback or explicitly allowlisted hosts (`sinkconfirm/sinkconfirm/authz.py`); any other target
> is refused before a request is sent. All CONFIRMED results are against **deliberately vulnerable
> training apps** running locally. The two real-world projects analyzed (Etherpad, Directus) were
> scanned statically, offline, and **no vulnerabilities were found**. A real finding would have
> gone through coordinated disclosure, not into this repository.

## Pipeline

```
sinkaudit-stage1/   Stage 1  — tree-sitter source→sink taint auditor (frontend / DOM sinks)
sinkaudit-stage1b/  Stage 1b — server-side signature + flow scanner (SQLi, SSRF, XXE, NoSQLi, …)
        │  emits candidates.jsonl  (asserts NO verdicts)
        ▼
candidates/         frozen Stage-1 output (reproducible byte-for-byte)
        │
        ▼
sinkconfirm/        Stage 2+ — confirmer: static layer + runtime oracle → verdicts
```

### The evidence contract

Every verdict carries one of four non-collapsible evidence strengths (`observed`,
`strong_static`, `assumed`, `undetermined`). The invariants are enforced when a result is
constructed (`sinkconfirm/sinkconfirm/result.py`):

- **CONFIRMED ⟹ observed** plus a reproducible, non-destructive PoC (e.g. a unique per-candidate
  token fired in a real headless browser). Strong static reachability alone is never CONFIRMED.
- **REFUTED ⟹ positive evidence** of safety. "I tried and it didn't fire" is not a refutation.
- **INCONCLUSIVE ⟹ a specific named blocker.** There is no "safe" verdict.

`sinkconfirm/sinkconfirm/selftest.py` attacks the tool itself to check those guards hold.

## Results (lab corpora — 91 candidates across 5 vulnerable apps)

| Corpus | Candidates | CONFIRMED | REFUTED | INCONCLUSIVE |
|---|---:|---:|---:|---:|
| OWASP Juice Shop — frontend DOM-XSS | 34 | 9 | 25 | 0 |
| OWASP Juice Shop — server-side | 43 | 14 | 5 | 24 |
| VAmPI (REST API) | 4 | 4 | 0 | 0 |
| DVGA (GraphQL) | 3 | 2 | 0 | 1 |
| Pixi (MEAN stack) | 4 | 4 | 0 | 0 |
| NodeGoat (OWASP Node Top 10) | 3 | 3 | 0 | 0 |
| **Total** | **91** | **36** | **30** | **25** |

Confirmed classes include stored/DOM XSS (verified across Chromium, Firefox and WebKit), SQL
injection (auth bypass and UNION exfiltration), SSTI, NoSQL injection, XXE, SSRF, IDOR and JWT
forgery. Full per-candidate detail: [`sinkconfirm/CONSOLIDATED_SCOREBOARD.md`](sinkconfirm/CONSOLIDATED_SCOREBOARD.md).

**Real-world runs** ([`realworld/`](realworld/)): Etherpad (9 candidates) and Directus (8
candidates): all held INCONCLUSIVE, 0 false CONFIRMED, each triaged manually in the README. These
runs also surfaced and fixed scanner limitations (hard-coded paths, missed destructured `spawn(`).

## Quick start

Verify the frozen results offline (no network, no target needed):

```bash
python3 verify_harness.py          # 20 integrity checks: contract, tally, scoreboard, self-attack
pip install -r sinkaudit-stage1/requirements.txt
python3 verify_harness.py --deep   # also regenerates Stage-1 candidates and diffs them
(cd sinkaudit-stage1 && python3 -m pytest -q)
```

Full runtime environment (Node 22, Python 3.10+, Chromium via Playwright):

```bash
bash setup.sh   # fetches Juice Shop v20.2.0 + patch, installs deps, builds, launches on :3000
python -m sinkconfirm --candidates candidates/juice-shop-frontend/candidates.jsonl \
    --juice-shop juice-shop --target http://localhost:3000 -o results.jsonl
```

In a network-restricted sandbox, see [`EGRESS.md`](EGRESS.md) for the hosts setup needs.

## Repository guide

| Path | What it is |
|---|---|
| `sinkaudit-stage1/` | Stage-1 static taint auditor, with its own README, DESIGN and tests |
| `sinkaudit-stage1b/` | Server-side candidate generator (`--generic` mode for arbitrary Node trees) |
| `sinkconfirm/` | The confirmer, its self-test, scoreboard generator and per-round reports |
| `vlab-integration/` | Confirmers for VAmPI, DVGA, Pixi and NodeGoat |
| `realworld/` | Static runs against Etherpad and Directus, with manual triage |
| `candidates/` | Frozen Stage-1 output consumed by the confirmer |
| `patches/` | The single source patch applied to Juice Shop (self-hosted font, for offline builds) |
| `HANDOFF.md`, `MANIFEST.json` | Development log and machine-readable state across 30 rounds |

OWASP Juice Shop is third-party (MIT) and is cloned at setup time rather than vendored here.

## License

MIT; see [`LICENSE`](LICENSE).
