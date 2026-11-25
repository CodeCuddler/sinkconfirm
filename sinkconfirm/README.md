# sinkconfirm — Stage 2 vulnerability confirmation layer

Consumes `sinkaudit` (Stage 1) candidates (`candidates.jsonl`, schema 1.0, engine
`ast-flow-1`) and reaches **CONFIRMED / REFUTED / INCONCLUSIVE** under a strict evidence
standard. It does **not** re-derive Stage 1 facts; it spends its effort on **reachability**
and **exploitability**.

## The epistemic contract (why this tool exists)

Every verdict carries one of four non-collapsible evidence strengths:

| strength | means | example |
|---|---|---|
| `observed` | we proved it (ran it / watched the flow) | an `alert` fired in a real browser |
| `strong_static` | strong evidence (complete cross-tier path / pinned-version analysis) | sanitizer proven bypassable |
| `assumed` | a heuristic / unverified `sanitizers_seen` / version guess | transform classified by name only |
| `undetermined` | could not determine — and the blocker says why | needs admin session |

Invariants are **enforced at construction** (`result.py`):
- **CONFIRMED ⟹ observed** (+ a reproducible PoC). Strong static reachability alone is
  INCONCLUSIVE, never CONFIRMED. This is the no-false-CONFIRMED guard.
- **REFUTED ⟹ observed or strong_static positive evidence** (+ a positive refutation). "I
  tried and it didn't fire" is `undetermined` → INCONCLUSIVE. This is the no-false-REFUTED guard.
- **INCONCLUSIVE ⟹ a specific blocker.** There is no "safe" verdict.

## Architecture (HYBRID)

- **static layer** — `sink_only` triage (constants, non-string sinks, test files), opaque
  transform resolution (`transforms.py`), sanitizer soundness (`sanitizers.py`, version-pinned
  and *executed*), CSP/Trusted-Types (`headers.py`, read from live headers).
- **runtime layer** — `runtime.py`: a loopback JSON API client for cross-tier round-trips, and
  a headless-Chromium **execution oracle** with a non-destructive sentinel (dialogs captured &
  dismissed; `window.__xss__` exposed). A candidate is CONFIRMED only when the oracle sees
  execution.
- **strategies** (`strategies.py`) branch on `evidence_kind`; `cli.py` orders work by
  readiness.

## Usage

```bash
python -m sinkconfirm \
  --candidates path/to/candidates.jsonl \
  --juice-shop path/to/juice-shop \
  --target http://localhost:3000 \
  -o results.jsonl

python -m sinkconfirm.selftest --target http://localhost:3000 --juice-shop path/to/juice-shop
python -m sinkconfirm --candidates ... --offline      # static layer only, honest downgrade
```

## Authorization

Baked in (`authz.py`): only loopback / explicitly-allowlisted hosts are driven; any other
target is refused before a request is sent. Add authorized instances with `--allow-host`.

## Files

```
sinkconfirm/
  result.py       verdict record + enforced invariants (the honesty core)
  contract.py     load candidates.jsonl, fail-closed schema/engine guard, bucketing
  authz.py        allowlist / authorization scoping
  sanitizers.py   version pin + EXECUTE pinned sanitizer (soundness)
  transforms.py   resolve named opaque transforms (transport vs sanitizer)
  headers.py      CSP / Trusted-Types evaluation from live headers
  runtime.py      API client + Chromium execution oracle (non-destructive)
  strategies.py   per-evidence_kind confirmation strategies
  cli.py          orchestrator
  selftest.py     attack-your-own-tool negative-space suite (14 checks)
```

Requires: Python 3.10+, `playwright` (Chromium), a built Juice Shop for runtime confirmation.
Tested on Node 22 / Chromium, Juice Shop v20.2.0 default config.
