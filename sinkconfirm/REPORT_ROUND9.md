# REPORT — Round 9: multi-engine confirmation (the #1 open gap, closed)

## TL;DR

Every prior round confirmed DOM XSS on **Chromium only** — Firefox and WebKit were never
downloadable in those sandboxes, so each CONFIRMED carried an explicit caveat: *"scoped to
chromium; firefox/webkit untested, not refuted."* This round, with full network access, both
engines were installed and the **full confirmation matrix was run for real** across
**chromium + firefox + webkit**, resetting Juice Shop between every candidate.

**Result: all 9 CONFIRMED candidates fire on all three engines.** The single-engine caveat is
retired. No verdict changed; the evidence under every CONFIRMED is now strictly richer.

## What was run

```
python3 -m playwright install chromium firefox webkit && python3 -m playwright install-deps webkit
# BrowserOracle.available_engines() -> ['chromium', 'firefox', 'webkit']

python3 -m sinkconfirm \
  --candidates ../candidates/juice-shop-frontend/candidates.jsonl \
  --touchpoints ../candidates/juice-shop-frontend/touchpoints.linked.json \
  --juice-shop ../juice-shop \
  --target http://localhost:3000 --isolate --reset-between \
  --engines chromium,firefox,webkit \
  -o results_multiengine.jsonl
```

`observe_matrix()` runs each candidate's payload once per engine and attributes execution to
that candidate's **unique token** — so "executed" means *that* candidate's token fired on
*that* engine, never a stray dialog from another payload (the cross-contamination guard from
Stage 3 still applies, now per engine).

## Results

- **Tally unchanged: 9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE.** Per-id verdict+strength diff
  vs the frozen chromium baseline (`sample_results/results.chromium-only.jsonl`): **NONE**.
- **Run health:** 34/34 resets `ok=True` (~5.3s each, DB wiped every time), 0 `reset_failed`,
  0 `strategy: error`, 0 retries. Full 3-engine pass ran clean end to end.
- **Every CONFIRMED fired on every engine** — per-candidate token matched on all three:

  | candidate | strategy | engines_confirmed |
  |---|---|---|
  | A_F_cc95cb50 | fully_modeled/runtime (reflected ?q=) | chromium, firefox, webkit |
  | A_F_424758cf | opaque/runtime | chromium, firefox, webkit |
  | A_F_ecba721e | source_lost/stored_feedback(about) | chromium, firefox, webkit |
  | A_F_ecba721ex2 | source_lost/stored_feedback(about) | chromium, firefox, webkit |
  | A_F_d0ab5cd4 | source_lost/admin_email | chromium, firefox, webkit |
  | A_F_d0ab5cd4x2 | source_lost/admin_email | chromium, firefox, webkit |
  | A_F_83789870 | source_lost/stored_feedback(admin) | chromium, firefox, webkit |
  | A_F_83789870x2 | source_lost/stored_feedback(admin) | chromium, firefox, webkit |
  | A_F_b75b21da | sink_only/product_desc | chromium, firefox, webkit |

  Spot-checked raw per-engine detail: each engine's `matched` list carries the exact token
  (e.g. `SC-search-31d669`, `SC-prod-cd469d`, `SC-email-5bfc9e`), i.e. real execution on
  Firefox and WebKit, not an empty or errored pass.

## Interpretation

These are all `bypassSecurityTrustHtml`-class sinks (Angular's sanitizer deliberately
bypassed) rendering attacker-controlled HTML. That the payloads execute identically on three
independent browser engines is the expected and correct outcome: the vulnerability is in the
application's trust bypass, not in any one engine's quirk. The multi-engine pass turns "assumed
engine-independent" into "observed engine-independent" for all nine.

The one OBSERVED **refutation** (`A_F_b8864ee7`, score-board description) is engine-independent
by construction — it is refuted by live API write-probes (`denyAll` → 401 on every write verb,
incl. as admin) plus static origin analysis, not by a browser observation — so it needs no
matrix and is unaffected.

## What changed in the harness

- **`setup.sh`** now provisions all three engines (`playwright install chromium firefox webkit`
  + `install-deps webkit`), best-effort, and prints which engines actually launch. The printed
  run command uses `--engines auto`, which confirms on exactly the engines present. A
  chromium-only host still reproduces identical verdicts (each `engines_confirmed` just lists
  the engines that were available) — honest degradation via `available_engines()`, unchanged.
- **Canonical results promoted to the multi-engine run.** `sample_results/results.jsonl` is now
  the 3-engine output; the previous chromium-only baseline is preserved beside it as
  `sample_results/results.chromium-only.jsonl`. Verdicts are identical between them.
- No change to any strategy, oracle, contract, or the candidate corpus. The matrix machinery
  (`observe_matrix`, `available_engines`, `engines_confirmed`, the `engine_note` provenance)
  already existed since Stage 3 — this round exercised it across real Firefox and WebKit for
  the first time.

## Open gaps after this round

Multi-engine confirmation is **closed**. Remaining gaps are purely about vuln *classes* Stage 1
cannot emit — prototype-pollution gadget chains, DOM clobbering, the server-side injection
surface — which need a different upstream generator feeding this same evidence/oracle
machinery, not a Stage 2 change.
