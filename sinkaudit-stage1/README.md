# sinkaudit v5

**Static, offline, read-only source-to-sink taint auditor for JS/TS/HTML.**
Finds where *user input* reaches a *dangerous sink* — unguarded, weakly guarded, or guarded
for the wrong context — and hands back only the few items that deserve a human's attention.

Built for large, hostile-to-read targets: minified bundles, webpack builds, and saved sites
with inline `<script>`. It never touches the network; it reads files already on disk (a saved
snapshot, a `wget --mirror`, an extracted bundle).

v5 is a ground-up rewrite of the analysis core on a **real parser** (tree-sitter) with a
**flow-sensitive, inter-procedural taint engine**, while keeping everything that made v4.5 a
good daily driver: lane separation, priority tiers, stable IDs, deterministic output,
progressive reports, touchpoints, and query mode. See [CHANGELOG.md](CHANGELOG.md) for the full
"what changed / why it is now 10/10" and [DESIGN.md](DESIGN.md) for the parser choice, the taint
lattice, and the inter-procedural strategy.

---

## Install

Two small packages (install-time only; analysis itself is fully offline):

```bash
pip install tree-sitter tree-sitter-typescript     # ~3 MB, ships the tsx grammar
# then just run it:
python sinkaudit.py ./site -o out
```

No build step, no network at analysis time, no binary to compile. Python 3.9+.

## Quick start — progressive disclosure

You only ever read the next layer if you need it.

```bash
python sinkaudit.py ./site -o out --probe      # 1. recon only (seconds): what's here, hot units
python sinkaudit.py ./site -o out              # 2. full scan: summary.txt + the rest
cat out/summary.txt                            # 3. ~30 lines: lane×tier table, top sets, ledger
python sinkaudit.py --query out --id A_S_...    # 4. drill into a set
python sinkaudit.py --query out --id A_F_...    # 5. full path, guards, code window for one finding
#   out/index.txt / out/findings.jsonl          everything, one record per line (grep/awk/jq)
```

A scan writes: `probe.txt`, `summary.txt`, `index.txt`, `findings.jsonl`,
`touchpoints.txt`, `touchpoints.json`, and — on request — `findings.sarif` (`--sarif`) and
`ci.json` (`--ci-summary`).

## What a finding looks like

A real fragment from `examples/clean_site` (`--tier 2`):

```
A_S_e3bcf347  P1  MISMATCH  innerHTML = [high, high conf]  x1  (app)
   input location.hash (url) @ app.js:13:34
   A_F_c136d03d  app.js:14:3  document.getElementById("bad").innerHTML = wrong;  <- wrong
   guard encodeURIComponent{url}  -- encodeURIComponent: URL-component encoding only; does NOT
                                     make data safe for HTML/JS/CSS sinks
```

`--query out --id A_F_...` expands any finding to its full provenance path, guards, and code:

```
A_F_2843893d  P1  UNSANITIZED  innerHTML =  [high impact, high confidence, needs html]  [app]
  at      app.js:17:5  [function]
  code    document.querySelector("#msg").innerHTML = e.data;
  input   e.data  (message)  at app.js:17:48
  path
   * e.data  (input)  app.js:17:48
   └─ innerHTML =  (sink)  app.js:17:5
```

**Across a webpack boundary** (from `examples/minified_site`, a minified one-liner) — taint
flows from `location.hash` in module `m102`, across an `n(101)` require import, into the default
export of module `m101`:

```
A_S_b1768964  P1  UNSANITIZED  innerHTML = [high, medium conf]  x1  (app)
   input location.hash (url) @ bundle.min.js:1:190 [m102]
   A_F_5d296f37  bundle.min.js:1:127 [m101]  …t.exports=function(p){document.body.innerHTML=p}…  <- r(…)
```

## Priority tiers (fixed rules, no fuzzy scoring)

| Tier | Meaning |
|------|---------|
| **P1** | user input → critical/high-impact sink, no effective guard (none, or wrong context) |
| **P2** | user input → sink with only a weak guard, or → medium/low-impact sink unguarded |
| **P3** | no user input identified, but a critical/high-impact sink is unguarded |
| **P4** | everything else that still lacks an effective guard |
| **P5** | effective strong guard present |

Impact: `critical` = eval/Function/exec/SQL · `high` = HTML insertion/fs/require ·
`medium` = URL navigation/network/`$(…)` · `low` = CSS/selector.

Every finding also carries an engine **confidence** (high/medium/low): a direct intra-procedural
flow is *high*; an inter-procedural or jQuery-ambiguous one is lower. Filter on it in `--query`.

> A tier is a **triage order, not a verdict.** Verify each hit by hand.

## Lanes

`origin → lane`: `app` = your code · `vendor`, `analytics`, `loader` = third-party ·
`css-data` = skipped. Mark your own code with `--first-party GLOB`, push bundled libraries out
with `--third-party GLOB` / `--third-party-sig REGEX` / `--split-libs`.

## Composition with live tools (touchpoints)

Every server-reaching string literal the client code itself names (an API path, a form action,
a socket URL) is written to `touchpoints.txt` in the exact manifest format a live-probe tool's
`--touchpoints` reader expects, plus `touchpoints.json` with provenance and the cross-origin
"scope-trap" list. This tool never sends a request; it only reads code and lists what's worth a
look.

## CI

```bash
python sinkaudit.py ./site -o out --sarif --ci-summary --fail-on-priority 1
```

- `findings.sarif` — SARIF 2.1.0, uploadable to code-scanning dashboards (GitHub, etc.).
- `ci.json` — compact machine summary (counts by lane×tier, worst priority, top items).
- exit codes: `--fail-on-priority N`, `--fail-on-unsanitized`, `--fail-on-confidence LEVEL`
  (fail only on a P1/P2 at ≥ that confidence — keeps noisy low-confidence hits from breaking CI).

## Determinism

Same input tree + same options → **byte-identical** reports (scan/report digests are in every
header). This holds across repeat runs *and* across `--jobs` values — parallelism never changes
output. IDs hash (side, file, unit, scope, code window, sink, input) so they survive unrelated
edits elsewhere in the tree.

## Extending the tables

```bash
--add-guard  'myEscape=html'            # custom sanitizer (context + optional :weak)
--add-guard  'cleanPath=path:weak'
--add-sink   'renderRaw=html:high'      # custom call sink
--add-source 'config.userInput=storage' # custom source member
--skip-sink  'jQuery('                  # drop a noisy sink class
```

## Common command lines

```bash
python sinkaudit.py ./site -o out --probe                 # recon only (seconds)
python sinkaudit.py ./site -o out                         # probe + observe + return + touchpoints
python sinkaudit.py ./site -o out -j 8                    # parallel across files
python sinkaudit.py ./site -o out --split-libs            # if probe.txt hints at a bundled library
python sinkaudit.py ./site -o out --tier 2 --lane all     # widen the summary
python sinkaudit.py ./a ./b -o out                        # cross-reference two trees
python sinkaudit.py --query out --id A_S_1a2b3c4d
python sinkaudit.py --query out --lane app --prio 1 --sink innerHTML
python sinkaudit.py --query out --type finding --min-confidence high --max-hops 0
python sinkaudit.py --query out --guard-strength weak      # findings "protected" only by a weak guard
python sinkaudit.py --engine-info                          # what the analysis engine models
```

## Honest limitations

See [DESIGN.md](DESIGN.md#limitations) for the full list. In brief: the engine is
flow-sensitive but **not path-sensitive** (branch conditions are not evaluated); field
sensitivity is limited (computed/dynamic keys widen); there is no prototype-chain or general
heap/alias modelling; `eval`/`Function`/dynamic-property are flagged structurally, not resolved;
inter-procedural propagation is summary-based with a bounded fixpoint (very deep call chains may
truncate); cross-*file* inter-procedural flow is not tracked (each file/bundle is its own module
graph). Single huge minified bundles analyse serially (`--jobs` parallelises across files, not
within one file) at roughly 10–20 s per MB of dense code. None of these cause silently dropped
findings — the engine is conservative (it over-taints rather than under-taints at merges) and a
tier is always a triage order to verify, never a proof.
