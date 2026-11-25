# Round 25 — candidate-regeneration determinism, mechanized

No new vulnerability class and no new verdict. The grand total is unchanged — **34 CONFIRMED /
30 REFUTED / 27 INCONCLUSIVE across 91 candidates, 6 corpora / 5 target apps**. Round 25 closes
a loop the handoff has *asserted* since Stage 1 but never *automated*: that the Stage-1
content-hash candidate IDs are stable, so regenerating candidates from source reproduces the
frozen input exactly. Round 24 gave the handoff an integrity gate for the **verdicts**
(`verify_harness.py`); round 25 extends it to the **inputs those verdicts are computed against**.

## The gap

Every prior handoff says some version of: *"the candidate IDs are stable (content-hash based),
so a regeneration reproduces the same IDs — verified each round by diffing regenerated IDs
against the shipped file."* That verification was real but **manual and uncommitted** — nothing
in the tarball re-derived it, so a new session had to take it on faith or redo it by hand. If a
future source edit, a generator change, or a tree-sitter version bump ever perturbed the IDs, the
frozen `candidates.jsonl` (the canonical input the verdicts are bound to) would silently stop
matching its own generator, and nothing would catch it.

## What round 25 did

### Proved it

Installed the Stage-1 deps (`tree-sitter`, `tree-sitter-typescript`) and re-ran **both**
generators against the shipped source tree:

| generator (engine) | invocation | candidates | vs frozen `candidates.jsonl` |
|---|---|---|---|
| frontend (`ast-flow-1`) | `sinkaudit-stage1/sinkaudit.py juice-shop/frontend/src -o <tmp>` | 34 | **identical id-set + full-record equality** (0 diffs) |
| server-side (`serverside-flow-1`) | `sinkaudit-stage1b/sinkaudit_serverside.py juice-shop -o <tmp>` | 43 | **identical id-set + full-record equality** (0 diffs) |

Not just the IDs — every field of every record matched. The content-hash IDs really are a pure
function of the source, and the frozen inputs are a faithful, reproducible artifact of the
generators, not a black box.

### Mechanized it

Added **CHECK 6** to `verify_harness.py`, opt-in behind `--deep`:

- regenerates each corpus into a throwaway temp dir and asserts the regenerated candidates equal
  the frozen `candidates.jsonl` by **id-set and full record**;
- **skips honestly** (reported `[SKIP]`, not a failure, exit stays 0) when `tree-sitter` isn't
  installed or the juice-shop source isn't in the tarball — so the default `verify_harness.py`
  stays fast and dependency-free, and `--deep` only adds a hard check where it can actually run;
- is driven by a `GENERATORS` table that is the single source of truth for which generators are
  determinism-checked (add a generator there and it's covered).

Results on this host:

```
python3 verify_harness.py            -> 20/20   (checks 1-5, zero deps)
python3 verify_harness.py --deep     -> 22/22   (+ CHECK 6 both corpora)
python3 verify_harness.py --deep     -> 20/20 + 1 skip   (where juice-shop source is absent)
```

### Proved it has teeth

A determinism check that can't fail is worthless, so it was fault-injected: tampering a single
field of one frozen candidate record and re-running `--deep` made CHECK 6 **FAIL, naming the
exact candidate id** whose record no longer matched the generator's output (exit 1); restoring
the file returned it to green. The skip path was confirmed too — running `--deep` against a copy
with the source tree removed reported `[SKIP]` and kept exit 0.

## Files changed this round

- **changed:** `verify_harness.py` (CHECK 6 + `--deep` flag + `GENERATORS` table + a `[SKIP]`
  state in the reporter), `MANIFEST.json` (round 25, stage, env), `HANDOFF.md`
- **new:** `sinkconfirm/REPORT_ROUND25.md`

## What this does and doesn't claim

It does not touch any verdict, generator, or candidate — the frozen state is bit-for-bit the
same. What it adds is that a handoff reader can now settle, in one command, the two questions a
zero-memory session asks about the frozen artifacts: *can I trust the verdicts?* (`verify_harness.py`,
round 24) and *can I trust the inputs those verdicts were computed from?* (`--deep`, round 25).
Both answers are now mechanical and fault-proven, not a matter of re-derivation or faith.

## Natural next moves

1. **New targets** needing a runtime not present here: the PHP apps (DVWA/bWAPP/Mutillidae) and
   Java **WebGoat**. Each gets a `<env>_confirm.py`, a `results.<env>.jsonl`, a `scoreboard.py`
   CORPORA row, and a `KNOWN_VULNS` entry — covered by CHECK 1–4 automatically, and by CHECK 6 if
   it ships a candidate generator.
2. **Generalize the Stage-1-B server-tier engine** beyond its pattern-matched signatures.
3. **Harness mechanics:** make the target port configurable end-to-end; a `--round` bump helper
   that updates `MANIFEST.json` and renames the next tarball (round 24/25 did these edits by hand).
