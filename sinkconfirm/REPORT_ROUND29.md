# Round 29 — closing the `spawn(` false-negative, and a trustworthy Etherpad result

Round 28 ended with a known blind spot: the `child_process_exec` signature matched qualified calls
(`child_process.exec(`, `cp.spawn(`, `*Sync(`) but **not a destructured `spawn(` / `exec(` call
site**. Etherpad imports `{spawn}` and calls `spawn(...)`, so its real command surface was a
false-negative — which meant r28's "no vuln in Etherpad" was partly "didn't look." Round 29 closes
that and re-runs, so the result is now trustworthy rather than a blind spot.

The canonical lab tally is **unchanged (36C / 30R / 25I over 91)**; Etherpad remains out of it
(`realworld/etherpad/`).

## The fix

A destructured import (`import {spawn} from 'node:child_process'`) is correctly skipped as an
import line (round 28), but the *call* `spawn(cmd, args)` was never matched because the signature
required a `cp.`/`child_process.` qualifier or a `*Sync` suffix. The challenge is precision: a bare
`\bexec\(` would match `regexp.exec(str)` and `str.match`-style calls, which are everywhere and are
not command execution.

Resolution — match bare call sites **only with file context**:

- compute, per file, whether it imports `child_process` or `cross-spawn`;
- in such a file, match `(?<![\w.])(execSync|execFileSync|spawnSync|execFile|exec|spawn|fork)\s*\(`
  — the `(?<![\w.])` lookbehind rejects a leading `.` or word char, so `regex.exec(` / `obj.spawn(`
  method calls are excluded;
- the import-line exclusion from round 28 still applies, so the `import {spawn}` line itself isn't
  a candidate.

This is precise: a bare `spawn(` in a file that imports `child_process` is `child_process.spawn`.

**Juice Shop is byte-identical.** Its `routes/lib/models` contain no `child_process` import or call
(checked directly), so the new path never fires there; the frozen 43-candidate corpus regenerates
exactly, enforced by `verify_harness.py --deep` CHECK 6.

## Re-running Etherpad: 1 → 9 shapes, still 0 CONFIRMED

The generic scan now surfaces **9** server-side call-site shapes (was 1): **8 `child_process` git
commands + 1 `server_fetch`**. The confirmer held **all 9 at INCONCLUSIVE — 0 CONFIRMED, 0 false
positives.** Triage of the newly-visible `spawn('git', [...])` sites (all shell-free arg arrays):

- **Fixed-argument** commands (`git rev-parse HEAD`, `git status --porcelain`, and `run_cmd.ts`'s
  generic `spawn(args[0], args.slice(1))` driven by trusted callers) — no injectable input.
- **Tag-bearing** commands (`git ls-remote --tags origin <tag>`, `git show <tag>:package.json`) — the
  one surface worth scrutiny, defended on three independent axes:
  1. **Not request-controlled** — the tag is `state.latest.tag`, sourced from the configured repo's
     GitHub `releases/latest` API, not from `req.body`/`req.query`.
  2. **Validated** — `refSafety.isValidTag` is checked before use (`updateActions.ts:183`); it rejects
     a leading `-` (git option injection, e.g. `git checkout -fast-forward`), whitespace, git
     metacharacters, and `..`.
  3. **Gated & shell-free** — admin + CSRF required to reach it; `spawn` uses an argument array.

Not a vulnerability. The point of round 29 is that we now *know* that from having looked, not from a
signature that couldn't see the calls.

## Why this round matters more than its diff

The tally didn't move and no bug was found, but the epistemic state improved a lot: r28's Etherpad
result had an unexercised command surface, so "no vuln" was partly an artifact of the tool's blind
spot. R29 removes the blind spot, exercises the genuinely-dangerous sinks, and the answer holds —
*and the tool still produced zero false CONFIRMED on a hardened, non-request-controlled command path*.
That is a much stronger statement about both Etherpad and the tool's honesty.

## Files changed this round

- `sinkaudit-stage1b/sinkaudit_serverside.py` — `_CP_IMPORT_RE` / `_CP_CALLSITE_RE` + gated bare
  call-site matching (refactored the discovery emit into a helper)
- `realworld/etherpad/` — refreshed `README.md`, `candidates.generic.jsonl` (9), `results.jsonl` (9×INCONCLUSIVE)
- `MANIFEST.json`, `HANDOFF.md`, `sinkconfirm/REPORT_ROUND29.md` (new)

## Natural next moves

- **Second real-world Node target** to get the real-world evidence past n=1 (now that the command and
  fetch signatures actually exercise a codebase).
- **Residual precision:** aliased imports (`crossSpawn(...)`, `realSpawn(...)`) are still missed; map
  local aliases of child_process functions to catch them.
- **Standing backlog:** harden a live check against non-dict responses; a `--round` bump helper for the
  by-hand MANIFEST/tarball edits; new-language Stage-1 engines for non-JS targets.
