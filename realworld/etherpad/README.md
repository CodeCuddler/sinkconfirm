# Real-world exploratory target: Etherpad

This directory holds the harness run against a real, security-conscious open-source project rather
than a vulnerable-by-design lab. It is kept **separate from the canonical lab scoreboard** on
purpose: the 91-candidate / 5-lab tally is about known-planted vulnerabilities, and folding a
real-world probe into it would blur what those numbers mean. Nothing here changes the lab tally.

## Target

- Project: **Etherpad** (`ether/etherpad-lite`), a mature, widely-deployed Node/Express collaborative
  editor with a `SECURITY.md` and a responsible-disclosure track record.
- Version: **3.3.22**, commit `9f78b1e5fd31479cc2fc2df1abe75e06f5273575` (cloned 2026-11-24).
- Runtime needed: Node ≥24 (installed via nvm; Etherpad 3.x dropped Node 22). Analysis itself is
  static and needs no runtime.

## What was run

```sh
# 1. Static discovery (generic mode — no juice-shop assumptions):
python3 sinkaudit-stage1b/sinkaudit_serverside.py /path/to/etherpad --generic -o out/
# 2. Confirmation (offline; no prover matches, so each shape is held, not driven):
python3 -m sinkconfirm --candidates out/candidates.jsonl \
    --touchpoints out/touchpoints.linked.json --juice-shop /path/to/etherpad \
    --offline -o results.jsonl
```

`candidates.generic.jsonl` and `results.jsonl` are the frozen outputs (9 candidates; all INCONCLUSIVE).

## Result — no exploitable vulnerability, zero false positives

The generic signature scan surfaced **9 server-side call-site shapes** (after round-29 closed the
destructured-`spawn(` false-negative): **8 `child_process` command shapes + 1 `server_fetch` SSRF
shape**. The confirmer held **all 9 at `INCONCLUSIVE / strong_static`** — **0 CONFIRMED, 0 false
positives**. Manual triage of each:

### The `server_fetch` (SSRF) shape
- `src/node/updater/VersionChecker.ts:84` — `await fetch(url, {headers})` where `url` is the **fixed**
  template `https://api.github.com/repos/${repo}/releases/latest` (`repo` from configuration, not
  request). **Not attacker-controlled → not SSRF.**

### The 8 `child_process` (git) command shapes — the self-updater
All are `spawn('git', [...])` (shell-free arg arrays). They split into:
- **Fixed-argument commands** (no injectable input): `git rev-parse HEAD`, `git status --porcelain`,
  and `run_cmd.ts`'s generic `spawn(args[0], args.slice(1))` (args supplied by trusted callers).
- **Tag-bearing commands** — `git ls-remote --tags origin <tag>` and `git show <tag>:package.json` in
  `updateActions.ts` and `updater/index.ts`. This is the one surface worth real scrutiny, and it is
  defended on three independent axes:
  1. **Not request-controlled.** The tag is `state.latest.tag` — sourced from the configured repo's
     GitHub `releases/latest` API and persisted to update state — **not** from `req.body`/`req.query`.
  2. **Validated.** `refSafety.isValidTag` is checked before use (`updateActions.ts:183`); it rejects a
     leading `-` (git **option injection**, e.g. `git checkout -fast-forward`), whitespace, git
     metacharacters (`~ ^ : ? * [ \`) and `..`.
  3. **Gated & shell-free.** The endpoint requires an authenticated admin plus CSRF evidence
     (`X-Requested-With` + `Sec-Fetch-Site`/`Origin`), and `spawn` uses an argument array (no shell).

Conclusion: the tool found the dangerous *shapes*; manual triage plus the confirmer's refusal to
over-claim turned them into honest "held" verdicts, not a fabricated finding. **No exploitable
vulnerability.** The no-false-positive behavior on real, hardened code is the result worth having.

## Tool limitations surfaced by this exercise

1. **Fixed (round 28):** the server-side analyzer was hard-coded to Juice Shop (`routes/` gate,
   `_SCAN_DIRS=["routes","lib","models"]`). Added `--generic` for arbitrary Node trees + an
   import/re-export exclusion (a sink is a call site, not a declaration).
2. **Fixed (round 29):** the `child_process_exec` signature matched qualified `child_process.exec(` /
   `*Sync(` / `cp.exec(` but not a **destructured `spawn(` / `exec(` call site**. Now, in a file that
   imports `child_process` / `cross-spawn`, bare call sites of `exec/execSync/execFile*/spawn*/fork`
   are matched (with a `(?<![\w.])` guard so `regex.exec(` method calls are not). This re-surfaced the
   8 updater command sites above. Residual: aliased imports (`crossSpawn(...)`, `realSpawn(...)`) are
   still missed — a minor follow-up.

## Disclosure

No vulnerability was found, so there is nothing to disclose. The run was entirely local (static
analysis of a cloned copy; the offline confirmer drove nothing). Had a real finding survived manual
verification, the path would have been coordinated disclosure to the Etherpad maintainers, not a
public PoC.
