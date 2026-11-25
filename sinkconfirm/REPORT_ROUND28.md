# Round 28 — generalizing the analyzer, and the first real-world target

This round answers the question the user actually asked: *point the tool at an open-source project
that's supposed to be secure and see if it finds anything.* The honest answer has three parts: the
tool couldn't look at non-Juice-Shop code until this round; now it can; and against a real secure
project (Etherpad) it found **no exploitable vulnerability and produced zero false positives** —
which is the result that matters for a tool whose whole thesis is epistemic honesty.

The canonical lab tally is **unchanged (36C / 30R / 25I over 91)**. Etherpad is deliberately kept
**out** of it — that tally is about planted lab vulnerabilities, and a real-world probe doesn't belong
in it. Etherpad's evidence lives under `realworld/etherpad/`.

## 1. The tool was hard-coded to Juice Shop

Pointing `sinkaudit-stage1b` at Etherpad failed immediately: `ERROR: … does not look like a
juice-shop root (no routes/)`. Two Juice-Shop assumptions were baked in:

- a `routes/` existence gate in `main()`, and
- `_SCAN_DIRS = ["routes", "lib", "models"]` — Etherpad's backend lives under `src/node/`.

The general `SIGNATURES`-driven `scan_discovered` engine underneath was already generic; it was just
never reachable on a different layout.

## 2. Generalized it (`--generic`) — additively, Juice Shop untouched

`--generic` (auto-enabled when there is no `routes/`) skips the hand-curated Juice-Shop probes and
runs the signature discovery over the whole tree, excluding what can't be a server request-handler:
dependencies, VCS, build output, tests, CLI/dev tooling (`bin/`, `tools/`, `scripts/`), and
browser/frontend trees (`ui/`, `admin/`, `static/`, `public/`, `client/`).

A precision fix rode along: import and re-export lines were being counted as sinks — the
`child_process_exec` signature's bare-word alternative matched `import {spawn} from
'node:child_process'`. **A sink is a call site, not a declaration**, so import/`export … from`/bare
`require(` lines are now skipped. On Etherpad this cut the discovered set from **41 → 1**.

Both changes are purely additive: **Juice Shop's 43 candidates regenerate byte-identically** (verified
directly and enforced by `verify_harness.py --deep` CHECK 6).

## 3. First real-world target: Etherpad 3.3.22

Mature, widely-deployed Node/Express editor with a `SECURITY.md`; commit `9f78b1e`, Node 24 via nvm
(3.x dropped Node 22). Static analysis needs no runtime. After the excludes and the import fix, the
generic scan produced **one** server-side call-site shape:

- `src/node/updater/VersionChecker.ts:84` — `await fetch(url, {headers})`, an SSRF *shape*. But `url`
  is `https://api.github.com/repos/${repo}/releases/latest` with `repo` from configuration, **not
  request-derived** → not SSRF. The confirmer held it `INCONCLUSIVE / strong_static` ("discovered ssrf
  sink shape") — never CONFIRMED, never dismissed as safe.

The genuinely dangerous surface — the self-updater running `child_process.spawn` of git/package-manager
commands — was triaged by hand:

- Request-reachable only through `src/node/hooks/express/updateActions.ts`, which is hardened in depth:
  `requireAdmin` (401/403), CSRF defense (`X-Requested-With` + `Sec-Fetch-Site`/`Origin`), git-tag
  validation (`refSafety.isValidTag`), and release-signature verification (`trustedKeys`). Command
  arguments are validated tags and fixed invocations, not free input.
- Every other `spawn` site is `bin/` dev tooling or updater internals — not reachable by an HTTP request.

**Outcome: no exploitable vulnerability, and zero false CONFIRMED.** That a narrow static scanner found
the dangerous *shapes*, and that manual triage plus the confirmer's refusal to over-claim turned them
into honest "held" / "not reachable" rather than a fabricated finding, is exactly the behavior this
project exists to guarantee — now demonstrated on real code, not a lab.

## 4. A limitation this surfaced (open, next round)

The `child_process_exec` signature matches `child_process.exec(`, `*Sync(`, and `cp.exec(` but **not a
destructured `spawn(` / `exec(` call site**. Etherpad imports `{spawn}` and calls `spawn(...)`, so its
real command sites are a **false-negative** (we now correctly skip the *import* line, but never matched
the *call*). The fix is to match call sites of dangerous functions that were imported from
`child_process`, while keeping the import-line exclusion. That would re-surface the updater's command
sites — which, as above, triage as hardened.

## Files changed this round

- `sinkaudit-stage1b/sinkaudit_serverside.py` — `--generic` mode + import/re-export exclusion
- `realworld/etherpad/` — `README.md` (target, repro, triage) + `candidates.generic.jsonl` + `results.jsonl` (new)
- `MANIFEST.json`, `HANDOFF.md`, `sinkconfirm/REPORT_ROUND28.md` (new)

## Honest framing for the next session

- The headline is **not** "scanned a real app, all clear." It is: "the tool can now scan arbitrary Node
  trees; on one secure project it found no vuln and, importantly, invented none." One target is one
  data point, and the `spawn(` false-negative means the command surface wasn't fully exercised.
- Good next moves: (a) close the `spawn(`/`exec(` call-site gap and re-run Etherpad; (b) a second
  real-world Node target to make the real-world evidence more than n=1; (c) the standing backlog —
  harden a live check against non-dict responses; a `--round` bump helper for the by-hand MANIFEST/tarball
  edits; new-language Stage-1 engines for non-JS targets.
