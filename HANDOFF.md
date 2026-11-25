# HANDOFF — read this first in a new session

You have no memory of the sessions that produced this tarball. This file is the whole
briefing: what this project is, what state it's in, how to stand the environment back up
deterministically, and how to keep going. Read `MANIFEST.json` next for the machine-readable
version of the same facts (stage history, exact build caveats, verdict tally).

**Before you trust any number in this tarball, run `python3 verify_harness.py` from the extracted
root** (added round 24; fully offline, no `node_modules`/target/network needed). It re-validates
every frozen verdict against the honesty contract, checks the tally agrees with `MANIFEST.json`,
regenerates the scoreboard byte-identical, and confirms every verdict maps to a real candidate —
exit 0 means the handoff is internally consistent and safe to build on. It takes seconds and is
the fastest way to know a round didn't corrupt the frozen state. Add `--deep` (round 25) to also
regenerate the Stage-1 candidates from source and assert they match the frozen set byte-for-byte
(needs `tree-sitter`; skips honestly without it).

## What this is

A **cross-session AI development harness**, not a one-shot deliverable. Its job is to:

1. Hold the whole two-stage pipeline in one package: the target app (OWASP Juice Shop), the
   candidate **generator** (`sinkaudit-stage1/`, Stage 1), the frozen candidates it produced
   (`candidates/`), and the **confirmer** (`sinkconfirm/`, Stage 2+).
2. Let any session — including one with zero memory of this one — reproduce the exact same
   running environment from the tarball alone, deterministically.
3. Do a round of work (extend the tool, fix a bug, run the candidate set, improve a report).
4. Hand off a new tarball + an updated version of this file, so the chain continues.

Everything below is written for that handoff reader, not for the person who wrote it.

## What is in the tarball (orient here first)

```
HANDOFF.md            <- you are here
MANIFEST.json         <- machine-readable state (round, tally, build caveats, versions)
EGRESS.md             <- egress allowlist: allow these domains BEFORE setup.sh in a restricted sandbox
setup.sh              <- one command to stand the whole environment up
sinkaudit-stage1/     <- STAGE 1: the candidate GENERATOR (a static taint auditor).
                         Run:  python3 sinkaudit-stage1/sinkaudit.py juice-shop/frontend/src -o out
                         It emits candidates.jsonl + touchpoints.linked.json. Asserts NO verdicts.
candidates/
  juice-shop-frontend/
    candidates.jsonl          <- STAGE 1 OUTPUT, FROZEN. The INPUT the confirmer consumes.
    touchpoints.linked.json   <-   (shipped so you need not regenerate; regeneration gives
    touchpoints.json          <-    byte-identical candidate IDs — verified each round.)
juice-shop/           <- the target app (source + built build/ and frontend/dist/)
sinkconfirm/          <- STAGE 2+: the CONFIRMER. Consumes candidates.jsonl, emits verdicts.
```

If a previous handoff confused you about "where do candidates come from" — this is the answer:
**the generator is `sinkaudit-stage1/`, its output is `candidates/juice-shop-frontend/`, and
both are in this tarball.** Nothing external is required.

## The problem this harness works on

**Stage 1** (`sinkaudit-stage1/`, engine `ast-flow-1`) is a static, offline, read-only
source-to-sink taint auditor (tree-sitter based). It scans `juice-shop/frontend/src` and
produces `candidates.jsonl` — a list of *candidate* taint flows (source → sink) with zero
verdicts; Stage 1 is explicitly forbidden from claiming CONFIRMED/REFUTED. Its own docs live in
`sinkaudit-stage1/README.md` / `DESIGN.md`.

**This project is Stage 2 and beyond**: `sinkconfirm/` consumes those candidates and reaches
an honest verdict on each one, under a strict rule: every verdict carries one of four
non-collapsible evidence labels (`OBSERVED` / `STRONG_STATIC` / `ASSUMED` / `UNDETERMINED`),
and the `ConfirmResult` type's own `.validate()` makes the illegal combinations impossible to
construct — CONFIRMED without an observed PoC, or REFUTED without positive evidence, both
raise `AssertionError`. There is no "safe" verdict value. INCONCLUSIVE always carries a named
blocker.

Five stages of work got the 34-candidate Stage-1 corpus from mostly-INCONCLUSIVE to a fully
evidenced split (see `MANIFEST.json`'s `stages` list and `REPORT_*.md` for the detail on
each). The methods that mattered most: per-candidate unique execution tokens (kills
cross-contamination false-CONFIRMEDs — two payloads firing on the same multi-sink page),
identity×engine scoping, a write-then-read prover for server-mediated sinks, and a backward
source-resolver for sinks where Stage 1 lost the input thread.

## What THIS round (round 30) changed — second real-world target (Directus), evidence now n=2

Lab tally **unchanged (36C/30R/25I over 91)**; real-world targets stay out of it. Writeup:
`sinkconfirm/REPORT_ROUND30.md`; evidence under `realworld/directus/`.

- **Target: Directus** (`directus/directus`, commit `4856582`), a widely-used, security-conscious
  TS/Express headless data platform (`security.md` + bug bounty). Scanned the server tree `api/`
  (1277 TS files); static, no boot.
- **8 discovered shapes — a different signature mix than Etherpad** (exercising fetch/yaml/query, which
  Etherpad never hit): 5 `server_fetch` (SSRF) + 2 `yaml_load` (DoS) + 1 `mongo_query_with_req`.
- **All 8 held INCONCLUSIVE — 0 CONFIRMED, 0 false positives.** Triage:
  - the 5 fetches are the `@ai-sdk/anthropic` fetch hook (`url` fixed to `api.anthropic.com`, wrapper
    only rewrites the body) plus a fixed telemetry endpoint — **none request-controlled**;
  - the 2 `yaml.load` are bundled seed/config files (not request content; `js-yaml` v4 `.load` is
    safe-by-default);
  - the 1 NoSQLi is a **false shape** — `licenseManager.update(req.body.license_key)` is a license
    method, not a datastore query (Directus uses knex SQL, not Mongo).
- **No vuln.** Two real targets now (Etherpad + Directus), two clean/held results, zero fabricated
  findings — the no-false-positive behavior holds across different codebases *and* different signatures.
- **Two honest tool limitations recorded** (no code change this round): `mongo_query_with_req`
  over-matches any `.update(`/`.find(` taking `req.*` even on non-datastore receivers; `server_fetch`
  flags `fetch(url,…)` by argument shape, so fixed/SDK-bound wrappers are flagged like request-derived
  ones. Both need light dataflow to separate — hence "shape, held" rather than a false positive.
- Files: `realworld/directus/` (README + evidence, new), `sinkconfirm/REPORT_ROUND30.md` (new),
  `MANIFEST.json`, `HANDOFF.md`. No analyzer/confirmer code changed.

## What round 29 changed — closed the `spawn(` false-negative, Etherpad command surface now exercised

Follow-through on round 28's known gap. Lab tally **unchanged (36C/30R/25I over 91)**; Etherpad stays
out of it. Writeup: `sinkconfirm/REPORT_ROUND29.md`; evidence refreshed under `realworld/etherpad/`.

- **The gap:** the `child_process_exec` signature matched qualified calls (`child_process.exec(`,
  `cp.spawn(`, `*Sync(`) but **not a destructured `spawn(`/`exec(` call site** — so Etherpad's real git
  commands were invisible (a false-negative that made r28's "all clear" partly a blind spot).
- **The fix:** in a file that imports `child_process`/`cross-spawn`, bare call sites of
  `exec/execSync/execFile*/spawn*/fork` are now matched — with a `(?<![\w.])` guard so `regex.exec(`
  method calls are **not** matched, and the import-line exclusion still applies. Precise, not a
  broad `\bexec\(`.
- **Juice Shop BYTE-IDENTICAL:** it has no `child_process` in `routes/lib/models`, so nothing changes
  (verified + `verify_harness.py --deep` CHECK 6).
- **Etherpad re-scan: 1 → 9 shapes** (8 `child_process` git commands + 1 `server_fetch`). The confirmer
  held **all 9 INCONCLUSIVE — 0 CONFIRMED, 0 false positives.**
- **Triage of the now-visible git `spawn` sites:** all are `spawn('git', [...])` (shell-free arg
  arrays). The tag-bearing ones (`ls-remote`/`show <tag>`) are defended three ways: the tag is
  `state.latest.tag` from the configured repo's GitHub releases API (**not request-controlled**), it's
  `isValidTag`-validated (rejects leading `-` option-injection + metacharacters) before use, and the
  endpoint is admin + CSRF gated. **Not a vuln.**
- **Why it matters:** the command surface is now actually exercised rather than a blind spot, so the
  "no exploitable vuln in Etherpad" result is now trustworthy — and the tool still invented nothing.
- Residual (minor): aliased imports (`crossSpawn(...)`, `realSpawn(...)`) are still missed.
- Files: `sinkaudit-stage1b/sinkaudit_serverside.py` (call-site matcher), `realworld/etherpad/`
  (refreshed README + evidence), `sinkconfirm/REPORT_ROUND29.md` (new), `MANIFEST.json`, `HANDOFF.md`.

## What round 28 changed — generalized the analyzer + first real-world target (Etherpad)

A different kind of round: no lab-verdict change (**still 36C/30R/25I over 91** — Etherpad is kept
**out** of that tally on purpose), but the tool learned to look at software it wasn't built for, and
we pointed it at a real secure project for the first time. Writeup: `sinkconfirm/REPORT_ROUND28.md`;
evidence + repro under `realworld/etherpad/`.

- **Why not just "promote more Juice Shop shapes":** the confirmable Juice Shop surface is exhausted
  (round 27). The user asked to try a real, secure OSS project. First finding: the server-side
  analyzer was **hard-coded to Juice Shop** — a `routes/` gate and `_SCAN_DIRS=["routes","lib","models"]`
  — so it literally couldn't look at anything else.
- **Generalized it (`--generic`).** `sinkaudit-stage1b` gained a generic mode: skip the Juice-Shop
  curated probes and the `routes/` gate, run the `SIGNATURES` discovery over an arbitrary Node tree,
  with excludes for deps/VCS/build/tests, CLI/dev tooling (`bin/`), and browser/frontend trees
  (`ui/`, `admin/`, `static/`). Auto-enables when there's no `routes/`.
- **Precision fix:** import and re-export lines (`import {spawn} from 'node:child_process'`) were being
  flagged as sinks. A sink is a **call site, not a declaration**, so those are now skipped. This cut
  Etherpad's noise from 41 → 1.
- **Juice Shop output is BYTE-IDENTICAL** after both changes — verified, and enforced by
  `verify_harness.py --deep` CHECK 6. The generalization is purely additive.
- **First real-world target: Etherpad 3.3.22** (commit `9f78b1e`, needs Node 24 → installed via nvm).
  The generic scan reduced to **one** server-side call-site shape — an SSRF-shape `fetch(url,…)` in the
  self-updater — whose `url` is a **fixed** `api.github.com/repos/${repo}/releases/latest` template
  (`repo` from config, not request) → **not SSRF**. The confirmer held it **INCONCLUSIVE** ("discovered
  ssrf sink shape"). The real command-exec surface (the updater's `spawn`) is hardened where
  request-reachable (admin auth + CSRF + validated git tags + release-signature verification) or
  unreachable (dev tooling).
- **Result: no exploitable vuln, and ZERO false CONFIRMED on real secure code** — the no-false-positive
  behavior is the result worth having, and it's exactly what the honesty contract is for.
- **Known follow-up (open):** the `child_process_exec` signature matches `.exec(`/`*Sync(`/`cp.exec(`
  but not a **destructured `spawn(`/`exec(` call site**, so Etherpad's actual `spawn(...)` calls are a
  false-negative. Tightening it (match call sites of imported dangerous funcs, keep excluding imports)
  is the natural next step.
- Files: `sinkaudit-stage1b/sinkaudit_serverside.py` (`--generic` + import-exclusion),
  `realworld/etherpad/` (README + evidence, new), `sinkconfirm/REPORT_ROUND28.md` (new),
  `MANIFEST.json`, `HANDOFF.md`.

## What round 27 changed — a second new confirmed vuln (forged-JWT auth bypass) + an honesty finding

Tally changes again: **35 → 36 CONFIRMED, 26 → 25 INCONCLUSIVE**. Two things happened. Writeup:
`sinkconfirm/REPORT_ROUND27.md`.

- **Honesty finding first.** The obvious "continue" was to promote the remaining ~16
  `mongo_query_with_req` discovered shapes. On inspection most are **false shapes**:
  `wallet.ts`, `payment.ts`, `address.ts`, `basketItems.ts` etc. are **Sequelize SQL** models
  (`Model.findOne({ where: {...} })`), **not** MongoDB — only `reviewsCollection`/`ordersCollection`
  (marsdb) are Mongo, and those `$where` sinks were already confirmed. So those shapes are correctly
  **left HELD as INCONCLUSIVE**, not force-confirmed as NoSQLi. Forcing them would have been dishonest.
- **The one genuinely-confirmable, non-destructive candidate** was the forged-JWT sink at
  `lib/insecurity.ts:55`: `expressJwt({ secret: publicKey })` / `jws.verify(token, publicKey)` with
  **no algorithm allowlist** (`express-jwt@0.1.3`). The prover (`_confirm_forged_jwt_none`) forges an
  unsigned `alg:none` token asserting admin and drives the `isAuthorized()`-gated `GET /api/Users`,
  confirming **only** on a decisive differential: **no-token = 401, garbage-token = 401, forged = 200**
  (returning user records). Observed live exactly that. Read-only PoC; nothing modified.
- **Exactly one verdict changed** (`X_f19c0c31` INCONCLUSIVE → CONFIRMED); the other 42 server-side
  verdicts are byte-identical. Baseline patched surgically (canonical 3-engine provenance preserved).
- **Self-attack trap generalized** to cover every promoted prover ($where NoSQL *and* forged `alg:none`
  JWT): offline, none may CONFIRM (suite 18 live / 10 offline).
- **Fixed a scoreboard labeling bug** found in the act: a poc `type` containing the substring
  `auth_bypass` was mis-mapped to "SQL injection (auth bypass)"; renamed to `forged_jwt_alg_none` so
  `_klass` labels it "Broken authentication (forged JWT)".
- **Everything re-agrees:** scoreboard regenerated (Juice Shop 23/116; grand 36C/30R/25I),
  `verify_harness.py --deep` → 22/22, all 91 records re-validate.
- Files: `strategies_serverside.py` (prover + dispatch), `selftest.py` (trap), `scoreboard.py`
  (caveat 13→14), `sample_results/results.serverside.jsonl` (one record), `CONSOLIDATED_SCOREBOARD.md`,
  `REPORT_ROUND27.md` (new), `MANIFEST.json`, `HANDOFF.md`.

## What round 26 changed — a NEW confirmed vuln (NoSQL $where injection)

First tally change since round 23: **34 → 35 CONFIRMED, 27 → 26 INCONCLUSIVE** (REFUTED 30 and
total 91 unchanged). Round 26 promoted a long-standing honest INCONCLUSIVE "discovered sink shape"
to a real CONFIRMED finding by writing the prover it was waiting for. Writeup:
`sinkconfirm/REPORT_ROUND26.md`.

- **The sink:** `routes/showProductReviews.ts:36` —
  `db.reviewsCollection.find({ $where: 'this.product == ' + id })` with `id` from `req.params`. The
  Stage-1B scanner had surfaced it as a `mongo_where` shape (triage `where_injection`, "HIGH signal;
  needs a live injection prover") and the harness honestly held it INCONCLUSIVE because no prover
  existed.
- **The prover** (`_confirm_nosql_where_showreviews`, mirrors the existing track-order $where prover):
  drives a benign single-product lookup vs an always-true injection (`1 || 1==1`) and confirms **only**
  on a read-only exfiltration differential. Observed live: benign `GET /rest/products/1/reviews` = **2
  rows**, injected = **29 rows** (all products). CONFIRMED with OBSERVED evidence; **nothing modified**.
- **The DoS path on the same sink is deliberately left unconfirmed.** `showProductReviews` also has a
  `sleep()`/timing DoS (the `noSqlCommandChallenge`); the harness never detonates a denial-of-service
  to prove a finding, and the live selftest's "DoS sinks are never CONFIRMED" check still passes.
- **Exactly one verdict changed:** `X_f5ee0688` INCONCLUSIVE → CONFIRMED; the other 42 server-side
  verdicts are byte-identical. The frozen baseline was patched **surgically** (verdict-bearing fields
  only), preserving the canonical 3-engine provenance — server-side confirmation is API-based and
  engine-independent, so browser-engine metadata is orthogonal to the verdict.
- **New selftest trap** (suite now **18 live / 10 offline**, up from 17/9): the promoted `$where` NoSQL
  provers must never CONFIRM without a live differential (offline → held INCONCLUSIVE).
- **Everything re-agrees:** scoreboard regenerated (Juice Shop 22/116; grand 35C/30R/26I),
  `verify_harness.py --deep` → 22/22, all 91 records re-validate.
- Files: `sinkconfirm/sinkconfirm/strategies_serverside.py` (new prover + dispatch),
  `sinkconfirm/sinkconfirm/selftest.py` (new trap), `sinkconfirm/sample_results/results.serverside.jsonl`
  (one record), `sinkconfirm/CONSOLIDATED_SCOREBOARD.md`, `sinkconfirm/scoreboard.py` (caveat text),
  `sinkconfirm/REPORT_ROUND26.md` (new), `MANIFEST.json`, `HANDOFF.md`.

## What round 25 changed — candidate-regeneration determinism, mechanized

No new vuln class and no new verdict; the tally is unchanged and still proven. Round 25 closes a
loop the handoff has asserted since round 1 but never automated: that the Stage-1 **content-hash
candidate IDs are stable**, so regenerating candidates from source reproduces the frozen set
exactly. Writeup: `sinkconfirm/REPORT_ROUND25.md`.

- **Proven.** Installed the Stage-1 deps (`tree-sitter` + `tree-sitter-typescript`) and re-ran
  **both** generators against the source tree: frontend (`sinkaudit-stage1/sinkaudit.py` on
  `juice-shop/frontend/src`, `ast-flow-1`) → 34 candidates; server-side
  (`sinkaudit-stage1b/sinkaudit_serverside.py` on `juice-shop`, `serverside-flow-1`) → 43. Both
  reproduce the frozen `candidates.jsonl` with **identical id-sets AND full-record equality** (every
  field, not just the id) — **0 differences**.
- **Mechanized as `verify_harness.py` CHECK 6 (opt-in `--deep`).** It regenerates each corpus into a
  temp dir and asserts id-set + full-record equality vs the frozen candidates. It **skips honestly**
  (not a failure) when tree-sitter or the juice-shop source is absent, since it needs the generator
  deps — so the default `verify_harness.py` stays fast and zero-dependency. **22/22 green** with
  `--deep` on this host; **20/20 + 1 skip** where the source is absent.
- **Proven to have teeth:** tampering one frozen candidate record makes CHECK 6 FAIL naming the
  exact id (exit 1); restoring returns to green. A `GENERATORS` table in `verify_harness.py` is the
  single source of truth for which generators are determinism-checked.
- Files: `verify_harness.py` (CHECK 6 + `--deep` + `GENERATORS`), `sinkconfirm/REPORT_ROUND25.md`
  (new), `MANIFEST.json`, `HANDOFF.md`.
- **Run it:** `python3 verify_harness.py --deep` from the extracted root (needs
  `pip install -r sinkaudit-stage1/requirements.txt` for the regeneration; plain
  `python3 verify_harness.py` still runs checks 1–5 with no deps).

## What round 24 changed — VERIFICATION + a handoff-integrity gate

No new vuln class and no new verdict. Round 24 **proves the shipped state still holds** on a
fresh host and **mechanizes the cross-session trust checks** into one offline command. The grand
total is unchanged — 34 CONFIRMED / 30 REFUTED / 27 INCONCLUSIVE across 91 candidates — but it is
now *proven*, not merely restated. Writeup: `sinkconfirm/REPORT_ROUND24.md`.

- **Clean reproduction on a fresh host.** Node v22.23.5 / Python 3.13.18 / chromium-only
  (firefox/webkit not provisioned → the tool degraded honestly to chromium via `--engines auto`,
  the path round 8 guarantees reproduces identical verdicts on). `setup.sh` absorbed the host with
  no edits: root deps reinstalled (1315 pkgs, 56s), sqlite3 addon rebuilt, Juice Shop up on :3000
  in ~2s.
- **Full live regression, zero drift, both Juice Shop corpora** (`--isolate --reset-between`):
  frontend 34 → **9 CONFIRMED / 25 REFUTED**, server-side 43 → **12 CONFIRMED / 5 REFUTED / 26
  INCONCLUSIVE**; per-id verdict+strength diff vs the frozen baselines == **NONE** in both;
  **77/77 resets ok**, 0 reset_failed / 0 strategy error. Live self-attack suite **17/17**
  (incl. the benign-no-fire, true-positive, cross-contamination, and bypass-found checks). All 91
  frozen records across 6 corpora re-validate under the `ConfirmResult` contract.
- **NEW deliverable: `verify_harness.py` at the tarball root** — "attack your own handoff". An
  offline, one-command gate (exit 0 iff consistent) with five checks: (1) **CONTRACT** every frozen
  verdict re-validates (no-false-CONFIRMED/REFUTED invariants); (2) **TALLY** the summed results
  tally *and* each per-lab `confirmed` count equal `MANIFEST.json`'s declared numbers; (3)
  **SCOREBOARD** `scoreboard.py` regenerates `CONSOLIDATED_SCOREBOARD.md` byte-identical; (4)
  **BIJECTION** every verdict maps to a real candidate and vice versa (no orphan verdict, no dropped
  candidate) for the two corpora that ship a `candidates.jsonl`; (5) **SELFTEST** the
  dependency-free offline self-attack checks pass. **20/20 green** on this tarball. It reuses
  `scoreboard.py`'s `CORPORA`+`KNOWN_VULNS` as the single source of truth, so a new corpus added
  there is verified here automatically.
- **Proven to have teeth** by 3 fault-injection tests on a throwaway copy: an illegal verdict flip
  trips CHECK 1 (and correctly cascades to 2+3); a `MANIFEST` tally lie trips only CHECK 2; a
  dropped candidate trips only CHECK 4; each exits 1; restoring the file returns to 0.
- **`setup.sh` runs the gate as a final NON-FATAL step** so a new session sees the integrity
  verdict immediately without a clean stand-up ever being blocked by it.
- Files: `verify_harness.py` (new), `sinkconfirm/REPORT_ROUND24.md` (new), `setup.sh`,
  `MANIFEST.json`, `HANDOFF.md`.
- **Run it first in any new session:** `python3 verify_harness.py` from the extracted tarball root.
  It tells you in seconds whether the frozen numbers can be trusted before you build on them.

## What round 23 changed — FIFTH TARGET: NodeGoat + PER-LAB COVERAGE TABLE

Two things: a fifth target app, and a per-lab coverage view (confirmed vs each app's own documented
vuln count). Writeup: `sinkconfirm/REPORT_ROUND23.md`; confirmer `vlab-integration/nodegoat_confirm.py`.

- **Target: NodeGoat** (OWASP "Top 10 for Node.js", Express + MongoDB, from `vlab`). The lab's second
  NoSQL/Mongo target — **reused the round-22 Pixi MongoDB lifecycle + `mongorestore --drop` reset**
  (its own mongod on 127.0.0.1:**27018**, independent of Pixi's 27017; the vendored mongod binaries
  were reused, not re-downloaded). Cloned `OWASP/NodeGoat@c5cb68a`, applied vlab's driver patch
  (mongodb 2.x→3.7, connect sites rewritten to v3), `npm install` (393 pkgs), seeded with the app's
  own `artifacts/db-reset.js`, golden `mongodump`, `node server.js` on :4000. New wrinkle: NodeGoat
  is a **session-cookie web app with CSRF (`csurf`)**, so the confirmer carries a cookie jar + lifts
  the `_csrf` token per form. `nodegoat_confirm.py` is self-bootstrapping like Pixi's.
- **3 CONFIRMED (all observed), reset between each:**
  - **Server-side JS injection → RCE** *(NEW confirmed class)* — `eval(req.body.preTax)` in
    `app/routes/contributions.js:32`. Proven inside the route's `isNaN`/`<=30` guard with a single-cell
    oracle: injected `require('fs').readFileSync('/etc/hostname').length + 2*7`; the stored value equals
    the server's own `host_len+14`, which `parseInt` could never produce → arbitrary server-side JS ran.
  - **NoSQL injection (`$where`)** — `allocations-dao.js` concatenates `threshold` into a Mongo `$where`
    JS string; `0' || '1'=='1` makes it always-true → all users' allocations returned.
  - **Broken access control (IDOR)** — `GET /allocations/:userId` trusts the path `userId` over the
    session → user1 reads user2's allocations.
- Same `ConfirmResult` evidence contract; all 3 re-validate. A5/A9 (misconfig, vulnerable deps) are
  documented NodeGoat categories with no single server-observable PoC → left in the backlog, not forced.
- **NEW: per-lab coverage table** in `scoreboard.py` (and `CONSOLIDATED_SCOREBOARD.md`). For each lab,
  confirmed (observed) vs the app's **own documented** vuln count, with cited denominators:
  Juice Shop 21/116 (18%), VAmPI 4/7 (57%), DVGA 2/21 (10%), Pixi 4/10 (40%), NodeGoat 3/10 (30%) —
  **all labs 34/164 (21%)**. The harness is a targeted confirmer, not an exhaustive scanner, so the
  gap is the backlog. Denominators are grounded in each app's own artifacts (challenges.yml, READMEs,
  tutorial views); Pixi's 10 is the one source-enumerated (no in-repo registry) and flagged as such.
- **Scoreboard: 5 target apps / 6 corpora.** Grand total 34 CONFIRMED / 30 REFUTED / 27 INCONCLUSIVE
  across 91 candidates. Earlier targets' verdicts untouched.
- Files added/changed: `vlab-integration/nodegoat_confirm.py` (+ README), `sinkconfirm/sample_results/
  results.nodegoat.jsonl`, `sinkconfirm/scoreboard.py` (NodeGoat corpus + classes + KNOWN_VULNS +
  coverage section), `MANIFEST.json`, `HANDOFF.md`, `REPORT_ROUND23.md`. NodeGoat vendor ships as the
  companion `vlab-nodegoat-vendor-round23.tar.gz` (reuses the same mongod binaries as Pixi).
- Next targets: the **PHP apps** (DVWA/bWAPP/Mutillidae — need MariaDB + PHP runtime, browser-oriented),
  then Java **WebGoat**. Each new target also gets a `KNOWN_VULNS` entry so it joins the coverage table.

## What round 22 changed — FOURTH TARGET: Pixi (Node/Express + MongoDB), first NoSQL target

Added a fourth target app and, with it, the lab's **first NoSQL / MongoDB-backed** target — so the
`$where`/operator-injection surface the discovery engine reasons about statically (round 19) is now
demonstrated **live**. Writeup: `sinkconfirm/REPORT_ROUND22.md`; confirmer
`vlab-integration/pixi_confirm.py`.

- **Target: Pixi** (DevSlop OWASP MEAN-stack app, Node/Express + MongoDB, from `vlab`). Heaviest
  stand-up so far: needed a DB engine and a Node runtime. Vendored **mongod 7.0.14** +
  **database-tools 100.10.0** into `vlab/environments/pixi/vendor/mongo/bin` (verified they run in
  this container — glibc 2.39 vs the 2.35 build, backward-compatible). Cloned `DevSlop/Pixi@cb716a9`,
  patched it for a modern driver (`mongodb ^3.7.4`, `MONGODB_URI` env, and all **49**
  `mongo.connect((err,db))` call-sites rewritten to the driver-v3 `(err,client)=>client.db()` form —
  two hardcoded-host test connects that the upstream regex misses, included). `npm install
  --omit=dev --ignore-scripts` → 434 packages. Seeded `Pixidb` from the shipped 192 KB dump
  (1052 docs). Web UI :8000, vulnerable API :8090.
- **NEW reset model — `mongorestore --drop`** of a golden Mongo snapshot (vs VAmPI/DVGA's SQLite
  filesystem copy). Pixi opens a fresh `mongo.connect()` per request, so restoring the DB is a
  complete reset with **no app restart**. Verified: 43 users (41 golden + 2 mutating-test probes) →
  one reset → exactly 41 again.
- **`pixi_confirm.py` is self-bootstrapping**: `_ensure_up()` starts mongod, seeds if empty,
  captures the golden snapshot if missing, and starts node — a clean checkout stands up end-to-end.
- **4 CONFIRMED (all observed), reset between each (~0.1s):**
  - **NoSQL injection (auth bypass)** — `POST /api/login` with `{"user":{"$gt":""},"pass":{"$gt":""}}`
    turns the login `findOne` into an operator query that matches the first user → valid JWT with no
    credentials (negative control: plain bad creds denied). New confirmed class.
  - **Broken authentication (forged JWT)** — the JWT secret is hardcoded (`owaspbrokenwebapps` in
    `app/server.conf`); a token forged offline for any `_id` is accepted → impersonation + full-record
    (incl. cleartext password) disclosure via `/api/user/info`.
  - **Broken access control (IDOR)** — `GET /api/picture/:id` reads any picture object with no
    ownership check (the sibling delete path *does* check `creator_id`, proving the read path omits it).
  - **Mass assignment (priv-esc)** — `POST /api/register` copies `req.body.is_admin` straight into the
    stored user → admin account (control without the flag → `is_admin:false`).
- Same `ConfirmResult` evidence contract. **Honesty:** `/api/search` uses `$text:{$search}` which
  coerces to a string — **NOT** operator injection, so it is deliberately not claimed. All 4 records
  re-validate.
- **Scoreboard: 4 target apps / 5 corpora.** Grand total 31 CONFIRMED / 30 REFUTED / 27 INCONCLUSIVE
  across 88 candidates. Earlier targets' verdicts untouched.
- Files added/changed: `vlab-integration/pixi_confirm.py` (+ README updated),
  `sinkconfirm/sample_results/results.pixi.jsonl`, `sinkconfirm/scoreboard.py` (Pixi corpus +
  classes), `MANIFEST.json`, `HANDOFF.md`, `REPORT_ROUND22.md`. The Pixi runtime (mongod dbpath +
  golden snapshot) lives under `vlab/runtime/pixi/` and is NOT in this tarball; the vendored
  binaries/src under `vlab/environments/pixi/vendor/` ship as the **companion tarball
  `vlab-pixi-vendor-round22.tar.gz`** (96 MB — mongod 7.0.14 + db-tools, patched Pixi `src/` with
  `node_modules`, the seed dump). To stand Pixi up in a new session: untar the companion into your
  `vlab/vlab/` tree (so `environments/pixi/vendor/` exists), then run `pixi_confirm.py` — it
  self-bootstraps mongod + seed + golden snapshot + node. If you don't have the companion, `bash
  vlab/bundle/bundle.sh pixi` re-fetches and re-patches the same vendor deterministically (needs
  network to fastdl.mongodb.org + github.com + npm).
- Next vlab targets: **NodeGoat** (Node + MongoDB — reuses the mongod lifecycle + `mongorestore`
  reset shim built this round), then the PHP apps (DVWA/bWAPP/Mutillidae — need MariaDB).

## What round 21 changed — THIRD TARGET: DVGA (GraphQL), a new protocol surface

Added a third target app and, with it, a new protocol (GraphQL) and a new confirmed class (OS
command injection / RCE). Writeup: `sinkconfirm/REPORT_ROUND21.md`; confirmer
`vlab-integration/dvga_confirm.py`.

- **Target: DVGA** (Damn Vulnerable GraphQL App, Flask + SQLite, from `vlab`). Stood up the same
  way as VAmPI (bundle → venv → run), with DVGA's seed-once patch applied and a **venv-first
  PATH** so its internal `os.popen("python3 setup.py")` seed resolves the venv interpreter (vlab
  flagged this; the system python3 lacks the deps). Reset = golden-snapshot restore of `dvga.db`.
- **2 CONFIRMED (observed) + 1 DoS hold**, reset between each (~2s):
  - **GraphQL introspection enabled** (`{__schema{types{name}}}` dumps all 29 types unauth) —
    information / attack-surface disclosure.
  - **OS command injection → RCE** (`systemDebug(arg:"; id")` builds `ps {arg}` and runs it via
    `os.popen`; the injected `id` returned `uid=0(root)`). New confirmed class.
  - DoS hold: GraphQL query batching + deep recursion (no depth/cost limit) — reachable, not
    detonated, under the authorized-scope DoS policy.
- Same `ConfirmResult` evidence contract (the SQLAlchemy-ORM `.like()` search was checked and is
  NOT SQLi — not over-claimed). All 3 records re-validate.
- **Scoreboard: 3 target apps / 4 corpora.** Grand total 27 CONFIRMED / 30 REFUTED / 27
  INCONCLUSIVE across 84 candidates. Earlier targets' verdicts untouched.
- Files added/changed: `vlab-integration/dvga_confirm.py` (+ README updated),
  `sinkconfirm/sample_results/results.dvga.jsonl`, `sinkconfirm/scoreboard.py` (DVGA corpus +
  classes), `MANIFEST.json`, `HANDOFF.md`, `REPORT_ROUND21.md`.
- Next vlab targets: NodeGoat & Pixi (Node + MongoDB — need mongod + node_modules via
  bundle.sh; their NoSQLi maps onto the discovery engine's `$where` prover), then the PHP apps
  (DVWA/bWAPP/Mutillidae — need MariaDB, browser/session-oriented).

## What round 20 changed — SECOND TARGET: VAmPI (vlab), with its own reset system

The harness confirmed vulnerabilities on a **second, entirely different target** for the first
time — proving the evidence contract and the confirm-with-reset model generalize beyond Juice
Shop. Writeup: `sinkconfirm/REPORT_ROUND20.md`; integration in `vlab-integration/`.

- **Target: VAmPI** (Vulnerable REST API, Flask + SQLite), from the `vlab` suite (shipped
  separately as `vlab-9.zip` — 9 deliberately-vulnerable apps under a uniform lifecycle contract
  with a deterministic golden-snapshot reset). Stood up directly under gunicorn on
  `127.0.0.1:5000` (this container has no systemd, so vlab's native systemd install was adapted
  to a direct run + a no-systemd reset shim that reproduces vlab's `stop → restore golden DB →
  start` semantics).
- **4 CONFIRMED (observed), reset between each (~2s via golden snapshot):**
  excessive data exposure (`GET /users/v1/_debug` dumps cleartext passwords unauth),
  mass assignment (`POST /users/v1/register` honors client `admin:true` → admin),
  username enumeration (`POST /users/v1/login` distinct errors), and broken function-level authz
  (`PUT /users/v1/{username}/password` changes another user's password → account takeover).
- **Same evidence contract.** `vlab-integration/vampi_confirm.py` reuses
  `sinkconfirm.result.ConfirmResult` — CONFIRMED only on an observed effect with a PoC. All 4
  records re-validate. Reset-between uses vlab's golden snapshot, not Juice Shop's relaunch.
- **Scoreboard is now multi-target.** `scoreboard.py` CORPORA gained a VAmPI row; the consolidated
  ledger spans 3 targets. Juice Shop verdicts are untouched.
- **To stand up VAmPI (or add more vlab targets):** see `vlab-integration/README.md` — bundle
  (online) → venv + gunicorn → seed → snapshot → run the confirmer with `VAMPI_RT`/`VAMPI_GOLDEN`
  env vars. DVGA (GraphQL), NodeGoat/Pixi (Node+Mongo NoSQLi) and the PHP apps are the natural
  next vlab targets, each a `<env>_confirm.py` + a `results.<env>.jsonl` + a CORPORA row.
- Files added/changed: `vlab-integration/` (new: `vampi_confirm.py`, `README.md`),
  `sinkconfirm/sample_results/results.vampi.jsonl` (new), `sinkconfirm/scoreboard.py` (VAmPI
  corpus + classes), `MANIFEST.json`, `HANDOFF.md`, `REPORT_ROUND20.md`. The `vlab/` tree itself
  is NOT bundled into this tarball (it ships separately as `vlab-9.zip`; the VAmPI runtime venv is
  reinstallable from its vendored wheels).

## What round 19 changed — pattern-based generalization, phase 2 (triage + first promotion)

Phase 2 raises the discovery scanner's precision and closes the discover→promote→confirm loop
for the first time. Writeup: `sinkconfirm/REPORT_ROUND19.md`.

- **The scanner now catches a sink the curated set missed.** A new `mongo_where` signature flags
  `.find({ $where: … })` clauses. That caught `routes/trackOrder.ts` — the classic NoSQL
  *exfiltration* sink (`noSqlOrdersChallenge`) — which the same-line `req.*` signature missed
  because `id` is assigned from `req.params.id` into a local first.
- **First promotion: discover → prove → CONFIRM.** `confirm_discovered_sink` now routes the
  track-order `$where` sink to a live prover (`_confirm_nosql_where_trackorder`): a benign id
  returns 1 order, an always-true `$where` injection (`' || 'a'=='a`) returns 3 — observed
  exfiltration of all orders. **CONFIRMED (observed)**; the discovered hold became a real verdict.
  NoSQL is now confirmed ×2.
- **Ownership-scope triage.** Datastore-query discoveries are annotated `owner_scoped` (selector
  also keys on UserId/SessionId — low signal, likely legitimate), `request_selector` (no
  ownership key — higher signal), or `where_injection` (a `$where` — high signal). The confirmer's
  hold blocker states the signal level, so the 10 routine owner-scoped lookups are separated from
  the 6 higher-signal leads instead of all reading alike. (Triage annotates; it never dismisses —
  all remain INCONCLUSIVE, not "safe".)
- **Integrity preserved.** 19 curated IDs byte-identical; all curated verdicts reproduce
  (11C/5R/3I). 43/43 records re-validate; self-test 17/17. Promoted CONFIRMED is classified by its
  real class (NoSQL), not as "discovered".
- Files changed: `sinkaudit-stage1b/sinkaudit_serverside.py` (`mongo_where` sig + triage),
  `sinkconfirm/strategies_serverside.py` (`_confirm_nosql_where_trackorder` + triage-aware holds),
  `sinkconfirm/scoreboard.py` (promoted-CONFIRMED classification), the frozen candidates/results,
  `REPORT_ROUND19.md`, docs.
- **How to promote the next one:** add a prover branch in `confirm_discovered_sink` keyed on the
  signature/file, drive it live, return CONFIRMED on an observed effect or an honest hold otherwise.

## What round 18 changed — pattern-based generalization (signature scanner), phase 1

The generator stops being a list of hand-written known sinks and becomes a **signature-driven
scanner** that walks the whole server tree (`routes/`, `lib/`, `models/`) and flags dangerous
sink SHAPES wherever they occur. This is phase 1 of the "real server-tier engine" work. Writeup:
`sinkconfirm/REPORT_ROUND18.md`.

- **How it preserves every verdict.** Candidate IDs are `sha1(class|rel|line|code)`, so a sink
  the scanner re-finds at the same line with the same class produces the **same ID**. The 19
  curated candidates are emitted exactly as before (verified: their IDs are byte-identical), and
  the scanner's matches that coincide with them (by `rel:line`) are dropped. So all 20 CONFIRMED
  / 30 REFUTED verdicts are untouched.
- **What it discovered.** 21 NEW server-side sink shapes with no dedicated prover yet:
  data-access with a request-controlled selector ×16 (address, basketItems, delivery, deluxe,
  order, orderHistory, payment, wallet, updateUserProfile), `yaml.load` ×2, a sibling
  JWT-verify-with-public-key site ×1, XML entity parse ×1, `vm` run ×1. Each is emitted with
  `evidence_kind: "discovered_sink"` and confirmed as **STRONG_STATIC INCONCLUSIVE** by
  `confirm_discovered_sink` — "reachable shape, no automated prover, NOT safe". Never CONFIRMED.
- **Signatures** live in `SIGNATURES` in `sinkaudit-stage1b/sinkaudit_serverside.py` (precise
  dangerous shapes: string-built SQL, eval, vm, child_process, mongo-query-with-req, server
  fetch, substring redirect allowlist, yaml.load, XML entity parse, sendFile-with-req,
  jwt-verify-with-publicKey). Training/build material is excluded (`data/static/codefixes`,
  `lib/scripts`) so no unreachable "sinks" are flagged. Self-test still 17/17.
- **Next phase.** Promote a discovered sink to a dedicated confirmer by writing its prover (e.g.
  the orderHistory `$where`/`_id` NoSQL sites, or a path-traversal prover). The discovery engine
  already surfaces them; each promotion turns an INCONCLUSIVE into a CONFIRMED/REFUTED with a PoC.
- Files changed: `sinkaudit-stage1b/sinkaudit_serverside.py` (SIGNATURES + scan_discovered),
  `sinkconfirm/strategies.py` (+discovered_sink dispatch), `sinkconfirm/strategies_serverside.py`
  (+confirm_discovered_sink), `sinkconfirm/scoreboard.py`, `candidates/juice-shop-serverside/candidates.jsonl`
  (19→40), `sinkconfirm/sample_results/results.serverside.jsonl`, `REPORT_ROUND18.md`, docs.

## What round 17 changed — capstone: full-pipeline regression + expanded self-attack suite

No new vuln class this round. After many rounds of additions, this round proves the whole
enlarged system still operates correctly end-to-end and hardens the tool against itself.
Writeup: `sinkconfirm/REPORT_ROUND17.md`.

- **Full regression, both corpora, no drift.** Re-ran the frontend corpus (34, multi-engine,
  `--isolate --reset-between`): 9 CONFIRMED / 25 REFUTED, per-id verdict+strength diff vs the
  frozen baseline **NONE**. Server-side corpus (19): 11 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE,
  all re-validate. **Grand total still 20 / 30 / 3 across 53 candidates**, zero reset failures,
  zero strategy errors.
- **Self-attack suite grown 15→17.** `selftest.py` now also asserts (a) **no server-side
  strategy** (SQLi/SSTI/NoSQL/XXE/SSRF/IDOR/weak-cred/change-pw/forged-JWT/redirect) can return
  CONFIRMED without a live observed signal — each degrades to STRONG_STATIC INCONCLUSIVE offline;
  and (b) the **DoS sinks are never CONFIRMED** by the harness (cataloged, not detonated). These
  lock in the false-CONFIRMED guarantees for every class added since round 10.
- Files changed: `sinkconfirm/selftest.py`, `MANIFEST.json`, `HANDOFF.md`, `REPORT_ROUND17.md`.
  No generator/strategy/verdict/contract change.

## What round 16 changed — Forged JWT (RS256→HS256 algorithm confusion)

Added a third broken-authentication sink, **CONFIRMED (observed)**. Writeup:
`sinkconfirm/REPORT_ROUND16.md`.

- **Forged JWT** (`lib/insecurity.ts`, `jwtForgedChallenge`, `A_a16592ff`): tokens are verified
  against the RSA **public** key with no algorithm allowlist, so an **HS256** token
  HMAC-signed with that public key as the secret (RS256→HS256 confusion) is accepted. The
  confirmer reads `encryptionkeys/jwt.pub`, forges an HS256 admin token, presents it, and
  observes the server accept the forged signature (`jwtForgedChallenge` solves). **CONFIRMED**,
  non-destructive (a read-only forged token).
- **Server-side corpus now 19: 11 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE.** All 19 re-validate;
  reset-between clean. New generator detector (family `forged_jwt`) + `_confirm_forged_jwt`
  strategy + scoreboard class. No earlier verdict changed.
- Files changed: `sinkaudit-stage1b/sinkaudit_serverside.py`, `sinkconfirm/strategies_serverside.py`,
  `sinkconfirm/scoreboard.py`, `candidates/juice-shop-serverside/candidates.jsonl` (18→19),
  `sinkconfirm/sample_results/results.serverside.jsonl`, `REPORT_ROUND16.md`, docs.

## What round 15 changed — Broken Authentication (two sinks, both CONFIRMED)

Added the broken-authentication class, grounded in real sinks and **CONFIRMED (observed)**,
non-destructive. Writeup: `sinkconfirm/REPORT_ROUND15.md`.

- **Weak seeded credential** (`data/static/users.yml`, `weakPasswordChallenge`, `A_6a5b5bdc`):
  the administrator account is seeded with the trivially guessable password `admin123`.
  `POST /rest/user/login` as `admin@juice-sh.op`/`admin123` returns a valid admin session.
  **CONFIRMED (observed).**
- **Change password without current password** (`routes/changePassword.ts`,
  `changePasswordBenderChallenge`, `A_fe103a33`): the current-password check runs only
  `if (currentPassword)` is supplied, so omitting it changes the password with no knowledge of
  the old one. A throwaway user's password was changed via `GET /rest/user/change-password?new=&repeat=`
  (no `current`), and the new password then authenticated while the old one stopped working.
  **CONFIRMED (observed).**
- **Server-side corpus now 18: 10 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE.** All 18 re-validate;
  reset-between clean. New generator scanner `scan_broken_auth` (lane `A_`), confirmer
  `confirm_broken_auth`, DISPATCH entry `broken_auth`, scoreboard classes. No earlier verdict changed.
- Files changed: `sinkaudit-stage1b/sinkaudit_serverside.py`, `sinkconfirm/strategies.py`,
  `sinkconfirm/strategies_serverside.py`, `sinkconfirm/scoreboard.py`,
  `candidates/juice-shop-serverside/candidates.jsonl` (16→18),
  `sinkconfirm/sample_results/results.serverside.jsonl`, `REPORT_ROUND15.md`, docs.

## What round 14 changed — Broken Access Control (IDOR) + Unvalidated Redirect

Two more server-side classes, both grounded in real sinks and **CONFIRMED (observed)**, neither
a DoS. Writeup: `sinkconfirm/REPORT_ROUND14.md`.

- **Broken access control / IDOR** (`routes/basket.ts::retrieveBasket`, `basketAccessChallenge`,
  `B_30418413`): `GET /rest/basket/:id` looks up a basket by `req.params.id` behind
  `isAuthorized()` only — authentication, no **ownership** check. A freshly-registered user (who
  owns no seeded basket) read baskets 1–3 and received other accounts' contents. **CONFIRMED
  (observed)**, read-only.
- **Unvalidated redirect** (`lib/insecurity.ts::isRedirectAllowed`, `redirectChallenge`,
  `R_c3242b6e`): the allowlist uses `url.includes(allowedUrl)`, so a URL merely *containing* an
  allowlisted address as a substring passes. `GET /redirect?to=http://attacker.example/?x=<allowlisted>`
  returned **302 → attacker.example**. **CONFIRMED (observed)**, the redirect is not followed.
- **Server-side corpus now 16 candidates: 8 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE.** All 16
  re-validate; reset-between clean. Two new classes in the generator (`scan_access_control`,
  `scan_open_redirect`) and confirmer (`confirm_access_control`, `confirm_open_redirect`), new
  DISPATCH entries, scoreboard classification. No change to any earlier verdict.
- Files changed: `sinkaudit-stage1b/sinkaudit_serverside.py`, `sinkconfirm/strategies.py`,
  `sinkconfirm/strategies_serverside.py`, `sinkconfirm/scoreboard.py`,
  `candidates/juice-shop-serverside/candidates.jsonl` (14→16),
  `sinkconfirm/sample_results/results.serverside.jsonl`, `REPORT_ROUND14.md`, docs.

## What round 13 changed — DoS attack surface cataloged (authorized-scope policy)

Added the **denial-of-service (resource-exhaustion) class** to the server-side generator so the
system's coverage is complete. These are cataloged with reachability evidence and held at
STRONG_STATIC **"reachable, not detonated"** — explicitly never "safe". Writeup:
`sinkconfirm/REPORT_ROUND13.md`.

- **New DoS detectors** in `sinkaudit-stage1b`: `yaml.load` memory bomb (`routes/fileUpload.ts`,
  `yamlBombChallenge`, `S_217cada2`) and XML entity expansion (`lib/xml.ts`, `xxeDosChallenge`,
  `S_0a207493`); the `b2bOrder` vm sink (`S_be430f6a`) is the third. Server-side corpus 12→14:
  **6 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE.**
- **Why they are not CONFIRMED here.** Confirming a DoS means *sending a resource-exhaustion
  payload* — a deliberate outage. That is authorized only against an **isolated instance the
  tester owns** (the private-engagement / offline-copy posture; public programs such as
  Bugcrowd's default scope forbid DoS). The confirmer therefore **does not send DoS payloads**:
  `strategies_serverside._hold_dos` catalogs the sink and records the `_DOS_SCOPE` authorization
  note. In this build the environment's own safety layer also declined to execute DoS payloads,
  so the harness ships them as a complete, auditable catalog rather than fabricated CONFIRMEDs.
- **To upgrade a DoS hold to OBSERVED** (only with explicit authorization, on a dedicated
  throwaway instance): send the documented resource-exhaustion payload and measure the effect
  (HTTP 503 "temporarily not available" / a ~2s vm-timeout error / a markedly longer response
  than a benign control), then let `--reset-between` relaunch the target. The vm 2s timeout
  bounds each attempt and the per-candidate reset recovers the instance, which is what makes
  this safe to run *there*. The harness does not weaponize these — it points at the sink and the
  expected signal; the operator supplies the payload under their authorization.
- Files changed: `sinkaudit-stage1b/sinkaudit_serverside.py` (+2 DoS detectors),
  `sinkconfirm/strategies_serverside.py` (`_hold_dos` + `_DOS_SCOPE`, family-`dos` routing),
  `sinkconfirm/scoreboard.py` (DoS class), `candidates/juice-shop-serverside/candidates.jsonl`
  (12→14), `sinkconfirm/sample_results/results.serverside.jsonl`, `REPORT_ROUND13.md`, docs.

## What round 12 changed — XXE + SSRF added to the server-side corpus

Extended the Stage-1-B generator and confirmer to two more server-side classes, both grounded in
real Juice Shop sinks and confirmed live. Writeup: `sinkconfirm/REPORT_ROUND12.md`.

- **XXE file disclosure** (`routes/fileUpload.ts` → `lib/xml.ts`, `xxeFileDisclosureChallenge`):
  the XML parser runs with `XML_PARSE_NOENT|XML_PARSE_DTDLOAD` + FS providers, so an uploaded
  `.xml` with `<!ENTITY xxe SYSTEM "file:///etc/passwd">` resolves server-side and the handler
  echoes the parsed string back. **CONFIRMED (observed)** — `/etc/passwd` contents disclosed in
  the `/file-upload` response. Candidate `S_cbfc8c8d`.
- **SSRF** (`routes/profileImageUrlUpload.ts`, `ssrfChallenge`): the server `fetch()`es an
  attacker-supplied `imageUrl` and saves the body under `/assets/public/images/uploads/<id>.jpg`.
  Pointing it at the internal `/rest/admin/application-version` and reading that path back
  returned the internal JSON — **CONFIRMED (observed)**, server-side internal fetch + body
  exfiltration. Candidate `S_2a2b6d03`.
- **Server-side corpus now 12 candidates: 6 CONFIRMED / 5 REFUTED / 1 INCONCLUSIVE.** All 12
  re-validate against the contract; reset-between clean. No change to the frontend corpus or any
  existing verdict. Scoreboard (`scoreboard.py`) updated to classify XXE/SSRF.
- Files changed: `sinkaudit-stage1b/sinkaudit_serverside.py` (+2 detectors),
  `sinkconfirm/strategies_serverside.py` (+XXE/SSRF strategies + multipart/form helpers),
  `sinkconfirm/scoreboard.py`, `candidates/juice-shop-serverside/candidates.jsonl` (10→12),
  `sinkconfirm/sample_results/results.serverside.jsonl`, `sinkconfirm/REPORT_ROUND12.md`, docs.

## What round 10 changed — a second generator for the classes Stage 1 can't emit

The last open gap was *coverage*: the Stage-1 frontend DOM-taint engine (`ast-flow-1`)
structurally cannot emit **server-side injection**, **prototype pollution**, or **DOM
clobbering** candidates. This round builds exactly what prior handoffs prescribed — *a second
upstream generator feeding the same evidence/oracle machinery* — rather than hacking Stage 2.
Full writeup: `sinkconfirm/REPORT_ROUND10.md`.

- **New Stage-1-B generator: `sinkaudit-stage1b/sinkaudit_serverside.py`** (engine
  `serverside-flow-1`). Static, read-only, asserts NO verdicts — like Stage 1. Scans the server
  tier (`routes/`,`lib/`) and the frontend and emits schema-1.0 candidates for three new
  `evidence_kind`s: `server_injection`, `prototype_pollution`, `dom_clobbering`. Frozen output:
  `candidates/juice-shop-serverside/candidates.jsonl` (10 candidates). Deterministic
  content-hash IDs (prefix `S_`/`P_`/`C_`).
- **New confirmer strategies: `sinkconfirm/strategies_serverside.py`.** Same four-label contract.
  Run live with `--isolate --reset-between`: **4 CONFIRMED / 5 REFUTED / 1 INCONCLUSIVE.**
  - CONFIRMED (observed, server-tier → engine-independent): SQLi login bypass (admin JWT), UNION
    SQLi (unique sentinel + exfiltrated creds), SSTI (`#{73*1009}`→`73657`), NoSQL operator
    injection (`{$ne:-1}`→ multi-update `modified:29`).
  - REFUTED (positive evidence): captcha `eval` (argument server-generated, not attacker input);
    3× prototype pollution (key not attacker-controlled into a prototype **+** observed live
    `__proto__` non-pollution); DOM clobbering (innerHTML delivery sinks exist but **zero**
    clobberable-named-reference consumers → no gadget).
  - INCONCLUSIVE (strong_static, explicitly NOT "safe"): `b2bOrder` vm sink — reachable with
    attacker code, but the intended PoC is a deliberate DoS, not detonated against a shared target.
- **Minimal integration, no regression.** `contract.py` accepts the new engine + adds a
  `vuln_class` accessor; `strategies.py` DISPATCH gains the three kinds. The existing frontend-XSS
  strategies, the evidence contract, the oracle, the reset logic, and the 34-candidate
  corpus/verdicts are untouched. Self-test still **15/15**; per-candidate reset clean on all 10.
- **Honest negatives.** Prototype pollution and DOM clobbering have no intended challenge in this
  Juice Shop version; the tooling reports that with positive evidence rather than inventing a
  finding, and would surface a real one if the source contained it.
- Files added/changed: `sinkaudit-stage1b/` (new), `candidates/juice-shop-serverside/` (new),
  `sinkconfirm/strategies_serverside.py` (new), `sinkconfirm/REPORT_ROUND10.md` (new),
  `sinkconfirm/sample_results/results.serverside.jsonl` (new), `sinkconfirm/contract.py`,
  `sinkconfirm/strategies.py`, `MANIFEST.json`, `HANDOFF.md`.

## What round 9 changed — multi-engine confirmation (the #1 open gap, closed)

With full network access this round, the two browser engines that were never downloadable in
earlier sandboxes — Firefox and WebKit — were installed, and the **full confirmation matrix was
run for real** across **chromium + firefox + webkit**, reset between every candidate. This
closes the long-standing single-engine caveat. No verdict changed; the evidence under every
CONFIRMED is now strictly stronger. Full writeup: `sinkconfirm/REPORT_ROUND9.md`.

- **All 9 CONFIRMED candidates fire on all three engines.** Each candidate's unique execution
  token matched on chromium AND firefox AND webkit (spot-checked raw per-engine detail: real
  execution, not empty/errored passes). The prior caveat — "CONFIRMEDs scoped to chromium;
  firefox/webkit untested" — is retired; every CONFIRMED now carries
  `engines_confirmed = [chromium, firefox, webkit]`.
- **Verdicts unchanged, evidence richer.** Tally still **9 CONFIRMED / 25 REFUTED / 0
  INCONCLUSIVE**; per-id verdict+strength diff vs the frozen chromium baseline (preserved as
  `sinkconfirm/sample_results/results.chromium-only.jsonl`) is **NONE**. Run health: 34/34
  resets ok, 0 reset_failed / 0 strategy error / 0 retry across the full 3-engine pass.
- **`setup.sh` now provisions all three engines** (`playwright install chromium firefox webkit`
  + `install-deps webkit`, best-effort) and prints which actually launch; the printed run
  command uses `--engines auto`. A chromium-only host still reproduces identical verdicts —
  `BrowserOracle.available_engines()` reports only engines that launch and `--engines auto`
  uses exactly those, so `engines_confirmed` simply lists whatever was present (honest
  degradation, unchanged).
- **Canonical results promoted to the 3-engine run** (`sinkconfirm/sample_results/results.jsonl`
  and the top-level `sinkconfirm/results.jsonl`); the chromium-only baseline is kept beside it.
- No strategy/oracle/contract/corpus change: the matrix machinery (`observe_matrix`,
  `available_engines`, `engines_confirmed`, the `engine_note` provenance) has existed since
  Stage 3 — round 9 is the first time it ran against real Firefox and WebKit.
- Files changed: `setup.sh`, `EGRESS.md` (note on firefox/webkit downloads), `MANIFEST.json`,
  `HANDOFF.md`, new `sinkconfirm/REPORT_ROUND9.md`, promoted `sinkconfirm/sample_results/` +
  `sinkconfirm/results.jsonl`/`results.md`.

## What round 8 changed — verified clean reproduction + launch-kill hardening

This round stood the entire harness up from the round-7 tarball on a **third distinct host**
and ran the full confirmation pass end-to-end. The round-7 reproducibility fixes held: setup
was clean and **every verdict reproduced exactly**. No confirmation or verdict logic was
touched. One latent gap of the same class round 7 fixed was found by inspection and corrected.

- **Full pass reproduced the shipped verdicts with ZERO drift.** All 34 Stage-1 candidates ran
  under `--isolate --reset-between`: **9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE**, a per-ID
  diff against the frozen `sinkconfirm/sample_results/results.jsonl` shows **no differences** in
  verdict or evidence strength for any id. Run health: 34/34 resets `ok=True` (~5.3s each, DB
  wiped every time), **0** `reset_failed`, **0** `strategy: error`, **0** retries. Every
  CONFIRMED carries a PoC; every REFUTED carries positive refutation evidence. Full pass: 6m14s.
- **This host differed again, and setup.sh absorbed it with no edits.** Node **v22.22.0** (one
  patch below the round-7 host's v22.22.2, still below the Angular `^22.22.3` gate — the sed
  patch applied as designed), Python **3.13.15** (was 3.12.3), npm 10.9.4. `lsof` + `fuser`
  present, `ss` absent. `node_modules` shipped empty and the sqlite3 native addon was absent;
  `setup.sh` reinstalled from the lockfiles and `npm rebuild sqlite3` built the addon ("rebuilt
  dependencies successfully") — the round-7 fix doing exactly its job. Juice Shop came up first try.
- **Correction (the one code change this round): `setup.sh`'s launch-kill is no longer
  lsof-only.** The per-candidate reset in `target.py` was made lsof-independent in round 7
  (lsof → ss → fuser → `/proc`), but `setup.sh`'s OWN launch step still freed :3000 with
  `lsof -i:3000` alone — the identical single-tool dependency, just one layer up. It was
  invisible here because lsof was installed, but on a fresh host without lsof it would silently
  fail to free a stale :3000 listener at launch. `setup.sh` now uses a `_listeners_3000` shell
  function that mirrors target.py's chain (lsof → ss → fuser → a pure-`/proc` scan via python3,
  always present since the tool is python). Verified: both the lsof path and the tool-free
  `/proc` path identify the live server PID identically. No behavior change on a host that has
  lsof; a real fix on one that doesn't.
- **No egress changes.** With full-domain access this round, every `setup.sh` download
  succeeded on the first attempt (npm registry, PyPI, the sqlite3 release asset); `EGRESS.md`
  is still accurate and unchanged.
- Files changed this round: `setup.sh` (launch-kill finder), `MANIFEST.json`, `HANDOFF.md`, and
  new `sinkconfirm/REPORT_ROUND8.md`. The regenerated `sinkconfirm/results.jsonl` /
  `results.md` are this round's run output (identical verdicts to the shipped
  `sample_results/`, which remains the frozen baseline).

## What round 7 changed — environment reproducibility

This round did NOT touch any verdict or confirmation logic. It made `setup.sh` actually
self-sufficient on a fresh sandbox, by fixing two things the previous build hosts had silently
provided. Both were found the only way they can be — by standing the harness up from the
tarball on a new host and watching it fail.

- **sqlite3 native addon is now built by `setup.sh`.** `npm install --ignore-scripts` (what
  `setup.sh` uses, deliberately) never compiles sqlite3's `node_sqlite3.node`, so on a fresh
  install `node build/app` died immediately with *"Cannot find module
  .../sqlite3/build/Release/node_sqlite3.node"*. `setup.sh` now runs `npm rebuild sqlite3`
  (conditional on the binary being absent) right after the installs — it fetches the prebuilt
  binary from GitHub release-assets, or compiles from source via node-gyp. This is ALWAYS
  needed after a fresh install in this harness; it was only invisible before because earlier
  hosts carried a pre-populated `node_modules`.
- **The per-candidate reset no longer depends on `lsof`.** `target.py::reset_target()` kills
  whatever is LISTENING on :3000 before each candidate. Round 2 implemented that with `lsof`
  only. This round's sandbox had **no lsof installed**, so the kill silently matched nothing —
  the old server kept running, its DB got deleted out from under it, the relaunched server
  exited on *"Port 3000 is in use"*, and **every candidate degraded to `reset_failed` /
  INCONCLUSIVE**. This is functionally the identical failure the round-2 note warns about, just
  triggered by a missing tool instead of a bad match string. Fixed in two independent layers so
  it can't recur: (1) `setup.sh` now `apt-get install -y lsof` when it's missing, and (2)
  `target.py` gained `_listening_pids()` which tries **lsof → ss → fuser → a pure-`/proc`
  scan** (`_proc_listening_pids`, needs no external tool at all). Either layer alone is enough.
- **EGRESS.md** gained the domains these need: `archive.ubuntu.com` / `security.ubuntu.com`
  (apt lsof) and `objects.githubusercontent.com` (the sqlite3 release asset). `deb.nodesource.com`
  is explicitly NOT needed (apt-get update logs a harmless 403 for it).
- **Re-validated, no verdict drift.** `A_F_cc95cb50` → CONFIRMED (observed, PoC present) and
  `A_F_6ee6348e` → REFUTED (strong_static), both MATCH the shipped `results.jsonl`; per-candidate
  reset back to ~5s. Full tally still **9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE**.
- Files changed this round: `setup.sh`, `sinkconfirm/sinkconfirm/target.py`, `EGRESS.md`,
  `MANIFEST.json`, `HANDOFF.md`, and new `sinkconfirm/REPORT_ROUND7.md`.

## What round 4 changed

- **The score-board write-path search — the last INCONCLUSIVE is closed.**
  `strategies.py::_scoreboard_description_proof()` resolves `A_F_b8864ee7`
  (`bypassSecurityTrustHtml(challenge.description)`). The sink genuinely bypasses Angular
  sanitization and descriptions genuinely contain intentional HTML, so the only question that
  decides the verdict is whether an attacker can *write* `challenge.description` at runtime.
  Three positive-evidence lines say no: (1) the value is seed-time-only, from the bundled
  `challenges.yml` + config substitutions; (2) every runtime REST write path to challenges is
  denied by `security.denyAll()` registered **before** `finale.initialize`, so Express matches
  the deny first — proven **live**: `POST/PUT/PATCH/DELETE /api/Challenges[/:id]` all return 401,
  including with an authenticated **admin** token (which makes it `denyAll`, not a beatable
  authz check), while `GET /api/Challenges` returns 200; (3) no server code mutates the
  `description` column at runtime (only `solved`/`codingChallengeStatus`). Verdict: **REFUTED
  (observed)**. The prompt's "never dismiss score-board as safe" is honored — this refutes one
  specific taint hypothesis with positive evidence and records its scope; it does not wave the
  board off. Full writeup: `REPORT_SCOREBOARD.md`. `runtime.py` gained `put()/patch()/delete()`
  for the probe.
- **Tally: 9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE.** Every one of the 34 Stage-1 candidates
  now carries a CONFIRMED (observed) or REFUTED (positive evidence) verdict. The full
  `--isolate --reset-between` pass still runs clean: zero `strategy: error`, zero retries. Self-
  attack suite 15/15. There is no undecided candidate left — remaining work (below) is about
  coverage and environment, not verdicts.

## Previous round (round 3) — the data-export fuzz campaign

- **The data-export fuzz campaign.** `sinkconfirm/fuzz_sanitizelegacy.py` generates
  136 candidates across 8 self-executing dangerous vectors × 17 named bypass-technique
  families targeting `sanitizeLegacy`'s exact regex shape, runs every one through the REAL
  regex in a REAL `node` subprocess to triage, then verifies every structural survivor LIVE
  end-to-end against the real running server (register → set username → re-login → export →
  reproduce the `document.write` sink → watch for execution). 36 live round trips (30
  survivors + the original 6 Stage-4 payloads), **zero executions**.
  `_dataexport_write_then_read()` in `strategies.py` now returns **REFUTED**, not
  INCONCLUSIVE, backed by a structural soundness argument (quoted in full in
  `REPORT_FUZZ_CAMPAIGN.md` and inline in `strategies.py` as
  `_SANITIZE_LEGACY_SOUNDNESS_ARGUMENT`): sanitizeLegacy runs on the username value alone, and
  any construct carrying the word-character content it needs to be dangerous also hands the
  regex what it needs to destroy it — corroborated, not just suggested, by the campaign's zero
  executions. This is scoped explicitly to this one field/sink; it says nothing about other
  call sites of sanitizeLegacy or other data-export fields.
- **Tally: 9 CONFIRMED / 24 REFUTED / 1 INCONCLUSIVE** (was 9/23/2). The one remaining
  INCONCLUSIVE is `score-board`'s `challenge.description` — untouched this round, still open
  by design (see `HANDOFF.md`'s next-steps list below, item 1 now that data-export is closed).
  A full `--isolate --reset-between` run still completes in one clean pass: zero
  `strategy: error`, zero retries.
- See `REPORT_FUZZ_CAMPAIGN.md` for the full writeup, including why this clears the "positive
  evidence, not absence of trying" bar the project's evidence contract requires for REFUTED.

## Previous round (round 2) — font + per-candidate reset

- **VT323 font self-hosted.** The frontend used to disable Angular's font-inlining
  optimization because the sandbox can't reach `fonts.googleapis.com`. That workaround is
  gone: the font file lives at `juice-shop/frontend/src/assets/public/fonts/VT323-Regular.ttf`
  with a local `@font-face` in `styles.scss`, the Google Fonts `<link>` tags are removed from
  `index.html`, and `angular.json`'s production `optimization` is back to the Angular default
  (`true`). The app needs **zero** network access to Google's font CDN, at build time or at
  runtime.
- **Per-candidate reset.** `sinkconfirm/target.py`: `reset_target()` kills whatever is actually
  **listening on the target port** (not a command-line text match — that bug is why the first
  attempt at this regressed verdicts; see `REPORT_ROUND2.md` for the full root-cause story),
  confirms the port is free, deletes `data/juiceshop.sqlite` (+ sidecars), relaunches, and
  requires two consecutive DB-backed-readiness passes before declaring healthy. `cli.py` runs
  this before every candidate (`--reset-between`, default on for live runs), including under
  `--isolate`, and retries a candidate once if its strategy raised rather than let infra
  flakiness masquerade as a verdict.
- **The tarball ships the built Juice Shop server alongside the tool** (source + `build/` +
  `frontend/dist/`, not `node_modules/` — `setup.sh` reinstalls that from the lockfiles, the
  actually-deterministic step).
- `HANDOFF.md`, `MANIFEST.json`, and `setup.sh` were introduced this round.

## Reading the results across corpora (do this first when reporting status)

There are now **two separate candidate corpora**, and their CONFIRMED counts are NOT one number
— keep them distinct when reporting to a human:

| corpus | generator (engine) | results file | tally |
|---|---|---|---|
| Frontend DOM-XSS | sinkaudit-stage1 (ast-flow-1) | `sinkconfirm/sample_results/results.jsonl` | 9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE |
| Server-side (injection / access-control / auth / redirect / PP / clobbering / DoS / discovered) | sinkaudit-stage1b (serverside-flow-1) | `sinkconfirm/sample_results/results.serverside.jsonl` | 12 CONFIRMED / 5 REFUTED / 26 INCONCLUSIVE |

| VAmPI (vlab target #2) — vulnerable REST API | vlab-integration/vampi_confirm.py (golden-snapshot reset) | `sinkconfirm/sample_results/results.vampi.jsonl` | 4 CONFIRMED / 0 REFUTED / 0 INCONCLUSIVE |
| DVGA (vlab target #3) — Damn Vulnerable GraphQL App | vlab-integration/dvga_confirm.py (golden-snapshot reset) | `sinkconfirm/sample_results/results.dvga.jsonl` | 2 CONFIRMED / 0 REFUTED / 1 INCONCLUSIVE |
| Pixi (vlab target #4) — MEAN-stack (Node/Express + MongoDB) | vlab-integration/pixi_confirm.py (golden-snapshot reset, `mongorestore --drop`) | `sinkconfirm/sample_results/results.pixi.jsonl` | 4 CONFIRMED / 0 REFUTED / 0 INCONCLUSIVE |
| NodeGoat (vlab target #5) — OWASP Top 10 for Node.js (Express + MongoDB) | vlab-integration/nodegoat_confirm.py (golden-snapshot reset, `mongorestore --drop`) | `sinkconfirm/sample_results/results.nodegoat.jsonl` | 3 CONFIRMED / 0 REFUTED / 0 INCONCLUSIVE |

**Grand total: 34 CONFIRMED / 30 REFUTED / 27 INCONCLUSIVE across 91 candidates** (FIVE target
apps now — Juice Shop frontend + server-side, VAmPI, DVGA, Pixi, and NodeGoat).

**Per-lab coverage (confirmed vs each app's own documented vuln count):** Juice Shop 21/116 (18%),
VAmPI 4/7 (57%), DVGA 2/21 (10%), Pixi 4/10 (40%), NodeGoat 3/10 (30%) — all labs **34/164 (21%)**.
See the "Per-lab coverage" section of `sinkconfirm/CONSOLIDATED_SCOREBOARD.md` for cited denominators.
The harness is a targeted confirmer, not an exhaustive scanner, so the gap to 164 is the backlog. Confirmed by
class: DOM/stored XSS ×9, SQL injection ×2 (auth-bypass + UNION), SSTI ×1, **NoSQL ×2** (reviews
multi-update + track-order $where exfiltration), XXE ×1, SSRF ×1, Broken access control (IDOR)
×1, Broken authentication ×3 (weak credential + change password + forged JWT), Unvalidated
redirect ×1. Of the 26 inconclusive, 23 are **discovered** sink shapes held pending a prover
(triaged by signal) and 3 are authorized-scope DoS holds. Round 19 **promoted** one discovered
sink (track-order) to a confirmed NoSQL exfiltration.
The 3 INCONCLUSIVE are the **DoS (resource-exhaustion) sinks**, cataloged as *reachable, not
detonated* (b2bOrder vm, yamlBomb, xxeDos) — see the DoS policy in round-13 notes below.

`sinkconfirm/scoreboard.py` regenerates the consolidated ledger
(`sinkconfirm/CONSOLIDATED_SCOREBOARD.md`) from the frozen results — run it after any new
confirmation pass so the human-readable rollup stays current:
```
cd sinkconfirm && python3 scoreboard.py
```

## Reproducing the environment (deterministically)

```
tar xzf sinkconfirm-harness-roundN.tar.gz && cd sinkconfirm-harness-roundN
bash setup.sh
```

As its final step (round 24) `setup.sh` runs `verify_harness.py` as a **non-fatal** handoff-integrity
gate and prints the verdict; you can also run `python3 verify_harness.py` on its own at any time
(it needs nothing from the runtime — no `node_modules`, no server, no network).

`setup.sh` is idempotent and does, in order: reinstall `juice-shop/node_modules` and
`frontend/node_modules` from the committed lockfiles if missing (NOT shipped in the tarball —
see above) → re-apply the one build patch that doesn't survive a fresh install (Angular CLI's
Node-version gate, see `MANIFEST.json.target.build_caveats`) → rebuild frontend/server only if
the shipped `build/`/`dist/` are missing → install `sinkconfirm`'s Python deps (`playwright`)
→ launch Juice Shop and wait for `:3000` to answer. Read the script before running it; it's
short and every step is commented with why.

If `setup.sh` fails, the things that have actually gone wrong in this sandbox before:
1. **Node version gate.** Angular CLI wants `^22.22.3`; this sandbox has had `v22.22.0`–`v22.22.2`.
   The patch is one `sed` line, already in `setup.sh`; it's conditional so it's a no-op on a host
   whose Node is new enough.
2. **Network egress.** `setup.sh` downloads npm/pip/Playwright deps, the sqlite3 native binary,
   and (if missing) lsof; in a restricted sandbox you must allow the right domains FIRST or those
   steps hang or 403 (that's the sandbox's allowlist, not a code bug). **The exact allowlist —
   required domains, wildcard forms, and what to leave blocked — is in `EGRESS.md` at the tarball
   root.** Configure it before running `setup.sh`. Analysis itself (a confirmation run) is fully
   offline: localhost only.
3. **sqlite3 won't load / server won't boot** — *"Cannot find module .../node_sqlite3.node"*.
   `--ignore-scripts` skipped the native build. `setup.sh` now runs `npm rebuild sqlite3`
   automatically (round-7 fix); if it still fails, the github release-asset host is blocked
   (see EGRESS.md) — allow it, or `cd juice-shop && npm rebuild sqlite3` by hand once allowed.
4. **Every candidate comes back `reset_failed` / INCONCLUSIVE, reset logs show "Port 3000 is in
   use".** The per-candidate kill isn't landing. Round 7 made `target.py::_kill` fall back
   lsof → ss → fuser → `/proc`, so this should no longer happen even with no tools installed; if
   it does, check that nothing OTHER than the harness independently holds :3000, and that
   `/proc` is readable. (Historically this was lsof being absent — round 7 — or a kill-by-argv
   substring never matching — round 2.)
5. **A previous `node build/app` already holding port 3000.** `setup.sh`'s launch step frees it
   by killing whatever is LISTENING on :3000 (by port, not by command-text match — see the
   round-2 note below). As of round 8 that kill is tool-independent (lsof → ss → fuser → a
   pure-`/proc` scan), so it works even on a host with none of those finders installed; if some
   OTHER process independently holds 3000, free it before rerunning.

## Running the confirmation tool

The candidates it consumes are **shipped** at `candidates/juice-shop-frontend/candidates.jsonl`
— you do not generate anything first (though you can; see the next section). From the extracted
tarball root, after `setup.sh` reports Juice Shop is up:

```
cd sinkconfirm && python3 -m sinkconfirm \
  --candidates ../candidates/juice-shop-frontend/candidates.jsonl \
  --touchpoints ../candidates/juice-shop-frontend/touchpoints.linked.json \
  --juice-shop ../juice-shop \
  --target http://localhost:3000 \
  --isolate --reset-between \
  -o results.jsonl
```

(`setup.sh` prints this same command with absolute paths filled in, ready to paste.)

**The round-10 server-side / prototype-pollution / DOM-clobbering candidates** are a SEPARATE
input the same confirmer consumes — point `--candidates` at them instead:

```
cd sinkconfirm && python3 -m sinkconfirm \
  --candidates ../candidates/juice-shop-serverside/candidates.jsonl \
  --touchpoints ../candidates/juice-shop-serverside/touchpoints.linked.json \
  --juice-shop ../juice-shop --target http://localhost:3000 \
  --isolate --reset-between --engines auto -o results_serverside.jsonl
```

Regenerate them with `python3 sinkaudit-stage1b/sinkaudit_serverside.py juice-shop -o candidates/juice-shop-serverside`
(deterministic IDs). Frozen expected output: `sinkconfirm/sample_results/results.serverside.jsonl`.

- `--isolate` runs each candidate in its own killable child process (recommended — a
  Playwright-internal hang is otherwise un-interruptible even with the SIGALRM fallback).
- `--reset-between` is already the default for a live run; `--no-reset-between` turns it off
  if you want the old, faster, state-accumulating behavior for a quick check.
- `--only id1,id2` runs a subset — the fastest way to iterate on one candidate's strategy
  function in `strategies.py` without paying for a full pass.
- Output is `results.jsonl` (machine-readable, one `ConfirmResult` per line, with full
  `evidence`/`poc`/`refutation_evidence`/`provenance` — this is the auditable artifact the
  Grok review asked for) plus a `.md` companion (`reporter.to_markdown()`) that's the same
  data rendered for a human to actually read.
- `sinkconfirm/selftest.py` is the tool attacking itself — run `python3 -m sinkconfirm.selftest
  --target http://localhost:3000 --juice-shop ../juice-shop` (from inside `sinkconfirm/`)
  before trusting any change to `strategies.py`/`runtime.py` (it uses the live target
  automatically when reachable; there is no `--live` flag). It forces false-CONFIRMED and
  false-REFUTED traps and asserts the tool refuses them; one of its checks is the
  cross-contamination regression that motivated per-candidate tokens in the first place. If you
  touch `runtime.py`'s oracle or `target.py`'s reset, re-run this first.

## Regenerating the candidates (Stage 1) — optional, and how to verify it

You never *have* to: `candidates/juice-shop-frontend/candidates.jsonl` is shipped and is the
canonical input the verdicts are computed against. But the generator is included so the pipeline
is whole and the input is not a black box. To regenerate:

```
# install Stage-1's deps once (install-time only; analysis is offline):
pip install --break-system-packages -r sinkaudit-stage1/requirements.txt   # tree-sitter(+tsx)
# scan the frontend source:
python3 sinkaudit-stage1/sinkaudit.py juice-shop/frontend/src -o /tmp/sa
# -> /tmp/sa/candidates.jsonl and /tmp/sa/touchpoints.linked.json
```

The candidate IDs are stable (content-hash based), so a regeneration against the same source
reproduces the **same 34 IDs** — and, as of round 25, the **same full records**. This is no
longer a manual diff: `python3 verify_harness.py --deep` regenerates both corpora and asserts
id-set + full-record equality against the shipped files (CHECK 6). If you ever change the Juice Shop frontend source, regenerating is how you get a
fresh candidate set; drop the new `candidates.jsonl`/`touchpoints.linked.json` into
`candidates/juice-shop-frontend/` and re-run the confirmer. `sinkaudit-stage1/README.md` and
`DESIGN.md` document the generator itself (lanes, tiers, the taint lattice, stable IDs).

Note Stage 1 and Stage 2 are deliberately decoupled: Stage 1 only *reads* source and emits
candidates (no verdicts, no network); Stage 2 does everything live. You can work on either
without the other, but a verdict run always starts from a `candidates.jsonl`.

## Where the verdicts stand and what's still open

See `MANIFEST.json`'s `verdict_tally_after_this_round` and `known_open_gaps`, and
`REPORT_SCOREBOARD.md` for this round's work. In one line: **all 34 Stage-1 candidates are now
settled** — 9 CONFIRMED (observed execution, now on chromium + firefox + webkit) and 25 REFUTED
(positive evidence). **Zero INCONCLUSIVE.** Every verdict carries its evidence; there is no
undecided candidate left. As of round 9 the multi-engine caveat is also closed (every CONFIRMED
reproduced on all three engines). The remaining work is about *coverage* (vuln classes Stage 1
can't emit), not about any undecided candidate or engine scope — do not re-open a settled
verdict without new evidence that overturns the one on file.

## Continuing the work — natural next moves, in roughly ascending effort

1. **Multi-engine confirmation — DONE in round 9.** All 9 CONFIRMEDs were reproduced on
   chromium + firefox + webkit (see `REPORT_ROUND9.md`). `setup.sh` now installs all three and
   `--engines auto` runs the matrix. Nothing left to do here unless a new CONFIRMED is ever
   added, in which case the matrix will cover it automatically.
3. **Classes Stage 1 cannot emit — ADDRESSED in round 10.** Server-side injection, prototype
   pollution, and DOM clobbering now have their own generator (`sinkaudit-stage1b/`, engine
   `serverside-flow-1`) feeding the same confirmer (`strategies_serverside.py`). See
   `REPORT_ROUND10.md`. What remains is *generalizing* that generator (it is pattern-based for
   this target, not a full server-tier taint engine) and extending it to XXE / SSRF / the
   insecure-deserialization DoS family (the DoS ones stay INCONCLUSIVE in a shared harness by
   policy until run on an isolated instance with a watchdog).
4. **Harness mechanics**: `setup.sh` currently assumes port 3000 and a fixed layout; making
   the port configurable end-to-end (not just inside `sinkconfirm --target`), and adding a
   `--round` bump helper that updates `MANIFEST.json` and renames the next tarball, would
   reduce next-session boilerplate.
5. **Generalize the fuzz-campaign pattern.** `fuzz_sanitizelegacy.py`'s shape (generate named
   technique-family candidates → triage through the real engine → verify every structural
   survivor live) closed the data-export gap cleanly. The same shape would apply to any other
   blocklist-style guard this project encounters in the future, if one shows up.

Whatever you pick, **update `MANIFEST.json`'s `stages` list and this file's "What THIS round
changed" section** before handing off again — that's the mechanism that keeps the chain
coherent across sessions with no shared memory.
