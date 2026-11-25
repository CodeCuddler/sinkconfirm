# REPORT — Round 18: pattern-based generalization (signature scanner), phase 1

## TL;DR

The Stage-1-B generator stops being a hand-written list of known sinks and becomes a
**signature-driven scanner** that walks the whole server tree and flags dangerous sink *shapes*
wherever they occur. It re-finds every curated sink with an **identical content-hash ID** (so no
verdict moved) and surfaces **21 new** server-side sink shapes, each held honestly at
STRONG_STATIC INCONCLUSIVE ("reachable, no prover yet"). Confirmed/refuted totals are unchanged:
**20 CONFIRMED / 30 REFUTED**; inconclusive rose to 24 (21 discovered + 3 DoS holds). Server-side
corpus 19→40; grand total **20 / 30 / 24 across 74 candidates**. Self-test 17/17.

## The generalization

Previously each server-side sink was a bespoke `_findline` match at a known location. Now a
registry of **signatures** — precise dangerous shapes, not broad "any req.*" — is applied to
every line under `routes/`, `lib/`, `models/`:

- `sequelize.query(\`…${…}\`)` — string-built SQL
- `eval(` / `vm.runInContext(` — dynamic code execution
- `child_process` / `execSync` / `spawnSync` — OS command execution
- `.(find|findOne|findByPk|update|remove|destroy)(… req.(params|body|query) …)` — datastore
  query/update with a request-controlled selector (NoSQLi / IDOR shape)
- `fetch(url|req.body|…)` — server-side fetch of a request-influenced URL (SSRF shape)
- `.includes(allowedUrl)` / `res.redirect(req.|to|url)` — substring/relayed redirect
- `yaml.load(` — unsafe deserialization / resource exhaustion
- `XML_PARSE_NOENT` / `parseXmlString(` — XXE / entity expansion
- `res.sendFile|res.download|fs.readFile(…req.…)` — path traversal
- `jws.verify(…publicKey)` / `expressJwt({secret: publicKey})` — JWT forgery shape

Training/build material is excluded (`data/static/codefixes`, `data/static/codechallenges`,
`lib/scripts`) because those files are displayed as text by the coding-challenge feature, not
executed — scanning them would flag sinks no request can reach.

## Why no verdict moved

Candidate IDs are `sha1(ENGINE|class|rel|line|code)`. A sink the scanner re-finds at the same
line, with the same vuln_class, hashes to the **same ID**. The curated scanners still run first
and emit the canonical 19; the signature scanner drops any match whose `rel:line` coincides with
a curated candidate. Verified: the 19 curated IDs are byte-identical before and after, and a full
`--isolate --reset-between` pass reproduced 11 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE on them.

## The 21 discovered shapes

All `evidence_kind: "discovered_sink"`, confirmed by `confirm_discovered_sink` as STRONG_STATIC
INCONCLUSIVE — reachable dangerous shape, no automated prover yet, explicitly NOT "safe":

- **Data-access with a request-controlled selector ×16**: address, basketItems, captcha,
  delivery, deluxe (×3), order (×2), orderHistory, payment (×2), updateUserProfile, wallet (×2).
  Several are routine owner-scoped lookups; some (e.g. orderHistory's `_id`/`$where`-style update)
  are genuine NoSQLi/IDOR leads. The confirmer does not guess — it holds them for a prover.
- **`yaml.load` ×2** (vulnCodeFixes, vulnCodeSnippet routes) — loads bundled challenge YAML.
- **JWT verify-with-public-key ×1** (`lib/insecurity.ts:55`, the `verify` sibling of the
  `isAuthorized` gate already CONFIRMED).
- **XML entity parse ×1** and **vm run ×1** (`lib/xml.ts`) — the internals behind the curated
  XXE/DoS sinks.

These are attack surface to review or promote, not findings. A discovered sink becomes a
CONFIRMED/REFUTED only when a future round gives its class a dedicated prover.

## Verification

- 19 curated candidate IDs unchanged (diff before/after == none).
- 40/40 records re-validate against the evidence contract; all 21 discovered are INCONCLUSIVE.
- Full `--isolate --reset-between` pass clean; curated verdicts reproduce exactly.
- Self-test 17/17 (including "no server-side strategy confirms offline" and "DoS never CONFIRMED").

## What changed

- `sinkaudit-stage1b/sinkaudit_serverside.py`: `SIGNATURES` registry + `scan_discovered()` with
  runtime-only scan dirs and training/build exclusions; wired into `main()` after the curated
  scanners with a `covered_locs` dedupe.
- `sinkconfirm/strategies_serverside.py`: `confirm_discovered_sink` (honest hold).
- `sinkconfirm/strategies.py`: DISPATCH entry `discovered_sink`.
- `sinkconfirm/scoreboard.py`: "Discovered sink (unverified shape)" class, checked first.
- No change to any curated verdict, the contract, or the oracle.

## Remaining (phase 2+)

- Promote high-value discovered sinks to dedicated provers (orderHistory NoSQL, path traversal
  if any, the command-exec shape).
- Add dataflow (is the request value actually reachable/unsanitized at the sink?) to raise
  discovery precision and auto-triage the routine owner-scoped lookups.
- The DoS holds remain authorized-isolated-only.
