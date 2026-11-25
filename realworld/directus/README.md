# Real-world exploratory target: Directus

Second real-world target (after Etherpad), kept **separate from the canonical lab scoreboard** for
the same reason: it is a real project, not a planted-vuln lab, so it does not belong in the
91-candidate / 5-lab tally. Nothing here changes that tally.

## Target

- Project: **Directus** (`directus/directus`), a widely-used, security-conscious TypeScript/Express
  headless data platform with a `security.md` and a bug-bounty / coordinated-disclosure program.
- Commit `4856582eec1ea426f115b79a875c44c819fe0b9d` (cloned 2026-11-24; HEAD dated 2026-11-23).
- Scan scope: the server tree **`api/`** (1277 TS files). Static analysis; no install/boot needed.
  The Vue frontend (`app/`) and the flows-operation packages (`packages/`) were out of scope for this
  pass.

## What was run

```sh
python3 sinkaudit-stage1b/sinkaudit_serverside.py /path/to/directus/api --generic -o out/
python3 -m sinkconfirm --candidates out/candidates.jsonl \
    --touchpoints out/touchpoints.linked.json --juice-shop /path/to/directus/api \
    --offline -o results.jsonl
```

`candidates.generic.jsonl` and `results.jsonl` are the frozen outputs (8 candidates; all INCONCLUSIVE).

## Result — no exploitable vulnerability, zero false positives

The generic scan surfaced **8 server-side shapes** — a different signature mix than Etherpad
(exercising the fetch / yaml / datastore-query signatures that Etherpad never touched): **5
`server_fetch` (SSRF) + 2 `yaml_load` (DoS) + 1 `mongo_query_with_req` (NoSQLi)**. The confirmer held
**all 8 at `INCONCLUSIVE / strong_static` — 0 CONFIRMED, 0 false positives.** Triage:

- **5 `server_fetch` (SSRF shapes) — all fixed, non-request destinations:**
  - `src/ai/providers/anthropic-file-support.ts:42,49,74` and `src/ai/files/lib/fetch-provider.ts:7` —
    these are the AI SDK's `fetch` hook; `url` is supplied by `@ai-sdk/anthropic` and always targets
    `https://api.anthropic.com/...`. The wrapper only transforms the request body (file-id markers),
    it does not take a user-supplied URL. Not attacker-controlled.
  - `src/telemetry/lib/send-report.ts:31` — telemetry POST to a fixed Directus endpoint.
- **2 `yaml_load` (DoS shapes) — local, trusted files, not request content:**
  - `src/database/seeds/run.ts:48` — loads bundled DB seed YAML at setup (not request-reachable).
  - `src/utils/require-yaml.ts:6` — loads a YAML file from disk (config). `js-yaml` v4 `.load` is
    safe-by-default (no code execution); the input is a trusted local file.
- **1 `mongo_query_with_req` (NoSQLi shape) — a FALSE shape:**
  - `src/controllers/license.ts:98` — `licenseManager.update(req.body.license_key)`. The signature
    matched `.update(` + `req.body`, but `licenseManager.update` is a license-manager method taking a
    key string, **not** a datastore query/selector. Directus uses SQL via knex, not Mongo. Held,
    correctly, as a shape — never confirmed.

Conclusion: **no exploitable vulnerability**, and the tool again produced **zero false CONFIRMED** on
real, hardened code — this time while exercising entirely different signatures than Etherpad.

## Tool observations from this target (honest limitations)

1. **`mongo_query_with_req` over-matches any `.update(`/`.find(`/… method that takes `req.*`**, even
   when the receiver is not a datastore (here a license manager). This is inherent to a line-level
   shape heuristic with no dataflow; the confirmer holds such matches rather than confirming them, so
   it is noise, not a false positive — but tightening (e.g. requiring a known ORM/driver receiver)
   would cut it.
2. **`server_fetch` flags `fetch(url, …)` by the argument's shape**, so wrapper functions where `url`
   is a parameter bound to a fixed/SDK value are flagged alongside genuine request-derived fetches.
   Distinguishing them needs light dataflow (does `url` trace to request input?), which Stage-1 does
   not do — hence "shape, held."
3. **Scope:** only `api/` was scanned. Directus's intended outbound-request surface (the flows
   "Webhook/Request URL" operation, admin-configured) lives in `packages/` and would also be an
   SSRF *shape* held INCONCLUSIVE — an intended feature, not a bug.

## Disclosure

No vulnerability was found, so there is nothing to disclose. The run was entirely local (static
analysis of a clone; the offline confirmer drove nothing). A real finding would have gone to Directus
via coordinated disclosure, not a public PoC.
