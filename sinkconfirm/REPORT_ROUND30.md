# Round 30 — a second real-world target (Directus)

Round 28–29 got the tool to the point where it can scan an arbitrary Node tree and actually see its
command/fetch sinks. Round 30 uses that on a **second** real-world project, so the real-world
evidence is no longer n=1. The result: another clean/held sheet, this time exercising entirely
different signatures — and still zero fabricated findings.

The canonical lab tally is **unchanged (36C / 30R / 25I over 91)**; real-world targets live under
`realworld/` and are deliberately kept out of it.

## Target

**Directus** (`directus/directus`, commit `4856582`, HEAD 2026-11-23) — a widely-used,
security-conscious TypeScript/Express headless data platform with a `security.md` and a bug-bounty
program. A clean-or-held result here is a meaningful statement. Scan scope: the server tree `api/`
(1277 TS files). Static analysis; no install or boot.

## What the scan found: 8 shapes, all held, 0 CONFIRMED

A different signature mix than Etherpad (which was command_injection + one fetch) — this run
exercised the fetch, yaml and datastore-query signatures:

| family | signature | count | triage |
|---|---|---|---|
| ssrf | `server_fetch` | 5 | fixed destinations — AI-SDK fetch hook (`api.anthropic.com`) + telemetry endpoint; `url` not request-derived |
| dos | `yaml_load` | 2 | bundled seed/config files, not request content; `js-yaml` v4 `.load` is safe-by-default |
| nosqli | `mongo_query_with_req` | 1 | **false shape** — `licenseManager.update(req.body.license_key)` is a license method, not a datastore query |

The confirmer held **all 8 at `INCONCLUSIVE / strong_static` — 0 CONFIRMED, 0 false positives.**

### The one surface worth scrutiny — AI file fetch

The five `fetch(url, …)` sites looked the most like SSRF, so they got the closest look. They are the
custom `fetch` hook handed to `@ai-sdk/anthropic` (`createAnthropicWithFileSupport`): the SDK supplies
`url` (always `https://api.anthropic.com/...`), and the wrapper only intercepts to transform file-id
markers in the request body. It never takes a user-supplied URL. `fetch-provider.ts` is a generic
wrapper whose `url` is likewise the provider endpoint. **Not attacker-controlled → not SSRF.**

## Two honest tool limitations this target surfaced

Neither produced a false positive (the confirmer held everything), but both are noise worth cutting:

1. **`mongo_query_with_req` over-matches on non-datastore receivers.** Its regex flags any
   `.(find|update|…)(… req.* …)`, so `licenseManager.update(req.body.license_key)` matched even though
   the receiver is not a DB driver. A line-level shape heuristic can't know the receiver's type;
   requiring a known ORM/driver receiver (or a model variable) would cut this.
2. **`server_fetch` flags by argument shape, not dataflow.** `fetch(url, …)` where `url` is a
   parameter bound to a fixed/SDK value is flagged the same as a request-derived URL. Separating them
   needs light dataflow (does `url` trace to request input?), which Stage-1 deliberately doesn't do —
   so these are correctly held as *shapes*, not confirmed.

These are the same lesson as the round-29 `spawn(` gap from the other direction: real-world code keeps
finding the edges of line-level signatures. Each edge is a concrete, honest improvement for a future
round, and none of them has yet produced a false CONFIRMED.

## The cross-target picture

| target | signatures exercised | shapes | CONFIRMED | false positives |
|---|---|---|---|---|
| Etherpad (r28–29) | command_injection (git spawn), 1 fetch | 9 | 0 | 0 |
| Directus (r30) | fetch (SSRF), yaml (DoS), datastore-query | 8 | 0 | 0 |

Two real, security-conscious projects; two different signature profiles; both come back with no
exploitable vulnerability and **zero fabricated findings**. That consistency — the tool finds
dangerous *shapes*, triages honestly, and never over-claims — is the property worth accumulating
evidence for, and it now holds across more than one codebase.

## Files changed this round

- `realworld/directus/` — `README.md`, `candidates.generic.jsonl` (8), `results.jsonl` (8×INCONCLUSIVE)
- `MANIFEST.json`, `HANDOFF.md`, `sinkconfirm/REPORT_ROUND30.md` (new)
- No analyzer/confirmer code changed; Juice Shop byte-identical (`verify_harness.py --deep` 22/22).

## Natural next moves

- **Signature precision (the two limits above):** require a datastore receiver for `mongo_query_with_req`;
  add light dataflow so `server_fetch` separates request-derived URLs from fixed ones. Re-run both real
  targets after.
- **A target that actually trips a confirmable sink** would be the real prize — e.g. an older/known-vulnerable
  release of a project, to prove the real-world pipeline can produce a true CONFIRMED (not just clean sheets).
- **Standing backlog:** harden a live check against non-dict responses; a `--round` bump helper; new-language
  Stage-1 engines.
