# Stage-1 hand-off package — `candidates.jsonl`

`sinkaudit` is a **candidate generator**. This document specifies the machine contract it emits
for a downstream **confirmation tool** (the tool that decides CONFIRMED / REFUTED / INCONCLUSIVE
by actually testing). sinkaudit never asserts a verdict; every candidate is `"unverified"`.

The package is written to `candidates.jsonl` (one JSON object per candidate) plus
`touchpoints.linked.json` (server-reaching strings with back-links to the candidates they may
feed). Both are **additional** artifacts; `findings.jsonl`, SARIF, `summary.txt`, `index.txt`,
`probe.txt`, and `touchpoints.{txt,json}` are unchanged and still byte-deterministic.

## Why it is decoupled from P1–P5

The human-triage tiers (P1–P5) mix impact, confidence, and opacity. A confirmer should not have
to reverse-engineer what "P2 opaque" meant. The hand-off therefore uses **orthogonal axes**:
what we know (`source`, `sink`, `path`), how far our vision reached (`opacity` / `evidence_kind`),
the facts we recovered just before losing the thread (`opacity_detail`, `suggested_injection`),
and how ready the candidate is for immediate runtime confirmation (`verification_readiness`).
`human_tier` is included only as a cross-reference.

## Schema (version `1.0`, in `schema_version`)

| field | meaning | how a confirmer uses it |
|---|---|---|
| `candidate_id` | stable, content-addressed id | de-dupe, track a candidate across re-scans |
| `engine` / `engine_version` | producer identity | detect when the generator changed under it |
| `schema_version` | hand-off contract version | fail closed on an unknown contract |
| `verification_status` | always `"unverified"` at Stage 1 | the confirmer owns the rest of the lifecycle |
| `evidence_kind` | `static_fully_modeled` \| `static_opaque` \| `static_source_lost` \| `static_sink_only` | pick a strategy: prove a known flow vs. resolve a transform vs. hunt a lost source vs. treat as sink-only lead |
| `opacity` | `fully_modeled` \| `opaque_transform` \| `source_lost` \| `none` | same distinction, as the path property |
| `opacity_detail` | where vision ended + nearest recoverable facts; **never omitted** when lost | know *what* to resolve (named transform, feeding HTTP call, storage key) |
| `sink` | `{family, label, code, at, needs_contexts}` | where to observe; which contexts a payload must break out of |
| `source` | `{kind, expression, at, caveat}` or `null` | the attacker-controlled input to drive, when known |
| `path` | ordered hops the engine actually modelled | reconstruct the flow without re-reading source |
| `impact` / `confidence` | existing axes | prioritise |
| `framework_context` | `{frameworks, bypass_api, sanitizers_seen}` | choose payloads; know the escape-hatch in use; treat `sanitizers_seen` as **unverified** |
| `suggested_injection` | code-named hints: source expr/kind, sink field, route params, storage keys, feeding HTTP calls, component | decide *what to inject, where, and which request fills the scope* |
| `touchpoint_ids` | server-reaching strings in the same file | attempt cross-request / stored cases |
| `verification_readiness` | `high` \| `medium` \| `low` \| `minimal` (derived, **not** a vuln score) | order the runtime work |
| `human_tier` | `P1`–`P5` cross-reference | reconcile with the human report |

### The four epistemic states, concretely

- **`static_fully_modeled`** — known source, fully-modelled path, no opaque step. Highest
  readiness. *Juice Shop:* `search-result` query-param → `bypassSecurityTrustHtml`. The package
  carries `source.kind="url"` and `suggested_injection.source_kind="url"` + the component, so a
  confirmer can drive `?q=<payload>` and observe, without reading the source.
- **`static_opaque`** — known source reaches the sink through a transform the engine could not
  inspect; `opacity_detail.transforms` **names** it. *Juice Shop:* `last-login-ip` —
  `localStorage.getItem('token')` → **`jwtDecode`** → `bypassSecurityTrustHtml`. The package
  gives the storage key (`token`) and the transform to resolve.
- **`static_source_lost`** — a dynamic value reaches the sink but the engine could not trace it
  to a source (async callback / container / cross-file); `opacity_detail.nearest_recoverable_facts`
  carries the **feeding HTTP/service call**, route params, or storage reads seen in scope.
  *Juice Shop:* `about` (`feedbackService.find().pipe(...)`), `data-export`
  (`imageCaptchaService.getCaptcha()`), `administration` (`userService.find()`), `track-result`
  (`trackOrderService.find(orderId)`). These are the real stored/reflected XSS feeders.
- **`static_sink_only`** — a dynamic value with no input-ish facts recovered nearby; lowest-value
  lead, still emitted (never silently dropped).

## The non-negotiable contract

- Every candidate is `"unverified"`. The package contains no CONFIRMED/REFUTED/exploitable claims.
- "No finding" never means "I lost the thread": any unmodelled construct on a tainted path
  surfaces an `opaque_transform` or `source_lost` candidate rather than disappearing.
- Every recovered fact is best-effort and labelled as such; `suggested_injection.note` states
  that the confirmer must establish reachability itself.
- Deterministic: same input tree + options → byte-identical `candidates.jsonl` (verified across
  `-j1` and `-j4`).

## Out of scope (unchanged)

No runtime, network, or browser capability; no reachability or exploitability claim; no
sanitizer-soundness judgement; no cross-file analysis beyond the existing webpack-bundle support.
