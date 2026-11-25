# REPORT — Round 10: a second upstream generator for the classes Stage 1 can't emit

## TL;DR

The last open gap was *coverage*: the Stage-1 frontend DOM-taint engine (`ast-flow-1`)
structurally cannot emit **server-side injection**, **prototype pollution**, or **DOM
clobbering** candidates. The handoff's prescription was explicit — *"a new Stage could consume a
different Stage-1-shaped input for them and reuse this same evidence/oracle machinery."* That is
exactly what this round builds:

- **A new Stage-1-B generator** (`sinkaudit-stage1b/`, engine `serverside-flow-1`) that scans the
  **server tier** (`routes/`, `lib/`) and the **frontend** and emits candidates in the *same*
  schema-1.0 format, asserting no verdicts.
- **New confirmer strategies** (`sinkconfirm/strategies_serverside.py`) that reach honest verdicts
  under the *same* four-label evidence contract — CONFIRMED only on an OBSERVED effect, REFUTED
  only with positive evidence, otherwise INCONCLUSIVE with a named blocker.

The confirmer, contract, oracle, reset-between harness, and `--isolate` runner are reused
unchanged except for accepting the new engine name and dispatching three new `evidence_kind`s.

**10 new candidates, run live with per-candidate reset: 4 CONFIRMED / 5 REFUTED / 1 INCONCLUSIVE.**

## The new candidates and their verdicts

| id | class | sink (file:line) | challenge | verdict | evidence |
|---|---|---|---|---|---|
| S_f6840171 | server_injection / SQLi | routes/login.ts:34 | loginAdminChallenge | **CONFIRMED** (observed) | `email=' OR 1=1--` + wrong password → HTTP 200, JWT for **admin@juice-sh.op** |
| S_c2f982eb | server_injection / SQLi (UNION) | routes/search.ts:23 | unionSqlInjectionChallenge | **CONFIRMED** (observed) | UNION SELECT carrying a unique sentinel returned verbatim **and** exfiltrated a real user's `email::password_hash` |
| S_98058794 | server_injection / SSTI | routes/userProfile.ts:65 | sstiChallenge | **CONFIRMED** (observed) | username `#{73*1009}` → profile renders `73657` (server evaluated the expression) |
| S_0493220d | server_injection / NoSQLi | routes/updateProductReviews.ts:18 | noSqlReviewsChallenge | **CONFIRMED** (observed) | authenticated `PATCH /rest/products/reviews {id:{$ne:-1}}` → `modified: 29` (operator injection, multi-update) |
| S_45f6bb47 | server_injection / eval | routes/captcha.ts:22 | — | **REFUTED** (strong_static) | `eval(expression)` where `expression` is built only from server-side `Math.random()` terms + fixed operators; no request input reaches it |
| S_be430f6a | server_injection / vm eval | routes/b2bOrder.ts:23 | rceChallenge | **INCONCLUSIVE** (strong_static) | user code reaches `vm.runInContext`; the intended PoC is a deliberate **DoS** — not detonated against the shared target by policy. Explicitly **not** "safe" |
| P_ae6a00f1 | prototype_pollution | routes/languages.ts:83 | — | **REFUTED** (strong_static) | iterated key ranges over a server-read i18n file (attacker picks the filename, not merged keys); + live `__proto__` probe observed **no** pollution |
| P_612e0cad | prototype_pollution | routes/vulnCodeFixes.ts:40 | — | **REFUTED** (strong_static) | `CodeFixes[key]` key is server-side data, not request-derived; + observed non-pollution |
| P_01467e6c | prototype_pollution | routes/recycles.ts:14 | — | **REFUTED** (strong_static) | `JSON.parse(req.params.id)` is attacker-controlled but used as a scalar id, never merged into an object graph; + observed non-pollution |
| C_373efe16 | dom_clobbering | frontend/src/app (survey) | — | **REFUTED** (strong_static) | enumerated the clobberable-consumer surface: **N innerHTML delivery sinks, 0 consumers** of a clobberable named reference → no gadget, independent of delivery |

(The exact innerHTML-sink count is recorded in the candidate's `dom_clobbering_survey` and the
verdict's `refutation_evidence`.)

## Why these verdicts are honest, not convenient

- **Every CONFIRMED is an OBSERVED server-tier effect**, captured in the PoC: a bypassed login
  returning an admin JWT; a UNION row carrying a per-run unique sentinel *and* real credentials
  (the sentinel rules out coincidental data); an SSTI arithmetic nonce (`73*1009=73657`, chosen
  so the output can't appear by chance); a NoSQL `modified` count > 1 (a legitimate scalar id
  could modify at most one row). Because these are HTTP observations, they are **browser-engine
  independent** — unlike the DOM-XSS CONFIRMEDs, no engine matrix applies.
- **Every REFUTED carries positive evidence**, never "I tried and nothing happened." The captcha
  `eval` is refuted by reading the source and showing the argument is server-generated; the
  prototype-pollution sinks by static non-controllability **plus** an observed live `__proto__`
  probe that did not pollute a freshly-read object; DOM clobbering by enumerating the consumer
  surface and finding the gadget absent (the delivery sink exists, the consumer does not).
- **The one INCONCLUSIVE is honest about a real, reachable danger.** The `b2bOrder` vm sink is
  reachable with attacker code; its intended exploit is a denial-of-service, which this harness
  will not detonate against a shared target. It is recorded STRONG_STATIC INCONCLUSIVE with that
  exact blocker — explicitly **not** dismissed as safe.
- **Prototype pollution and DOM clobbering have no intended challenge in this Juice Shop
  version**, and the generator + confirmer say so with evidence rather than inventing a finding.
  This is the correct result for those classes on this target, and the machinery would surface a
  real one if the source contained it.

## Integration (what changed, minimally)

- New: `sinkaudit-stage1b/sinkaudit_serverside.py` (generator, engine `serverside-flow-1`), its
  frozen output `candidates/juice-shop-serverside/candidates.jsonl` (10 candidates), and
  `sinkconfirm/strategies_serverside.py` (strategies).
- `sinkconfirm/contract.py`: `SUPPORTED_ENGINE` now also accepts `serverside-flow-1`; added a
  `vuln_class` accessor.
- `sinkconfirm/strategies.py`: `DISPATCH` gains `server_injection`, `prototype_pollution`,
  `dom_clobbering` → the new strategies.
- **No change** to the existing frontend-XSS strategies, the evidence contract, the oracle, the
  reset logic, or the 34-candidate corpus/verdicts. Self-test still 15/15; per-candidate reset
  clean on all 10 new candidates.

## How to reproduce

```
# generate the new-class candidates (deterministic, content-hash IDs):
python3 sinkaudit-stage1b/sinkaudit_serverside.py juice-shop -o candidates/juice-shop-serverside
# confirm them live, resetting the target between each:
cd sinkconfirm && python3 -m sinkconfirm \
  --candidates ../candidates/juice-shop-serverside/candidates.jsonl \
  --touchpoints ../candidates/juice-shop-serverside/touchpoints.linked.json \
  --juice-shop ../juice-shop \
  --target http://localhost:3000 --isolate --reset-between --engines auto \
  -o results_serverside.jsonl
```

Frozen expected output: `sinkconfirm/sample_results/results.serverside.jsonl`.

## Remaining gaps

The three requested classes are now covered by a real generator + confirmer path. What a Stage-1-B
of this shape does **not** yet do is *generalize* beyond the sink shapes it encodes for this
target (it is pattern-based, not a full server-tier taint engine) and it does not cover XXE,
SSRF, or the insecure-deserialization DoS family — each is reachable with the same contract if a
future round adds a detector and a non-destructive (or isolated) prover. The DoS-class sinks
(`vm`, yaml-bomb, XXE-DoS) will stay INCONCLUSIVE in a shared harness by policy until run on a
throwaway instance with a CPU/memory watchdog.
