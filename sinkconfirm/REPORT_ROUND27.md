# Round 27 — a second new confirmed vuln (forged-JWT auth bypass), and an honesty finding

**Grand total: 35 → 36 CONFIRMED, 26 → 25 INCONCLUSIVE** (REFUTED 30, total 91 unchanged). Juice
Shop coverage 22 → 23 of 116. Two things happened this round, and the first is as important as the
second.

## 1. The honesty finding: most remaining `mongo_query_with_req` shapes are false shapes

The natural "continue" from round 26 was to promote the remaining ~16 `mongo_query_with_req`
discovered shapes the same way. Investigating them first showed that would have been **wrong**:

| sink | actual backend | verdict kept |
|---|---|---|
| `wallet.ts`, `payment.ts`, `address.ts`, `basketItems.ts`, `delivery.ts`, `deluxe.ts`, `order.ts`, `updateUserProfile.ts` … | **Sequelize (SQL)** — `Model.findOne({ where: {...} })` | **held INCONCLUSIVE** |
| `reviewsCollection` / `ordersCollection` (marsdb) `$where` | **MongoDB** | already CONFIRMED (≤ r26) |

Only `reviews` and `orders` are Mongo-backed in Juice Shop (`data/mongodb.ts` wraps two marsdb
collections); everything else the scanner tagged `mongo_query_with_req` is an ORM-parameterized SQL
query, owner-scoped on `UserId`/`id`. The `mongo_*` signature is a **false shape** there. The honest
outcome is that those stay **held, not force-confirmed and not dismissed as safe** — exactly where the
harness already parks them. No code change was needed to be correct about them; the value was *not*
manufacturing verdicts.

## 2. The genuinely-confirmable candidate: forged-JWT auth bypass

That left one remaining discovered sink with a real, non-destructive, observable exploit:

```
lib/insecurity.ts:55
  isAuthorized = () => expressJwt({ secret: publicKey })
  verify = (token) => jws.verify(token, publicKey)       // no `algorithms` allowlist
```

With `express-jwt@0.1.3` and no algorithm allowlist, an **unsigned `alg:none`** token verifies. The
prover `_confirm_forged_jwt_none` forges one asserting an admin identity and presents it to the
`isAuthorized()`-gated `GET /api/Users`, confirming **only** on a decisive differential:

| request | result |
|---|---|
| no token | **401** |
| structurally-bogus token | **401** |
| forged `alg:none` admin token | **200 — returns the full user list** |

Observed live exactly that (401 / 401 / 200). The verdict is CONFIRMED with `OBSERVED` evidence and a
reproducible, **read-only** PoC: the forged token only passes the authorization gate so a GET can read
data the caller must not reach; nothing is written. The token asserts an existing identity rather than
creating one.

## Honesty guardrails exercised

- **Exactly one verdict changed.** A full live server-side pass flipped only `X_f19c0c31`
  (INCONCLUSIVE → CONFIRMED); the other 42 verdicts are byte-identical. The frozen baseline was patched
  surgically (verdict-bearing fields only), preserving canonical 3-engine provenance — server-side
  confirmation is API-based and engine-independent.
- **Generalized self-attack trap.** The promoted-prover offline trap now covers the forged-JWT prover
  as well as the two `$where` NoSQL provers: offline, with no target, none may CONFIRM. Suite is 18
  live / 10 offline.
- **No false CONFIRMED is reachable.** Confirmation requires *both* that unauthenticated/garbage
  requests are rejected (401/403) *and* that the forged token is accepted with user records — a build
  that enforced an algorithm allowlist would reject the forged token and the verdict would stay
  INCONCLUSIVE.
- **A bug fixed honestly, in the open.** The first run mislabeled the finding "SQL injection (auth
  bypass)" because the poc `type` string contained the substring `auth_bypass`, which `scoreboard._klass`
  matches before the forged-JWT branch. Renamed the poc type to `forged_jwt_alg_none`; it now labels
  correctly as "Broken authentication (forged JWT)". Caught by eyeballing the regenerated scoreboard —
  a reminder that the scoreboard is a check, not just output.
- **Everything re-agrees.** `verify_harness.py --deep` → 22/22, all 91 records re-validate, scoreboard
  regenerates clean (36C/30R/25I; Juice Shop 23/116).

## Files changed this round

- `sinkconfirm/sinkconfirm/strategies_serverside.py` — `_confirm_forged_jwt_none` + dispatch branch
- `sinkconfirm/sinkconfirm/selftest.py` — promoted-prover trap generalized to include forged-JWT
- `sinkconfirm/scoreboard.py` — caveat 13→14 server-side confirms
- `sinkconfirm/sample_results/results.serverside.jsonl` — one record promoted (surgical)
- `sinkconfirm/CONSOLIDATED_SCOREBOARD.md`, `MANIFEST.json`, `HANDOFF.md`, `sinkconfirm/REPORT_ROUND27.md` (new)

## Natural next moves

- The confirmable discovered sinks in Juice Shop's server tier are now essentially exhausted
  (Mongo `$where` ×2, NoSQL review multi-update, forged JWT). What remains is correctly held:
  Sequelize false-shapes, owner-scoped lookups, and the DoS/sandbox paths the harness won't detonate.
- **New targets** needing a runtime not present here (PHP: DVWA/bWAPP/Mutillidae; Java: WebGoat).
- **Harness robustness:** make a live check resilient to a non-dict API response (a target dying
  mid-run currently raises a `TypeError` instead of degrading to "unreachable").
- **Harness mechanics:** configurable target port; a `--round` bump helper to replace the by-hand
  MANIFEST/tarball edits rounds 24–27 did manually.
