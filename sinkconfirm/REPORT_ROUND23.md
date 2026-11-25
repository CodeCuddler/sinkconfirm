# REPORT — Round 23: fifth target NodeGoat + per-lab coverage (confirmed vs known)

## TL;DR

Two things this round:

1. **NodeGoat** (OWASP "Top 10 for Node.js", Express + MongoDB) added as target app #5 — the lab's
   second NoSQL target, reusing the Pixi MongoDB lifecycle + `mongorestore --drop` reset. **3
   CONFIRMED (all OBSERVED)**, including a **new confirmed class: server-side JavaScript injection
   (RCE)** via `eval()`, plus NoSQL `$where` injection and an IDOR — all under the same evidence
   contract, reset between each.
2. **Per-lab coverage table** — for every lab, confirmed (observed) vs the app's **own documented**
   vulnerability count, so you can see how much of each app's known surface the harness has actually
   confirmed. Denominators are grounded in each app's own artifacts (auditable), not guessed.

Grand total across **5 target apps / 6 corpora: 34 CONFIRMED / 30 REFUTED / 27 INCONCLUSIVE across
91 candidates.**

## Per-lab coverage — confirmed vs known

| Lab (target app) | Confirmed (observed) | Known (documented) | Coverage | Known-count source |
|---|---|---|---|---|
| OWASP Juice Shop | **21** | 116 | 18% | `data/static/challenges.yml` (116 canonical challenges) |
| VAmPI | **4** | 7 | 57% | VAmPI README "List of Vulnerabilities" |
| DVGA | **2** | 21 | 10% | DVGA README "Scenarios" (vuln scenarios, excl. recon/install) |
| Pixi | **4** | 10 | 40% | source-enumerated (no in-repo registry) |
| OWASP NodeGoat | **3** | 10 | 30% | `app/views/tutorial/a1..a10` (OWASP Top 10) |
| **All labs** | **34** | **164** | **21%** | — |

**How to read this.** The harness is a *targeted confirmer* of representative and candidate-surfaced
vulnerabilities, not an exhaustive scanner — so `confirmed < known` is expected, and the gap is the
backlog, not a failure. Every confirmed count is an OBSERVED proof under the evidence contract; the
"known" denominator is each app's own documented count. Notes that keep the ratio honest:

- **Juice Shop (21/116):** 116 is the *entire* official challenge set across all categories
  (including many the DOM-taint + server-side generators don't target). The 12 server-side confirms
  map ~1:1 to specific challenges; the 9 frontend confirms are DOM-XSS executions mapping to a
  smaller number of distinct XSS challenges.
- **DVGA (2/21):** 21 counts every scenario; **5 are DoS** scenarios the harness deliberately
  **holds** (authorized-scope policy) rather than detonating, so they are never "confirmed."
- **Pixi (4/10):** Pixi ships no numbered vuln registry, so 10 is **source-enumerated** (NoSQLi,
  broken auth, IDOR, mass assignment, cleartext-password exposure, user enum, missing rate-limit,
  stored XSS, CSRF, SSRF-via-image). It is the one approximate denominator; the other four are the
  apps' own published counts.
- **NodeGoat (3/10):** 10 = the OWASP Top 10 teaching categories; several (A5 misconfig, A9 known-
  vuln components) are design/config lessons with no single server-observable PoC, so the reachable
  ceiling is below 10.

VAmPI's 57% is the highest because its documented set is small and almost entirely server-observable;
Juice Shop's 18% is lowest because its denominator is the full 116-challenge catalogue.

## NodeGoat stand-up

Reused the round-22 MongoDB machinery: cloned `OWASP/NodeGoat@c5cb68a`, applied vlab's driver patch
(mongodb 2.x → `^3.7.4`, the two `MongoClient.connect((err,db))` sites rewritten to the v3
`(err,client)=>client.db()` form), `npm install --omit=dev` (393 pkgs), and **reused the already-
vendored mongod/tools binaries** (no re-download). Seeded with the app's own `artifacts/db-reset.js`
(admin + user1 + user2 + allocations), captured a golden `mongodump`, ran `node server.js` on :4000
against its own mongod on **:27018** (independent of Pixi's :27017). Reset = `mongorestore --drop` of
the golden DB; NodeGoat holds one long-lived client but mongorestore targets the same database, so
restored collections are visible without a restart (health-checked; node restarted only if the check
fails).

New wrinkle vs Pixi: NodeGoat is a **session-cookie web app with CSRF enabled**, so the confirmer
carries a cookie jar and lifts the `_csrf` token from each form before posting.

## Confirmations (all OBSERVED, non-destructive, reset between each)

| id | class | sink | proof |
|---|---|---|---|
| NODEGOAT_ssjs_eval_rce | **Server-side JS injection → RCE** *(new class)* | `eval(req.body.preTax)` — `app/routes/contributions.js:32` | injected `require('fs').readFileSync('/etc/hostname').length + 2*7`; stored value = server's own `host_len+14`. `parseInt` would yield NaN, so only `eval` produces that number → arbitrary server-side JS executed |
| NODEGOAT_nosql_where_allocations | **NoSQL injection (`$where`)** | `allocations-dao.js:78` `$where` string built from `threshold` | `threshold=0' \|\| '1'=='1` → always-true predicate → all users' allocations returned vs one for the baseline |
| NODEGOAT_idor_allocations | **Broken access control (IDOR)** | `GET /allocations/:userId` uses `req.params.userId`, not the session | authed as user1, `/allocations/3` returns user2's data |

The SSJS RCE is proven **inside the route's `isNaN`/`<=30` numeric guard**: a single-cell oracle
(an arithmetic expression plus a file-length read) returns a small number that passes validation and
reads back on the contributions page — proving code execution without a shell or any write.

## Honesty notes

- The SSJS proof reads a file's **length** and does arithmetic; it does not spawn a shell or write
  anything. The golden reset restores the mutated contribution regardless.
- NoSQLi and IDOR are read-only observations against seeded data.
- NodeGoat's A5/A9 (misconfiguration, vulnerable dependencies) are documented categories without a
  single server-observable exploit, so they're left in the backlog, not forced into a CONFIRMED.
- All 3 NodeGoat records re-validate against the evidence contract; all 190+ frozen records across
  every corpus re-validate.

## What changed

- New `vlab-integration/nodegoat_confirm.py` (session/CSRF-aware MongoDB confirmer; self-bootstrapping;
  portable via `VLAB_ROOT`/`NODEGOAT_RT`/`NODEGOAT_GOLDEN`/`NODEGOAT_BIN`/`NODEGOAT_SRC`/`SINKCONFIRM_PKG`/`NODEGOAT_OUT`).
- New frozen `sinkconfirm/sample_results/results.nodegoat.jsonl` (3 CONFIRMED).
- `sinkconfirm/scoreboard.py`: NodeGoat corpus (#5) + `nodegoat/` class labels, an `app` key per
  corpus, a `KNOWN_VULNS` registry with cited denominators, and a **new per-lab coverage section**.
- `vlab-integration/README.md`: NodeGoat stand-up + confirmed table + updated next-targets.
- Vendored under `vlab/environments/nodegoat/vendor/`: `mongo/bin` (reused), patched `src/` (+ `node_modules`),
  `SOURCE_COMMIT`. No change to earlier targets' verdicts, the contract, or the oracle.

## Remaining / next targets

The **PHP apps** (DVWA / bWAPP / Mutillidae) are next — they need MariaDB + a PHP runtime and are
more browser/session-oriented, so they'll exercise the Playwright oracle more than the Mongo targets
did. Then the Java **WebGoat**. Each remains a `<env>_confirm.py` + `results.<env>.jsonl` + a CORPORA
row (+ a `KNOWN_VULNS` entry so it joins the coverage table), reusing this contract and the vlab
golden-snapshot reset. Pattern-based generalization Phase 3 (promoting more discovered sinks) is
still open and secondary.
