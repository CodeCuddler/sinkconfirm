# REPORT — Round 14: Broken Access Control (IDOR) + Unvalidated Redirect

## TL;DR

Two more server-side classes, grounded in real Juice Shop sinks and **CONFIRMED (observed)**,
non-destructive, neither a DoS. Server-side corpus 14→16: **8 CONFIRMED / 5 REFUTED / 3
INCONCLUSIVE**. Grand total across both corpora: **17 CONFIRMED / 30 REFUTED / 3 INCONCLUSIVE
across 50 candidates** — now 9 distinct confirmed vulnerability classes.

## The two new confirmations

**Broken access control / IDOR — `B_30418413`** (`routes/basket.ts::retrieveBasket`, class
`basketAccessChallenge`). `GET /rest/basket/:id` is wired behind `security.isAuthorized()`
(authentication) but `retrieveBasket` fetches `BasketModel.findOne({ where: { id: req.params.id } })`
with **no ownership check**. Any logged-in user can read any basket by id.
- Probe: register a brand-new user (who owns no seeded basket), then `GET /rest/basket/1..3`.
- Observed: HTTP 200 returning baskets 1, 2, 3 with 3, 1, 1 products — other accounts' data.
- Verdict: **CONFIRMED (observed)**. Read-only, missing object-level authorization.

**Unvalidated redirect — `R_c3242b6e`** (`lib/insecurity.ts::isRedirectAllowed`, class
`redirectChallenge`). The allowlist check is `allowed = allowed || url.includes(allowedUrl)` —
substring containment, not a prefix/exact match. Any URL that merely *contains* an allowlisted
address passes and is redirected to.
- Probe: `GET /redirect?to=http://attacker.example/pwn?x=<allowlisted-address>`.
- Observed: HTTP 302 with `Location: http://attacker.example/...` — an attacker-controlled host.
- Verdict: **CONFIRMED (observed)**. The 3xx `Location` is read directly; the redirect is not
  followed.

## Honesty notes

- Both are server-tier HTTP observations → browser-engine independent.
- The IDOR PoC uses a freshly-registered account precisely so that any populated basket returned
  is provably someone else's; it changes nothing.
- The redirect PoC reads the `Location` header without following it, so no external request is
  made from the harness.

## Verification

- 16/16 server-side records re-validate against the evidence contract.
- Full `--isolate --reset-between` pass clean: 8 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE; no reset
  failures, no strategy errors.
- `scoreboard.py` now classifies "Broken access control (IDOR)" and "Unvalidated redirect".

## What changed

- `sinkaudit-stage1b/sinkaudit_serverside.py`: `scan_access_control` (basket IDOR) and
  `scan_open_redirect` (substring-allowlist) detectors; lane prefixes `B_`/`R_`.
- `sinkconfirm/strategies_serverside.py`: `confirm_access_control`, `confirm_open_redirect`.
- `sinkconfirm/strategies.py`: DISPATCH entries `access_control`, `open_redirect`.
- `sinkconfirm/scoreboard.py`: classification for the two classes.
- No change to any CONFIRMED/REFUTED/INCONCLUSIVE verdict from earlier rounds, the contract, or
  the oracle.

## Remaining

Still open: generalizing the pattern-based generator into a real server-tier taint engine; the
DoS holds (authorized-isolated only); and further classes if desired (e.g. broken authentication
/ forged-JWT, CSRF, improper input validation).
