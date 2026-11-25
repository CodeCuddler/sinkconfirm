# REPORT — Round 16: Forged JWT (RS256→HS256 algorithm confusion)

## TL;DR

A third broken-authentication sink, grounded in `lib/insecurity.ts` and **CONFIRMED (observed)**,
non-destructive. Server-side corpus 18→19: **11 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE**. Grand
total across both corpora: **20 CONFIRMED / 30 REFUTED / 3 INCONCLUSIVE across 53 candidates**.

## The confirmation

**Forged JWT — `A_a16592ff`** (`lib/insecurity.ts`, class `jwtForgedChallenge`). The server
verifies tokens against the RSA **public** key (`jws.verify(token, publicKey)` /
`expressJwt({ secret: publicKey })`) with no algorithm allowlist. That lets an attacker sign an
**HS256** token using the public key string as the HMAC secret — the classic RS256→HS256
confusion — and the server accepts it.
- Probe: read `encryptionkeys/jwt.pub`, HMAC-SHA256 sign `{alg:HS256}` + `{data:{email:"rsa_lord@juice-sh.op",role:"admin"}}`
  with that key, present `Authorization: Bearer <forged>` on any route.
- Observed: the global `jwtChallenges` middleware's `jwt.verify(token, publicKey)` returned no
  error on the forged signature, and `jwtForgedChallenge` solved.
- Verdict: **CONFIRMED (observed)**. The server accepted a token it never issued. Non-destructive
  (a read-only forged token; nothing changed).

Note: a standard JWT library (PyJWT) refuses to use an asymmetric key as an HMAC secret — that
guard is exactly what the Juice Shop verify path lacks — so the confirmer forges the token
manually with `hmac`, as a real attacker would.

## Honesty notes

- Server-tier HTTP observation → browser-engine independent.
- The observable is the server's own `jwt.verify`-returned-no-error signal (surfaced via the
  challenge solve), i.e. the forged signature was accepted — not merely that a token was sent.

## Verification

- 19/19 server-side records re-validate against the evidence contract.
- Full `--isolate --reset-between` pass clean: 11 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE; no reset
  failures, no strategy errors.
- `scoreboard.py` classifies "Broken authentication (forged JWT)".

## What changed

- `sinkaudit-stage1b/sinkaudit_serverside.py`: `forged_jwt` detector in `scan_broken_auth`.
- `sinkconfirm/strategies_serverside.py`: `_confirm_forged_jwt` (manual HMAC forge + solve check).
- `sinkconfirm/scoreboard.py`: forged-JWT class.
- No change to any earlier verdict, the contract, or the oracle.

## Remaining

Open: generalizing the pattern-based generator into a real server-tier taint engine; the
authorized-isolated DoS holds; and optionally CSRF as a further class. The main OWASP server-side
categories against this target are now covered with observed confirmations.
