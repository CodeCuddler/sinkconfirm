# REPORT — Round 15: Broken Authentication (weak credential + change-password)

## TL;DR

Two broken-authentication sinks, grounded in real Juice Shop code and **CONFIRMED (observed)**,
non-destructive. Server-side corpus 16→18: **10 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE**. Grand
total across both corpora: **19 CONFIRMED / 30 REFUTED / 3 INCONCLUSIVE across 52 candidates**.

## The two new confirmations

**Weak seeded credential — `A_6a5b5bdc`** (`data/static/users.yml`, class `weakPasswordChallenge`).
The administrator account ships with the password `admin123`.
- Probe: `POST /rest/user/login` with `admin@juice-sh.op` / `admin123`.
- Observed: HTTP 200 and a valid admin JWT.
- Verdict: **CONFIRMED (observed)**. One login, nothing changed.

**Change password without current password — `A_fe103a33`** (`routes/changePassword.ts`, class
`changePasswordBenderChallenge`). The guard is `if (currentPassword && hash(currentPassword) !==
stored)` — it only validates the current password when one is supplied, so omitting it bypasses
the check entirely.
- Probe: register a throwaway user, then `GET /rest/user/change-password?new=<x>&repeat=<x>` with
  that user's Bearer token and **no `current` parameter**.
- Observed: change returns HTTP 200; the new password then authenticates (200) while the old
  password stops working.
- Verdict: **CONFIRMED (observed)**. Account takeover primitive — a password can be changed
  without proving knowledge of the old one (e.g. via a leaked/stolen session or a CSRF-style
  GET). Non-destructive: only a throwaway account's own password, wiped on reset.

## Honesty notes

- Both are server-tier HTTP observations → browser-engine independent.
- The change-password PoC proves the change two ways (new password works, old password fails),
  so it cannot be a false positive from a no-op request.

## Verification

- 18/18 server-side records re-validate against the evidence contract.
- Full `--isolate --reset-between` pass clean: 10 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE; no reset
  failures, no strategy errors.
- `scoreboard.py` classifies "Broken authentication (weak credential)" and "(change password)".

## What changed

- `sinkaudit-stage1b/sinkaudit_serverside.py`: `scan_broken_auth` (weak-credential seed scan +
  change-password guard detector); lane prefix `A_`.
- `sinkconfirm/strategies_serverside.py`: `confirm_broken_auth` (weak_credential + missing_current_password).
- `sinkconfirm/strategies.py`: DISPATCH entry `broken_auth`.
- `sinkconfirm/scoreboard.py`: two broken-auth classes.
- No change to any earlier verdict, the contract, or the oracle.

## Remaining

Open: generalizing the pattern-based generator into a real server-tier taint engine; the
authorized-isolated DoS holds; and optionally CSRF / forged-JWT (alg confusion) as further
broken-auth sinks.
