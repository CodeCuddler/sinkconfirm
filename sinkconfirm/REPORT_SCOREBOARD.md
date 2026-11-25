# Score-board write-path search — closing the last INCONCLUSIVE

This was the final open gap: `A_F_b8864ee7`, the score-board's
`bypassSecurityTrustHtml(challenge.description)`. Stage 5 traced it to *server-delivered app
data* and — correctly — refused to REFUTE on "no client write path found," leaving it
INCONCLUSIVE. HANDOFF.md named the fix: "a real score-board write-path search ... with the same
positive-evidence discipline Stage 5 used elsewhere, rather than leaving it as 'no path found.'"
That search is done. **The verdict moves to REFUTED, with observed evidence.**

## The question, stated precisely

This sink genuinely bypasses Angular's sanitizer, and the challenge descriptions genuinely
*do* contain intentional HTML (the bundled `challenges.yml` descriptions carry `<i>`, `<code>`,
and for the XSS-bonus challenge an encoded `<iframe>`). So "does the sink render unsanitized
HTML?" is the wrong question — the answer is yes, by design, and that is not a vulnerability by
itself. The only question that decides the verdict is: **can an attacker control
`challenge.description` at runtime?** If no attacker-reachable write path exists, the sink
renders app-authored content and the taint hypothesis is refuted.

## Three independent lines of positive evidence — it cannot be attacker-written

**1. The origin is seed-time and bundled.** `data/datacreator.ts` builds each
`description` from `loadStaticChallengeData()` — the bundled `data/static/challenges.yml` — with
only config-driven `.replace()` substitutions (`application.domain`, the CSRF-challenge URL, and
the entities-encoded `xssBonusPayload`). No request field feeds it at seed time; the substituted
values are configuration, not input.

**2. Every runtime write path to challenges is denied — before finale even registers them.**
Juice Shop auto-generates REST endpoints with `finale-rest`. In `server.ts`, *ahead of*
`finale.initialize(...)`:

```
app.post('/api/Challenges', security.denyAll())
app.use('/api/Challenges/:id', security.denyAll())
```

Express matches in registration order, so these intercept before finale's auto-handlers.
`denyAll()` is `expressJwt({ secret: '' + Math.random() })` — a JWT gate with a secret nobody
knows, so *no* token anyone can present verifies; every request gets 401. `app.use` with the
`/:id` path covers **all** methods (PUT, PATCH, DELETE, and single-GET). The only challenge
endpoint left reachable is `GET /api/Challenges` — the list the frontend reads. There is no
collection-level update in REST, so update requires `/:id`, which is denied.

**3. No server code mutates the description column at runtime.** The only runtime writes to
`ChallengeModel` anywhere in the server are in `lib/challengeUtils.ts`: setting `solved` on
solve, and `codingChallengeStatus` by challenge key. Neither touches `description`. (One line
*reads* description — to build a notification string — and even that sanitizes it with
`allowedTags: []`.)

## Turned into observed evidence, live

Line 2 is the kind of claim worth checking against the running app rather than asserting, so the
prover probes it (and this is recorded in the verdict's evidence):

```
GET    /api/Challenges        -> 200   (the frontend's read works)
POST   /api/Challenges        -> 401   (create denied)
PUT    /api/Challenges/1      -> 401   (update denied)
PATCH  /api/Challenges/1      -> 401   (update denied)
DELETE /api/Challenges/1      -> 401   (delete denied)
PUT    /api/Challenges/1  (as authenticated admin)  -> 401
```

The admin retry is the decisive one: a 401 *with* a valid admin token proves this is
`denyAll` — a gate nothing can pass — and not an ordinary authorization check that a
sufficiently privileged user could satisfy. If any write verb had unexpectedly succeeded, the
prover returns INCONCLUSIVE (a real lead), not REFUTED — it never treats an unexpected success
as safe.

## Why this clears the bar for REFUTED

The project's contract requires *positive* evidence to REFUTE — not "I looked and didn't find
a way in." Stage 5 was right to hold at INCONCLUSIVE on "no write path found," because absence
of a found path is not proof. What changed is that the path is now proven *not to exist*: the
origin is a bundled constant, every REST write verb is categorically denied (observed, even for
admin), and no server code writes the field. That is the same discipline behind the orderId and
captcha REFUTEs (server-generated / no request input) — and in fact stronger, because here the
denial is explicit and observed at every verb.

## Scope — the prompt's "never dismiss score-board as safe" is honored

This refutes **one specific taint hypothesis**: attacker writes `challenge.description` →
stored XSS at this sink. It does **not** claim the score-board is free of all issues. A
SQL/NoSQL-injection path that reached the Challenges table's `description` column directly would
be a *different* Stage-1 candidate with its own source and sink; nothing here waves that off.
The verdict's `scope` field records exactly this, so the limit travels with the claim.

## Result

With this, every one of the 34 Stage-1 candidates now carries a CONFIRMED (observed) or REFUTED
(positive evidence) verdict — **0 INCONCLUSIVE**. The tool's 15-check self-attack suite still
passes 15/15, and the full set still runs in one clean `--isolate --reset-between` pass.
