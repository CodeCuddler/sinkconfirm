# Round 2 — self-hosted font, per-candidate reset, and the bug that taught us why

Four things changed this round: the font workaround was replaced with a real fix, the
confirmation harness now resets Juice Shop before every candidate instead of once per run,
the tarball ships the built server alongside the tool, and — because actually *doing* the
per-candidate reset surfaced a real latent bug — the harness's reset mechanism had to be
hardened to fix a problem it created for itself. That last part is the most interesting result
of the round and is reported in full rather than summarized away.

## 1. VT323 font: self-hosted, not inlining-disabled

Previously, `frontend/angular.json`'s production build disabled font inlining
(`optimization.fonts.inline = false`) because the sandbox cannot reach
`fonts.googleapis.com`, and the index page pulled VT323 from Google's CDN at runtime too.
That was a workaround, not a fix — it left a real network dependency in the running app, just
not in the build step.

This round: the user supplied the actual `VT323-Regular.ttf`. It now lives at
`frontend/src/assets/public/fonts/VT323-Regular.ttf`, loaded via a local `@font-face` in
`styles.scss`. The Google Fonts `<link>`/`<preconnect>` tags are removed from `index.html`.
`angular.json`'s production `optimization` is back to the Angular default (`true`) — nothing
is disabled anymore, because there's nothing left to inline from a remote host.

Verified: `ng build --configuration production` succeeds with **zero** network access
attempted for fonts; `dist/frontend` contains the hashed TTF under `media/`, referenced by the
compiled CSS's `@font-face`; the running server serves `/assets/public/fonts/VT323-Regular.ttf`
at 200; grepping the entire `dist/` output for `fonts.googleapis.com`/`fonts.gstatic.com`
returns nothing (the one remaining text hit is a code comment, not a request).

## 2. Per-candidate reset — and the bug it exposed

**The ask**: don't reset Juice Shop once at the start of a run; reset it before *every*
candidate, so one candidate's feedback rows, registered users, and admin sessions can never
leak into the next one's observation. `sinkconfirm/target.py` is new:
`reset_target(juice_root, base)` kills the running server, deletes `data/juiceshop.sqlite`
(+ sidecars), relaunches it, and waits for health — wired into `cli.py` as
`--reset-between` (default on for live runs), ahead of every `confirm()` call, including
inside `--isolate`'s child processes, and stamped into each verdict's
`provenance.reset` for auditability.

**What happened the first time it actually ran a full 34-candidate pass**: CONFIRMED dropped
from the established 9 to 4, INCONCLUSIVE rose from 2 to 6-11 depending on the attempt, and a
cluster of candidates failed with `strategy: error` and messages like
`TypeError: string indices must be integers, not 'str'` or `ConnectionResetError`. Several
candidates even disagreed with their own exact duplicate (`_x2`) run moments later — the same
candidate, same strategy code, same freshly-reseeded DB, CONFIRMED on one invocation and
erroring on the next.

That inconsistency was the signal to stop and root-cause it rather than patch around the
symptom. Investigation (reproducing one candidate at a time outside the full run, with the
`strategies.py::confirm()` try/except temporarily bypassed to get a real traceback) traced it
to **`sinkconfirm/target.py`'s own kill step never actually killing anything**:

- The server is launched as `cd <juice_root> && node build/app`. Its process command line is
  therefore the *relative* string `"node build/app"`.
- `target.py` killed by `pkill -9 -f "<juice_root>/build/app"` — an *absolute*-path pattern.
  `pkill -f` matches the pattern as a substring of the full command line; the absolute path is
  never a substring of the relative one. **The kill silently matched nothing, every single
  time.**
- The old server process kept running. The "new" one launched moments later into
  `EADDRINUSE`-adjacent chaos: Juice Shop's own startup preflight logged `Port 3000 is in use`,
  and depending on exact timing either the old process kept serving (so the "reset" never
  actually reset anything) or two processes briefly contended for the same just-deleted-then-
  recreated sqlite file, producing `SQLITE_READONLY` deep inside Sequelize — which is what
  surfaced up through the API client as a non-JSON response body, and through that as the
  `TypeError` (code that assumed a parsed JSON dict got a plain error string instead).

This was found, not asserted: the fix was verified by printing the actual listening PID before
and after a `reset_target()` call and confirming it changes (it previously never did).

**The fix**, in `target.py`'s `_kill()`: find the process actually **listening on the target
port** (`lsof -i:<port> -sTCP:LISTEN -t`) and kill that PID directly, regardless of what its
command line looks like or how it was launched. This is strictly more correct than any
command-line pattern — it kills exactly the thing holding the port, nothing else, no matter
how the process was started. The same latent bug existed in `setup.sh`'s launch step
(`pkill -f "node $JUICE/build/app"`, same absolute-vs-relative mismatch) and is fixed there
too. Two more hardenings went in alongside the real fix, as defense in depth for the window
right after a fresh process binds the port but before its DB layer has finished reseeding:

- `_port_free()` confirms the port is actually released before touching the DB file or
  relaunching (no more racing two processes for the same port).
- Readiness now checks the actual **DB-backed** API (`/api/Challenges` returns its full seeded
  list; `/rest/captcha` returns a well-formed JSON row), not just that the static root page
  answers 200 — the root page can respond before Sequelize has finished reseeding. Two
  consecutive clean passes, ~1.5s apart, are required before a reset is declared healthy.
- `cli.py`'s main loop retries a candidate once, with a fresh reset, if its strategy raised an
  exception (`strategy == "error"`) rather than recording an environment hiccup as that
  candidate's verdict. This is safe specifically because `strategy == "error"` is never a
  conclusion about the sink — `confirm()`'s own wrapper only produces it when the strategy
  function raised, never when it decided anything — so retrying it can never turn a real
  verdict into a do-over.

## 3. Result: a clean single pass, verdicts unchanged

With the fix, a full 34-candidate run with `--reset-between` (and `--isolate`) produced:

| verdict | count | (unchanged from Stage 5 / capstone) |
|---|---|---|
| CONFIRMED | 9 | yes |
| REFUTED | 23 | yes |
| INCONCLUSIVE | 2 | yes |

**Zero** `strategy: error` results, **zero** retries triggered, every reset succeeded on its
first attempt (~5s each after the very first one). This is also the first time in this
project's history that the full candidate set completed in **one single pass** rather than
being assembled from merged partial (`--only`) runs — the "honest limitation" section of
`REPORT_CAPSTONE.md` flagged exactly this as unresolved; it is resolved now, as a direct
consequence of actually implementing and then debugging per-candidate reset rather than
leaving it as a known gap. `sinkconfirm/selftest.py`'s full 15-check self-attack suite was
re-run against the fixed harness afterward: 15/15 pass, including the cross-contamination
regression — the fix did not loosen anything the self-tests check.

## 4. Why this is reported in detail rather than glossed over

The instinct when a new feature causes verdicts to regress is to add a special case that
makes the numbers look right again. That would have been wrong here: the 9/23/2 split was the
*correct* thing to protect, and the actual bug was in the new reset code, not in anything that
needed a verdict-level workaround. Tracing it to a real root cause (kill-by-substring matching
nothing) rather than accepting "resetting between candidates is just flaky here" preserves the
project's own standard — every claim backed by evidence, every REFUTE backed by positive
evidence, and now: every reliability fix backed by a reproduced-and-explained root cause, not
a retry loop papering over an unexplained failure. The retry loop that *is* still there is
scoped narrowly (only `strategy == "error"`, which can never be a verdict) and exists as
defense in depth for exactly this class of problem recurring in a form not yet seen, not as the
primary fix.
