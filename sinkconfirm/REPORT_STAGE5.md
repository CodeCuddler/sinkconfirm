# Stage 5 — backward source-resolution for the `static_sink_only` residuals

Stage 1 emits `static_sink_only` candidates with **no recovered source** — a dangerous or
dynamic sink where the generator lost the input thread. Stage 5 does not re-run that engine;
it **reads the sink's component, traces the sink argument back to its origin** (one level of
indirection, and across the `.html` → sibling `.ts` boundary for template bindings), and
classifies the origin with *positive evidence*. "No input facts" becomes a cited assignment
line and a reason — and a REFUTE here means "positively traced to a non-attacker origin,"
never "couldn't find input."

## Result: the residual collapses to the two genuinely-hard cases

| verdict | Stage 2 | Stage 3.1 | Stage 4 | Stage 5 |
|---|---|---|---|---|
| CONFIRMED | 4 | 9 | 9 | 9 |
| REFUTED | 9 | 9 | 10 | **23** |
| INCONCLUSIVE | 21 | 16 | 15 | **2** |

Every one of the 34 candidates is now CONFIRMED (observed), REFUTED (positive evidence), or
INCONCLUSIVE with a specific named blocker. Only **two** remain INCONCLUSIVE, and both are
honest hard limits, not lost threads.

## What Stage 5 resolved, and on what evidence

Each verdict cites the actual assignment line it traced to:

- **three.js `innerHTML = message`** (`A_F_9b796dfd` ×2) → REFUTED / *constant*: `message` is a
  numeric load-progress string in a bundled third-party library; no request input reaches it.
- **local-backup `a.href = url`** (`A_F_eea1d132`) → REFUTED / *local_blob*: `url =
  URL.createObjectURL(blob)` of the user's own backup — a generated `blob:` URL, not
  attacker-controlled and not a script URL.
- **hacking-instructor `innerHTML = snarkdown(hint.text)`** (`A_F_dcbe77ae`) and
  **`querySelector(hint.fixture)`** (`A_F_39bffdb4` ×2) → REFUTED / *bundled*: `hint.*` is
  app-bundled tutorial content compiled into the shipped JS; not fetchable or writable.
- **login `location.replace(oauth URL)`** (`A_F_cb6b6ae4`) → REFUTED / *constant*: built from a
  hardcoded provider URL + config `clientId` + own-origin `redirectUri`; no attacker input.
- **order-completion `window.open(redirectUrl)`** (`A_F_fd3ca623`) → REFUTED / *url_prefixed*:
  `redirectUrl = ${hostServer}/ftp/order_${orderId}.pdf` — config host + the server-generated
  orderId (`[hex]-[hex]`), a fixed-shape same-origin URL.
- **deluxe-user template URL binding** (`A_F_76adec40` ×5) → REFUTED / *url_prefixed*: `logoSrc =
  \`assets/public/images/${decalParam || logo}\``, and `decalParam = route.snapshot.queryParams
  .testDecal` **is** attacker-influenced — but only as the suffix of a literal same-origin
  `assets/...` path in a URL binding, so Angular URL sanitization + the literal prefix prevent
  `javascript:`/cross-origin. The refutation records the residual explicitly: same-origin
  asset-path tampering is possible but is not a script-execution vulnerability.

## The two that remain INCONCLUSIVE — and why that's correct

- **score-board `bypassSecurityTrustHtml(challenge.description)`** (`A_F_b8864ee7`) → traced to
  *server_app_data*: `challenge.description` is server-delivered from the app's own challenge
  dataset via `challengeService`. It is **not** a bundled constant, and no client-facing write
  path was found — but a write path (admin/DB) was not exhaustively ruled out. The prompt
  explicitly warned never to dismiss score-board as safe, so this stays INCONCLUSIVE with the
  provenance as evidence, not a REFUTE on absence-of-write-path.
- **data-export `document.write(userData)`** (`A_F_97fa06d6`) → the Stage-4 result stands: the
  attacker-settable username is filtered by the `sanitizeLegacy` blocklist regex; 6 crafted
  bypasses tested, none executed, but a blocklist is not a soundness proof → not REFUTED.

## The method Stage 5 adds

- A **backward resolver** that distinguishes *bundled constant* (truly static, REFUTE-able)
  from *server-delivered app data* (not a constant — stays open) — the same discipline that
  separates a compile-time value from a runtime one, applied to provenance.
- Honest handling of **partial control**: an attacker-influenced value behind a literal
  same-origin prefix in a URL context is REFUTED *for script execution* with the non-script
  residual (path tampering) named, rather than silently dropped or over-claimed as XSS.
- The resolver **never turns "couldn't trace" into REFUTED**: an unresolved dangerous sink
  stays INCONCLUSIVE ("NOT proven safe"), and an argument traced to a real attacker source is
  surfaced as a lead, not buried.

## Where the pipeline stands

From 34 Stage-1 candidates: **9 proven exploitable** (observed execution, token-attributed,
identity/engine-scoped), **23 positively refuted** (constants, config, server-generated ids,
blob URLs, bundled content, test files, non-string sinks, sound-guard/transport resolutions),
and **2 honest INCONCLUSIVE** — each a named capability gap (a blocklist-bypass fuzzing
campaign; an exhaustive search for a challenge-description write path), not a silence. That is
the asymptote the project aimed at: every candidate is a verdict with its evidence, or a gap
with its name.
