# Stage 3 — confirmation-context matrix (identity × engine) + mitigation modeling

Built directly on the research-validated heading. Stage 3 gives the confirmer an
**identity** and an **engine scope**, models mitigation **per sink**, and — the headline
soundness contribution — makes every runtime CONFIRMED rest on a **per-candidate unique
execution token** so a dialog from an unrelated payload on the same page can never produce
a false CONFIRMED.

## Result: 4 → 9 observed CONFIRMED (same 34-candidate set)

| verdict | Stage 2 | Stage 3 | Stage 3.1 |
|---|---|---|---|
| CONFIRMED (observed) | 4 | 6 | **9** |
| REFUTED (positive evidence) | 9 | 9 | 9 |
| INCONCLUSIVE (named blocker) | 21 | 19 | 16 |

New CONFIRMEDs, all admin/interaction-gated and only reachable once the oracle had an
identity and could drive the UI:
- **`admin_email`** (`A_F_d0ab5cd4` ×2) — a registration email carrying an HTML payload is
  stored and rendered trusted on the admin user list. Identity: **admin**.
- **`admin feedback.comment`** (`A_F_83789870` ×2) — the same stored feedback proven on
  `/#/about`, rendered on the admin feedback table. Identity: **admin**; required paging the
  feedback table to the token's row.
- **`product description`** (`A_F_b75b21da`, the `restfulXssChallenge`) — a planted product's
  description executes in the **product-details dialog** (`[innerHTML]`), reached by clicking
  the product tile. Identity: **user**. A Stage-1 `static_sink_only` lead that was NOT safe.

Every CONFIRMED carries `{identity, engines_confirmed, token}`; engine scope is chromium-only
here (Firefox/WebKit binaries un-downloadable in this sandbox — a named gap, not a pass).

### Stage 3.1: what unblocked the last two

Both remaining cases were blocked by the **same cause** and one missing interaction, not by
any safety fact — exactly the render-window limit flagged at the end of Stage 3:
- Juice Shop's welcome/cookie **overlay intercepted clicks**, so paginator and tile clicks
  silently failed. The oracle now dismisses overlays after every navigation.
- The product-description trusted value renders via `[innerHTML]` only in the **product-details
  dialog**, not the search grid tile. The oracle now runs an `interact(pg)` hook that clicks
  the tile to open the dialog. (General mechanism: `observe(interact=…)` for any
  click-to-reach sink.)
- With overlays gone, the existing paginator walk reaches the admin feedback token's row.

Crucially, these stayed token-attributed throughout: the admin feedback CONFIRMED credits only
*its own* token firing, never the other dialogs on that multi-sink page.

Every CONFIRMED now carries `{identity, engines_confirmed, token}` in its PoC, e.g.
`admin_email → identity=admin, engines=[chromium], token=SC-email-…`.

## The soundness fix that mattered: token attribution

While detonating the admin cases I hit the exact false-CONFIRMED mechanism worth catching.
The `/#/administration` page renders **both** the user-email list **and** the feedback
table, and I had stored a malicious feedback. With a generic `alert(\`xss\`)` payload, a
dialog firing on that page is **unattributable** — it could be the email sink or the
feedback sink. A naive "did any dialog fire?" check CONFIRMS `admin_email` off a dialog that
actually came from feedback — right answer, **contaminated evidence**, and on a page without
the real email bug it would confirm anyway.

Direct proof of the hazard (distinct markers): on `/#/administration` the dialogs observed
were `['XSS_EMAIL', 'xss', 'xss', 'xss', 'xss']` — one from the email sink, four from
feedback. Fix: each candidate's payload now carries a **unique token**
(`alert(\`SC-<sink>-<rand>\`)`), and `BrowserOracle.observe(expect=token)` counts execution
only when **that token** fires. `dialogs` still records everything seen, so contamination is
visible in the evidence rather than hidden. This is enforced the same way as the other
invariants: a CONFIRMED's `matched` list must contain the candidate's own token.

## Engine scope — and honest degradation

A dialog in headless Chromium proves **Chromium**, not "all browsers" — and the research
confirmed this now matters (Trusted Types and the native `setHTML()` Sanitizer API shipped
cross-browser in the last year, so both execution and mitigation diverge by engine). The
oracle therefore runs a `{engine}` matrix and scopes each CONFIRMED to the engines that
observed it. In this sandbox the Firefox/WebKit Playwright binaries could not be downloaded
(the CDN is not on the egress allowlist), so the matrix ran **Chromium-only** and every
verdict's provenance says so: `browser_engines: ["chromium"]`, with the explicit note that
*absent engines are NOT tested, not refuted*. That is the honest-gap contract applied to the
engine axis — a missing engine is a named capability gap, never a silent pass.

## Per-sink mitigation modeling

`headers.classify_sink_mitigation()` now classifies each sink's posture rather than asking
one global "is there a CSP?" question: `setHTML()` → *neutralised* (sanitized by default);
`innerHTML`/`bypassSecurityTrust*` under enforced Trusted Types → *raw_guarded_by_tt*; the
same with no TT/CSP → *raw_unguarded*. Juice Shop's sinks classify as **raw_unguarded** (no
CSP, Angular's sanitizer explicitly bypassed), which is recorded as evidence on the reflected
CONFIRMED.

## These two were INCONCLUSIVE at end of Stage 3 — and that mattered

At the end of Stage 3 both the admin feedback.comment and product-description cases were held
INCONCLUSIVE, not CONFIRMED, because the oracle could not *observe this candidate's own token*
execute (feedback was behind pagination; the product description rendered escaped in the
search view). That refusal was correct: claiming either on the evidence then available would
have been a false CONFIRMED. Stage 3.1 then supplied the missing interactions (overlay
dismissal + tile-click into the detail dialog + working pagination) and both produced a
token-attributed observed execution — so they are now CONFIRMED on *evidence*, not assumption.
The lesson for the field: the gap between "reachable/stored" and "observed executing" is real
and is where over-claiming happens; close it with interaction, never by relaxing the bar.

## The genuinely-residual 16 INCONCLUSIVE

What remains is now the honest core, each with a named blocker: data-export `document.write`
(self-XSS unless chained), track-result `orderId` (server-generated identifier; source-control
unproven), the `sink_only` dangerous-HTML leads with no recovered source, dynamic
`window.open`/`location` URL args, and non-test CSS-selector sinks. None are dismissed as safe;
each says what evidence would move it.

## What this validates for the field discussion

- Confirmation is **engine- and identity-relative**; a CONFIRMED is a scoped claim, and the
  tool now says exactly which scope.
- **Cross-contamination** is a real false-CONFIRMED source on multi-sink pages; per-candidate
  tokens are a cheap, general defence and should be standard in any runtime confirmer.
- **Ephemeral fixtures matter**: a persisted DB let old tokens accumulate and masked new
  ones; fresh-seed-per-run is the right hygiene (and surfaced a genuine render-window limit).

## Reproduce

```bash
python -m sinkconfirm --candidates candidates.jsonl --juice-shop ./juice-shop \
  --target http://localhost:3000 --engines auto -o results.jsonl
# identities: anonymous / user / admin(authorized seed); engines: auto-detected
```
