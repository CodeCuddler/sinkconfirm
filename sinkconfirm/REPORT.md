# Stage 2 — `sinkconfirm`: the intellectual result

A confirmation layer that consumes `sinkaudit` (Stage 1) candidates and reaches
**CONFIRMED / REFUTED / INCONCLUSIVE** under a strict evidence standard, tested against a
locally-built OWASP Juice Shop (v20.2.0, default config, Node 22, Chromium execution oracle).

Headline numbers over the real 34-candidate set:

| verdict | count | by evidence strength |
|---|---|---|
| **CONFIRMED** | 4 | 4 observed (runtime execution) |
| **REFUTED** | 9 | 9 strong-static (positive evidence) |
| **INCONCLUSIVE** | 21 | 7 strong-static + 14 undetermined, each with a specific blocker |

All four CONFIRMEDs are backed by an **observed** `alert` firing in a real browser, not by a
static path. Verdicts were **identical across two runs**; in `--offline` mode the four
CONFIRMEDs correctly collapse to INCONCLUSIVE (0 false CONFIRMED without runtime). The
14-check self-attack suite passes 14/14.

---

## 0. The distribution that drove the build

```
evidence_kind         readiness   n
static_fully_modeled  high         1   search-result ?q= -> bypassSecurityTrustHtml
static_opaque         medium       1   last-login-ip localStorage->jwtDecode->sink
static_source_lost    low          9   about / administration / data-export / track-result
static_sink_only      minimal     23   score-board, three.js, timers, nav redirects, selectors, ...
```

Readiness maps 1:1 onto `evidence_kind` here. That shape dictates a **HYBRID** tool, not a
pure DAST or pure static one — justified in §6.

---

## 1. What surprised me about *confirming* vs. *generating candidates*

**The guard that matters was invisible to Stage 1, and it is a different tier of the stack.**
Stage 1 is a *client-side* DOM analyzer; for every stored-XSS candidate it honestly reports
`sanitizers_seen: []`, because the only sanitizer in the flow lives on the **server**
(`models/feedback.ts` → `lib/insecurity.ts` → `sanitize-html`). The entire exploitability
question for the 9 `source_lost` candidates turned out to hinge on a dependency Stage 1 is
architecturally blind to. Confirmation is not "finish the client analysis"; it is "analyze a
*different codebase* (the Node/Express server) that Stage 1 never looked at."

**The naive exploit is a trap; the real one is a near-miss.** The canonical payload
`<iframe src="javascript:alert(\`xss\`)">` submitted as feedback is **stripped to `""`** by
the server's `sanitize-html@1.4.2`. A confirmer that reasoned "dangerous sink + stored +
`bypassSecurityTrustHtml` ⇒ CONFIRMED" emits a **false CONFIRMED** here. The bug is real, but
only via `<<script>Foo</script>iframe src="javascript:alert(\`xss\`)">`, which exploits the
fact that `security.sanitizeHtml` runs the sanitizer **once** (the nested `<script>` is
stripped, *reconstituting* a clean `<iframe>`), whereas the sibling `sanitizeSecure` runs it
**recursively** and kills it. Confirmation lives in that one-pass-vs-recursive gap, not in the
sink.

**Observed ≠ "the string reached the DOM".** On the `about` page the payload *was* in the DOM
but didn't fire until the gallery's `@if (active)` slide actually mounted it. A tool that
equated "payload present in HTML" with execution would mis-time the stored case. Only hooking
the dialog event and driving the gallery to the malicious slide gave a true positive.

## 2. What I suspected but disproved

- **"`jwtDecode` might sanitize."** Disproved by executing the pinned `jwt-decode@4.0.0` on a
  forged token: `data.lastLoginIp` returns **verbatim**. It is pure transport; the opaque step
  is benign w.r.t. sanitisation. The opacity was Stage 1's, not the code's.
- **"Modern Chrome has killed `javascript:` iframe URIs."** This was the most important thing
  to *not* assume. Tested directly in current Chromium: `<iframe src="javascript:…">` **still
  executes**. Had it been dead, all three XSS families would downgrade to "stored but inert",
  and the honest verdict would flip from CONFIRMED to INCONCLUSIVE/REFUTED. Browser reality is
  a load-bearing input, so the tool reads it at runtime rather than trusting a technique's
  reputation.
- **"CSP might neutralise these anyway."** Disproved both statically (no
  `helmet.contentSecurityPolicy()`; `helmet.xssFilter()` is commented out) and at runtime (no
  `Content-Security-Policy` response header on app routes). There is no mitigation to hide
  behind, so CSP cannot be used to REFUTE anything here.
- **"`setTimeout(string)` candidates are code-injection."** Disproved by reading the actual
  argument: `setTimeout(resolve, ms)` passes a **function**, not a string — no `eval` path.
  Stage 1's family label is a conservative over-tag; these are REFUTED with positive evidence.

## 3. Which `evidence_kind` classes I can now CONFIRM, with proof, and how

All three of the "interesting" classes, each with observed execution (non-destructive: the
`alert` is auto-dismissed):

- **`static_fully_modeled` — reflected DOM XSS** (`search-result`, `A_F_cc95cb50`).
  Drive `GET /#/search?q=<iframe src="javascript:alert(\`xss\`)">`, observe the dialog.
  *How:* the hint already named `source_kind=url` + component, so the confirmer injects at
  `?q=` and watches. **Observed: `alert('xss')`.**

- **`static_opaque` — stored header→JWT→DOM XSS** (`last-login-ip`, `A_F_424758cf`).
  (1) Resolve the named transform: run `jwt-decode@4.0.0` → transport, not sanitizer.
  (2) Prove the chain at runtime: `GET /rest/saveLoginIp` with `True-Client-IP:
  <payload>` → the payload is stored unsanitised and reappears **verbatim in the
  server-issued JWT** `data.lastLoginIp` → load `/#/privacy-security/last-login-ip` with that
  token. **Observed: `alert('xss')`**, DOM shows the injected `javascript:` iframe.

- **`static_source_lost` — stored XSS via feedback** (`about`, `A_F_ecba721e`/`…x2`).
  Cross-tier: `GET /rest/captcha` → `POST /api/Feedbacks` with the single-pass-bypass payload →
  server stores `<iframe src="javascript:alert(\`xss\`)">` (bypass proven) → `feedbackService
  .find()` (the exact feeder Stage 1 named) → `bypassSecurityTrustHtml` → drive the about
  gallery to the slide. **Observed: `alert('xss')`.**

## 4. Which I can REFUTE, with positive evidence (incl. sanitizer soundness)

REFUTED is only ever returned with a *positive* reason, never "I couldn't exploit it":

- **`data-export` image-captcha** (`A_F_6ee6348e`): the sink is fed by a **server-generated
  captcha SVG** (`/rest/image-captcha`) derived from random server state; no client input is
  reflected into it. Not an injection point.
- **Timer false-positives** (`A_F_1d6995b4`, `A_F_36113505`): `setTimeout(resolve, ms)` — first
  argument is a function, so there is no string-eval sink at all.
- **Constant navigation** (`A_F_475f3ff6`, `A_F_76d2bdb1`, `A_F_7c9a6b2e`, `A_F_d11a14d4`):
  `window.location.replace(environment.hostServer + '/profile')` and friends — the target is a
  compile-time constant of config + literal, with no request-derived input.
- **Test-only code** (`A_F_50444679`/`…x2`): the selector sink lives in
  `about.component.spec.ts` — never shipped to a browser.

**Sanitizer soundness, proven both ways (the heart of the `sanitizers_seen` question):** by
running the *pinned, installed* `sanitize-html@1.4.2` on the payload —
- as **used** (`security.sanitizeHtml`, single pass): the nested payload **SURVIVES** →
  guard is **BYPASSABLE** → the stored path is live (contributes to the `about` CONFIRMED);
- as **recursive** (`sanitizeSecure`): the payload is **KILLED** → that variant is **SOUND**.
Which one runs is gated by a challenge flag, so the same dependency is both the vuln and its
fix depending on call-site. The tool reports the pinned version and the observed behaviour,
not a CVE guess.

## 5. Which remain INCONCLUSIVE, why, and what would resolve them

Every INCONCLUSIVE carries a specific blocker (never "safe"):

- **`administration` feedback/email, `A_F_83789870`/`d0ab5cd4`** — stored value and
  sanitizer-bypass are proven, but observing execution needs an **authenticated admin
  session** the run doesn't assume. *Resolve:* log in as admin, view the user/feedback list.
  (The same stored vector is already CONFIRMED on `/#/about`.)
- **`data-export` document.write, `A_F_97fa06d6`** — renders the requester's **own** export;
  self-XSS unless chained with a stored field. *Resolve:* plant HTML in an own-profile field
  that the export echoes, then observe.
- **`track-result` orderId, `A_F_c8564f0e`** — sink reachable, but whether an attacker can
  persist a malicious `orderId` into an order record is unproven. *Resolve:* order-creation
  runtime.
- **`search-result` product description, `A_F_b75b21da`** — labelled `sink_only` by Stage 1,
  but it is the **real `restfulXssChallenge`**: product descriptions are attacker-settable via
  the products API with admin rights. Flagged explicitly as *not safe*. *Resolve:* admin +
  product API runtime.
- **The remaining `sink_only` leads** (three.js `innerHTML`, `hacking-instructor` snarkdown,
  deluxe-user template URLs, dynamic `window.open`/`location` args, non-test selectors) —
  dangerous or dynamic sinks with no recovered input facts. *Resolve:* targeted source-hunting
  or broad runtime fuzzing. None are dismissed as safe.

## 6. The architecture, and the evidence that justified it

**HYBRID (static reachability → runtime exploitability).** Justified by the distribution, not
by sophistication:

- A **pure-runtime (DAST)** tool would (a) be epistemically blind to the single-pass
  sanitizer bypass — it would only see "naive payload stripped" and **false-REFUTE** the
  stored cases, and (b) waste a large browser fan-out on the 23 `sink_only` leads that a
  5-line static check disposes of (functions-not-strings, constants, test files).
- A **pure-static** tool could establish the cross-tier path but could **never reach
  CONFIRMED** — it cannot observe that `javascript:` iframes still execute, which is the one
  fact the whole corpus depends on.
- The 9 `source_lost` candidates need *both*: static cross-tier reachability (which `/api`
  route, which server model, which sanitizer) to know *what to inject where*, then runtime to
  prove execution. That is the definition of hybrid.

So: static layer for the `sink_only` triage and the sanitizer/transform/CSP soundness
questions; runtime layer (API round-trips + a Chromium execution oracle) for the three
exploitable families. Build order followed readiness: fully_modeled → opaque → source_lost →
sink_only.

## 7. What the tests prove about the tool's own soundness

The self-attack suite (`python -m sinkconfirm.selftest`, 14/14) and the run-mode tests
establish:

- **No false CONFIRMED (type-enforced).** `ConfirmResult.validate()` *rejects* a CONFIRMED
  that isn't backed by `observed` evidence; the oracle produces **no execution on a benign
  `?q=` search** (true-negative control) while firing on the real payload (true-positive
  control); and in `--offline` mode **0 CONFIRMEDs** survive.
- **No false REFUTED (type-enforced + classifier-tested).** REFUTED is rejected unless backed
  by `observed`/`strong_static` positive evidence; the constant-URL classifier **refuses to
  refute** a `location.replace(location.search)` arg; and the "looks-blocked-but-isn't" trap is
  caught — the tool shows the naive payload is stripped (what would mislead a naive tool) yet
  its nested payload survives, so it does **not** false-REFUTE the live stored-XSS.
- **Soundness claims are empirical, not remembered.** Versions are pinned from `node_modules`;
  the sanitizer and `jwtDecode` are *executed*; CSP is read from live headers.
- **Determinism.** Two full runs produced identical verdicts.

## 8. What remains fundamentally outside automated confirmation

- **Authenticated/role-gated execution contexts** (admin pages): reachable and storable
  automatically, but a human decides whether "admin views attacker data" is in the threat
  model for a given deployment.
- **Semantic source-control for server-generated identifiers** (orderId, captcha): deciding
  whether a value is *ever* attacker-influenceable can require understanding business logic no
  taint graph encodes.
- **Self-XSS vs. real-XSS** (data-export): whether a self-only injection is a vulnerability is
  a threat-model judgement, not a runtime observation.
- **Classes the strategy does not even attempt** — stated plainly rather than silently: no
  prototype-pollution gadget-chaining, no DOM-clobbering, no mutation-XSS fuzzing beyond the
  one known sanitizer bypass. These are declared out of scope in the tool, not hidden.

## 9. Where the tool could still "lie by confident silence," and how I stopped it

- **A lost thread masquerading as "safe."** Prevented structurally: the result type has **no
  "safe" value**; the only non-vulnerable verdict is REFUTED-with-positive-evidence, and
  everything else is INCONCLUSIVE-with-a-named-blocker. `sink_only` is explicitly never
  dismissed.
- **Degrading silently when runtime is unavailable.** Prevented: offline/unauthorized runs
  announce the downgrade and convert would-be CONFIRMEDs to INCONCLUSIVE/strong_static —
  visible, not silent.
- **A strategy that only ever tried the happy path.** Prevented: the `product_desc` branch
  surfaces a `sink_only` that is actually a real stored-XSS lead, so the tool's own
  low-priority bucket cannot bury a live bug by omission.
- **Over-trusting a recognised guard.** Prevented: `sanitizers_seen` is treated as an
  assumption and replaced with an executed, version-pinned result that reports *both* the
  bypassable and the sound call-sites.

---

### Appendix: reproduce

```bash
# build + run target (default config, :3000)
cd juice-shop && npm install --ignore-scripts --legacy-peer-deps && \
  (cd frontend && npm install --ignore-scripts --legacy-peer-deps) && \
  npm run build:frontend && npm run build:server && node build/app &

# confirm all candidates
python -m sinkconfirm \
  --candidates candidates/juice-shop-frontend/candidates.jsonl \
  --juice-shop ./juice-shop --target http://localhost:3000 -o results.jsonl

# attack the tool
python -m sinkconfirm.selftest --target http://localhost:3000 --juice-shop ./juice-shop
```

Authorization is baked in: non-loopback / non-allowlisted targets are refused before any
request leaves the tool.
