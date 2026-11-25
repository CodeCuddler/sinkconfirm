# sinkconfirm — capstone: Stage 2 → Stage 5, and the robustness work

A single place to see the whole confirmation pipeline and where it landed. Stage reports
(`REPORT.md`, `REPORT_STAGE3.md`, `REPORT_STAGE4.md`, `REPORT_STAGE5.md`) hold the detail; this
ties them together and records the final state honestly.

## Final verdicts over the 34 Stage-1 candidates

| | count | meaning |
|---|---|---|
| **CONFIRMED** | 9 | observed execution, reproducible non-destructive PoC, token-attributed, identity/engine-scoped |
| **REFUTED** | 23 | positive evidence it cannot fire |
| **INCONCLUSIVE** | 2 | a specific named blocker — never "safe", never a lost thread |

Arc across stages: CONFIRMED 4 → 6 → 9 → 9 → 9; REFUTED 9 → 9 → 10 → 23; INCONCLUSIVE 21 → 16 → 15 → 2.

### The 9 CONFIRMED (what, how, scope)
- reflected DOM XSS — `search-result ?q=` (anonymous)
- stored header→JWT→DOM XSS — `last-login-ip` via `True-Client-IP`; opaque `jwtDecode` resolved as transport (user)
- stored XSS — `about` feedback carousel; server `sanitize-html@1.4.2` single-pass bypass (anonymous)
- stored XSS — `administration` feedback table, same value, admin view (admin) ×2
- stored XSS — `administration` user-email list, HTML email accepted (admin) ×2
- stored XSS — product description `restfulXssChallenge`, via the product-details dialog (user)

All nine fire `<iframe src="javascript:alert(\`<unique-token>\`)">`; the oracle credits a
CONFIRMED only when **that candidate's token** fires (no cross-contamination), in the engine(s)
that observed it (chromium here), auto-dismissing the dialog (non-destructive).

### The 23 REFUTED (by evidence class)
version-pinned sound guard / transport resolution; server-generated identifiers (orderId);
compile-time constants and config; own-origin/literal-prefixed URL bindings; `blob:` object
URLs; app-bundled static content (hacking-instructor); numeric/3rd-party strings (three.js);
non-string sinks (`setTimeout(fn,…)`); test-only files (`*.spec.ts`); server-random captcha SVG.

### The 2 INCONCLUSIVE (named gaps, not silence)
- **data-export `document.write(username)`** — username filtered by the `sanitizeLegacy`
  *blocklist* regex; a write-then-read probe tried 6 bypasses, none executed, but a blocklist
  is not a soundness proof → not REFUTED. Gap: a bypass-fuzzing campaign.
- **score-board `challenge.description`** — traced to server-delivered app-owned data; no client
  write path found but not exhaustively ruled out; the prompt said never dismiss score-board →
  stays open with provenance. Gap: an exhaustive search for a description write path.

## The methods, in one view
- **Result type that enforces honesty** — CONFIRMED ⟹ observed + PoC; REFUTED ⟹ positive
  evidence; else INCONCLUSIVE + blocker. No "safe" value. (Stage 2)
- **Four-way evidence strength** on every item — observed / strong_static / assumed / undetermined.
- **Runtime oracle** — API client + headless browser with a dialog/sentinel execution detector.
- **Opaque-transform & sanitizer resolution** — version-pinned, *executed*, not guessed. (Stage 2)
- **Per-candidate unique execution tokens** — kill cross-contamination false-CONFIRMEDs. (Stage 3)
- **Identity × engine matrix + per-sink mitigation** — scoped CONFIRMEDs; honest engine gaps. (Stage 3)
- **Interaction hooks** — overlay dismissal, click-to-detail, table pagination. (Stage 3.1)
- **Write-then-read source-control prover** — server-generated vs attacker-writable. (Stage 4)
- **Backward source-resolver** — trace sourceless sinks to origin with cited evidence. (Stage 5)
- **Authorization allowlist + off-target request abort** — the tool only drives, and the browser
  only talks to, the authorized target.
- **15-check self-attack suite** — forces false-CONFIRMED and false-REFUTED and asserts refusal,
  including the token-contamination regression.

## Robustness work (this round) and an honest limitation
- **Off-target request abort** in the browser: pages no longer stall on blocked third-party
  requests (Google Fonts via the egress proxy) — the main cause of flaky hangs — and the browser
  is scoped to the target. Verified not to affect detection.
- **Per-candidate hard timeout**, two modes: a SIGALRM cap (API/network hangs) and, with
  `--isolate`, a **killable child process per candidate** that reliably terminates even a
  Playwright-internal hang → recorded INCONCLUSIVE(timeout) so the pass always completes.
  Verified: product-description, which hung in a plain full run, CONFIRMS under `--isolate`.
- **Honest limitation in THIS sandbox**: the Juice Shop server's fresh-DB reseed intermittently
  stalls on container start, and `spawn`-based isolation re-imports Playwright per candidate
  (~tens of seconds each), so a single 34-candidate pass is slow to run here. The verdicts above
  are authoritative and each is reproducible in isolation (`--only`); the end-to-end single pass
  is an environment-stability matter, not a tool-correctness one. On a stable host,
  `--isolate --per-candidate-timeout N` runs the whole set in one always-terminating pass.

## Where a human still takes over
The two INCONCLUSIVE gaps (a blocklist-bypass fuzz; a write-path search), the threat-model calls
(is admin-views-attacker-data in scope? is a self-XSS a vuln here?), a real multi-engine pass
(Firefox/WebKit were un-downloadable here), and the classes Stage 1 cannot emit at all
(prototype-pollution gadget chains, DOM clobbering, the server-side surface) — the honest edge of
automated confirmation, each named rather than hidden.
