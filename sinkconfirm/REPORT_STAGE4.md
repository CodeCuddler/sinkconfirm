# Stage 4 — write-then-read source-control prover (server-mediated sinks)

Stage 4 targets the `source_lost` sinks fed by a **server-generated or server-stored**
value, where the open question is not "does the sink execute?" but "can an attacker
**persist** a payload into the value the sink renders?" The prover answers that by reading
the server source to see which request fields reach the stored value, then — where a field
is attacker-writable — **writing a payload and reading it back at the sink**.

## Result on the two remaining server-mediated candidates

| candidate | sink | Stage 3.1 | Stage 4 | basis |
|---|---|---|---|---|
| `track-result` orderId | `bypassSecurityTrustHtml(\`<code>${orderId}</code>\`)` | INCONCLUSIVE | **REFUTED** | source read |
| `data-export` userData | `window.open().document.write(userData)` | INCONCLUSIVE | INCONCLUSIVE (evidenced) | write-then-read probe |

Running tally across stages:

| verdict | Stage 2 | Stage 3 | Stage 3.1 | Stage 4 |
|---|---|---|---|---|
| CONFIRMED | 4 | 6 | 9 | 9 |
| REFUTED | 9 | 9 | 9 | **10** |
| INCONCLUSIVE | 21 | 19 | 16 | **15** |

## track-result orderId → REFUTED (positive source evidence)

`routes/order.ts` generates the id server-side at checkout:

```
const orderId = security.hash(email).slice(0, 4) + '-' + utils.randomHexString(16)
```

No request field sets `orderId`; its shape is `[4 hex]-[16 hex]`, so it cannot carry HTML.
The sink wraps a value an attacker cannot influence → **REFUTED**, strong-static, with the
generating line attached as evidence. (The tool notes the one residual it does *not* cover: a
NoSQL-injection path that inserted a crafted order would be a different candidate, not this
one — stated rather than silently assumed away.)

## data-export document.write → INCONCLUSIVE, but now *earned*

The export's `userData` includes the attacker-settable **`username`**, JSON-stringified (which
does **not** escape `<`/`>`) and then `document.write()`-n into a popup — a textbook
write-then-read sink. The prover ran the full loop against the live app:

1. `POST /profile` sets the username (cookie-auth form) — driving the model's username setter;
2. re-login so the export token carries the new username (a real bug I hit: the export reads
   `username` off the auth token, so the update only shows after re-auth);
3. `POST /rest/user/data-export` (the no-captcha path: `verifyImageCaptcha` passes when no
   captcha record exists) returns the real `userData`;
4. the oracle reproduces the exact client sink — `window.open('','_blank').document.write(userData)`
   — and watches for the payload's unique token.

The server filters the username with `security.sanitizeLegacy`, a **blocklist regex**
`/<\w+\W+?\w/gi`. I tested a crafted bypass set (nested `<<`, decoy-prefix `<a b<img…>`, svg/
animate, broken-script, etc.); the regex's *global* removal strips the opener of every
attribute-bearing tag in the `document.write(JSON)` context, so none executed. Representative
stored results: `<img src=x onerror=…>` → `rc=x onerror=…>`; `<a b<img src=x onerror=…>` →
`ref=…rc=x onerror=…>`.

The verdict is **INCONCLUSIVE, not REFUTED** — deliberately. A blocklist regex that happens to
defeat the payloads I tried is **not a soundness proof**; the persisted-XSS-via-username
challenge is real, so a bypass likely exists that a deeper fuzzing campaign would find. The
record carries the per-payload stored results as evidence and labels the guard explicitly as
a blocklist (`assumed` strength). This is the exact line the project exists to hold: "I tried
and it didn't fire" is `undetermined` → INCONCLUSIVE, never REFUTED, and the evidence shows
*why* it's unresolved rather than going silent.

## What Stage 4 adds to the method

- A reusable **source-control axis**: for any server-mediated sink, first read which request
  field reaches the stored value. If none does and the value is server-generated, that is a
  *positive* REFUTE (track-result). If a field does, run the write-then-read probe.
- A faithful **non-UI reproduction of a client sink**: `observe_document_write()` feeds the
  real server `userData` to the real `document.write` sink, so confirmation doesn't depend on
  OCR-ing the export page's image-captcha. The data path is real end-to-end; only the final
  `document.write` call is invoked directly, exactly as the component does it.
- The honest distinction between **server-generated (REFUTE-able)** and **blocklist-filtered
  (never REFUTE-able)** values — the same discipline that keeps `sanitizers_seen` from being
  trusted applies to server-side blocklists.

## The residual 15 INCONCLUSIVE

Now the irreducible core for this corpus: the `data-export` username bypass (needs a fuzzing
campaign), and the `static_sink_only` leads with no recovered source — dangerous HTML sinks
(three.js `innerHTML`, `hacking-instructor` snarkdown), dynamic `window.open`/`location` URL
args, and non-test CSS-selector sinks. Each still carries a named blocker; none is called safe.
These are where backward taint (Stage 5) or a human takes over.
