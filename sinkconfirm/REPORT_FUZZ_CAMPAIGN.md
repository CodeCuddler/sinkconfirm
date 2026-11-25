# The data-export fuzz campaign — closing one of the two INCONCLUSIVE gaps

HANDOFF.md named this as the concrete next step: "the blocklist-bypass fuzz campaign for
`data-export`'s `sanitizeLegacy`." This is that campaign, and its result: **the candidate
moves from INCONCLUSIVE to REFUTED**, backed by a structural soundness argument plus
exhaustive-by-family empirical corroboration — not by "we tried harder and it still didn't
work," which the project's evidence contract explicitly does not accept as REFUTED-grade
evidence.

## Where it stood

`A_F_97fa06d6`: an attacker-set `username` reaches `document.write(userData)` on the
data-export page. The server filters `username` through `sanitizeLegacy`, a blocklist regex
(`/<(?:\w+)\W+?[\w]/gi` in `lib/insecurity.ts`), not an allowlist. Stage 4 hand-wrote 6 bypass
payloads; none executed. Correctly recorded as INCONCLUSIVE — 6 failed tries say nothing about
the other 10,000 possible tries.

## The campaign

`sinkconfirm/fuzz_sanitizelegacy.py` (new) generates candidates from **named technique
families** rather than ad hoc guessing — each one a specific hypothesis about how the regex
could be defeated, not a random string:

- **bare** — the baseline family (Stage 4's original idea, extended across 8 dangerous
  vectors: `img`/`onerror`, `svg`/`onload`, `body`/`onload`, `iframe`/`javascript:`,
  `svg><animate`/`onbegin`, `input autofocus`/`onfocus`, `video`/`onerror`, `marquee`/`onstart`
  — all self-executing, no simulated user interaction needed, matching what the oracle can
  observe).
- **decoy_double_angle / decoy_triple_angle** — `<<TAG...>` / `<<<TAG...>`: the same technique
  that broke `sanitize-html`'s single-pass mode elsewhere in this project (the regex can't
  match starting at the first `<` because the very next character is also `<`, not a word
  character — so only the second `<` onward gets tested).
- **closing_tag_prefix / closing_tag_suffix** — closing tags (`</x>`) can *never* be matched by
  this regex (it requires a word character immediately after `<`; `/` isn't one), so prepending
  or trailing one was tested as camouflage around the real payload.
- **nested_in_attr / nested_in_attr_x2** — a second tag-opener placed inside what looks like an
  outer tag's attribute value, one and two levels deep.
- **slash_boundary**, **whitespace_tab/newline/formfeed/vtab** — alternate separators between
  tag name and attribute, in case the regex's `\W` handling of unusual whitespace differs from
  a plain space.
- **null_in_tagname** — a NUL byte spliced into the tag name.
- **mixed_case** — negative control (the regex is case-insensitive; this just confirms the
  probe harness itself is working).
- **eos_starvation_bare / eos_starvation_with_decoy** — a bare, attribute-less tag name with
  nothing after it: the direct test of the one real structural gap in the regex (explained
  below).
- **double_decoy** — two sacrificial decoys ahead of the real payload.

136 candidates in total (8 vectors × 17 families). Every one was run through the **real**
regex, in a **real** `node` subprocess (the module never hand-translates a regex into Python
and trusts the translation — this project's standing rule is "executed, not guessed"). 30
survived with a structurally live `<letter` sequence in the output. All 30, plus the original 6
Stage-4 payloads, were then run **live, end to end, against the real running server** —
register, `POST /profile` with the payload as the new username, re-login, `POST
/rest/user/data-export`, reproduce the exact client sink
(`window.open('').document.write(userData)`), and watch for the token firing. **36 live round
trips, zero executions.**

## Why this earns REFUTED and not just a stronger INCONCLUSIVE

A larger trial count alone would still be "I tried and failed," which the evidence contract
explicitly rejects as REFUTE-grade. What changes the verdict is a **structural argument**,
corroborated rather than merely suggested by the campaign:

`sanitizeLegacy` runs on the `username` string **alone**, in isolation — no other
attacker-controlled text is ever concatenated into that same call. For a tag-opener to survive,
the regex's lazy `\W+?` must fail to find *any* word character anywhere later in that same
string (it will expand arbitrarily far to find one if it exists). But every exploitable
construct needs ASCII word-character content after its tag name, within that same username
value: a dangerous attribute name (`src`, `onerror`, `onload`, `onfocus`, `onbegin`, `onstart`,
`formaction`, …) is itself word-character text, and so is inline script content between an
opening and closing tag. (Unicode lookalikes don't help: browsers only bind the special
behavior of `onerror`/`script`/etc. to the *exact* ASCII name, so a non-ASCII stand-in the
regex's ASCII-only `\w` misses is equally not recognized by the browser as dangerous — defeating
the regex that way buys nothing against the actual sink.)

So any payload that is *both* a tag-opener *and* carries what it needs to be dangerous hands the
regex, at that exact position, everything it needs to match and destroy it — independent of
decoys or nesting placed before it, because every `<` is tested as an *independent* match
attempt; a decoy can shift *which* `<` gets consumed, but can never stop the real payload's
*own* `<` from being matched moments later using *its own* internal word characters. The
campaign's `decoy_*` results show exactly this: the surviving fragment is always a *truncated*
piece of the real tag/attribute name (`<rc=x onerror=...` from `src`, `<nload=...` from
`onload`), never a complete, correctly-named dangerous construct.

The only family that truly survives untouched — `eos_starvation` — does so for the same reason
it's harmless: a bare tag name with *nothing after it* has no word characters left to feed the
regex, but it also has no attribute, no handler, and no content, so it has nothing to feed a
browser either.

This is a **scoped** result: it covers sanitizeLegacy as applied standalone to this one field
in this one sink. It says nothing about any other place `sanitizeLegacy` might be called, or
about any other data-export field (`email`, `memories`, `orders`, `reviews` are separately out
of scope — different candidates, if Stage 1 emitted them).

## What didn't change

- `sinkconfirm/selftest.py`'s full 15-check self-attack suite: 15/15 pass after this change.
- The other 33 candidates: unchanged (9 CONFIRMED / 23 REFUTED / 1 remaining INCONCLUSIVE —
  `score-board`'s `challenge.description`, untouched by this round).
- A full 34-candidate run with `--isolate --reset-between`: still completes in one clean pass,
  zero `strategy: error`, zero retries, now in **9 CONFIRMED / 24 REFUTED / 1 INCONCLUSIVE**.

## What's still open

The `score-board` INCONCLUSIVE (`challenge.description` traced to server-delivered app data,
no client write path found but not exhaustively ruled out) is untouched by this round and
remains the one deliberately-open gap — see `HANDOFF.md`'s next-steps list, item 3.
