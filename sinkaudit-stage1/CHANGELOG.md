# CHANGELOG

## v5.2 — Stage-1 hand-off package for a downstream confirmation tool (engine `ast-flow-1`)

sinkaudit is a **candidate generator**, not a scanner. v5.2 makes its output a first-class,
versioned, machine-consumable hand-off so a separate confirmation tool (which decides
CONFIRMED / REFUTED / INCONCLUSIVE by actually testing) can act on each candidate without
re-reading the source. No verdicts are asserted here; every candidate is `"unverified"`.
See `HANDOFF.md` for the full schema.

### New artifacts (additions; existing reports unchanged and still byte-deterministic)

- **`candidates.jsonl`** — the machine contract (schema `1.0`), decoupled from the P1–P5 human
  tiers. Orthogonal axes: `source` / `sink` / `path`; `opacity` + `evidence_kind` (the four
  non-collapsible epistemic labels `static_fully_modeled` / `static_opaque` /
  `static_source_lost` / `static_sink_only`); `opacity_detail` (where vision ended + nearest
  recoverable facts, **never omitted** when lost); `framework_context`; `suggested_injection`;
  `touchpoint_ids`; `verification_readiness`; `verification_status: "unverified"`.
- **`touchpoints.linked.json`** — every server-reaching string the client names, with a stable id
  and a back-link to the candidates its responses may feed (for cross-request / stored cases).

### Enrichment that turns dead-ends into starting points

- Opaque findings now **name the transform** that caused the loss (e.g. `jwtDecode`).
- Source-lost findings now recover the **feeding HTTP/service call**, route params, and storage
  keys visible in the sink's scope — including across an async-callback boundary (the feeder is
  the call the callback is passed to). On Juice Shop this took the server-mediated candidates
  (about / administration / data-export / track-result) from bare "no known input" to
  `source_lost` with named feeders like `feedbackService.find().pipe(...)` and
  `trackOrderService.find(orderId).subscribe`.

### Contract guarantees

- No candidate asserts CONFIRMED/REFUTED/exploitable; recovered facts are labelled best-effort.
- "No finding" never means "lost the thread": an unmodelled construct on a tainted path surfaces
  an opaque/source-lost candidate instead of disappearing (tested).
- `candidates.jsonl` is byte-identical across `-j1`/`-j4`; `findings.jsonl` is unchanged.

## v5.1 — opaque provenance + source-laundering recovery (engine `ast-flow-1`)

An adversarial pass over the engine (semantics-preserving rewrites of a vulnerability the
tool *does* catch, to find where the finding vanishes) surfaced one root issue behind many
symptoms: the lattice had only **tainted** and **clean**, so any operation it could not model
collapsed to *clean*. "Proven safe" and "analysis lost the thread" were indistinguishable, and
a real flow could disappear with no trace.

### High-impact changes

1. **Opaque provenance — a third epistemic state.** A value can now be derived from a known
   source *through a transformation the engine could not inspect* (an unknown function body, a
   container read). Previously an unknown free call `f(tainted)` returned bottom — silently
   dropping taint and, worse, treating **every unrecognized function as a perfect sanitizer**
   (stronger than a recognized one, which at least left an auditable guard). That contradicted
   the lattice's own documented invariant ("never silently drop taint"). Now such taint is
   carried, flagged `opaque`, and reported at a **distinct lower tier** (a would-be P1 becomes
   P2) with low confidence and an explicit note ("reaches this sink through a transformation
   the analyzer could not inspect; it may or may not sanitize — verify the transform").
   Receiver-derived string ops (`tainted.replace(...)`) stay loud/non-opaque; recognized
   sanitizers still land P5. On Juice Shop this added exactly one finding across 304 files —
   a true positive (`localStorage → jwtDecode → bypassSecurityTrustHtml`, the *lastLoginIP*
   challenge) that was previously invisible.

2. **Source-laundering recovery.** Object-pattern destructuring (`const {q} = route.snapshot
   .queryParams`, incl. `{q: alias}` and `{q = default}`) and string-literal computed access
   (`location['hash']`) now resolve known sources that bracket/destructure syntax previously
   dropped to "no known input". The idiomatic Angular query-param read is restored to P1.

3. **Object-literal field precision.** `const o = {a: taint, b: 'safe'}; sink(o.b)` no longer
   makes a false "user input" claim on the safe sibling; per-field cells are tracked the same
   way explicit `o.b = x` writes already were. Spreads and computed keys stay conservative.

### Known limits made explicit (see ENGINE_CAPABILITIES)

Object/heap **identity** is still not modelled: aliases (`a = o; a.x`) and container
round-trips (`arr.push/[i]`, `Map.set/get`) lose source identity and degrade to P3 (the sink
is still flagged — no silent drop). **Dynamic sink dispatch** (`el[prop] = taint`) remains the
one path that can still go silent, and is the highest-value residual.

## v5.0 — AST rewrite of the analysis core (engine `ast-flow-1`)

v5 replaces v4.5's regex statement-splitter and flow-insensitive matching with a real parser and
a flow-sensitive, inter-procedural taint engine — while preserving the whole v4.5 surface that
made it a practical daily driver. Same CLI shape, same progressive reports, same determinism
guarantees, same touchpoints/manifest format, same query mode.

### Why it is now 10/10 — the high-impact changes

1. **Real parsing foundation (tree-sitter `tsx`).** No more regex statement splitting or
   length-preserving string/comment stripping. One error-tolerant grammar covers JS/JSX/TS/TSX
   and all modern syntax (optional chaining, nullish coalescing, private/class fields, top-level
   await, import assertions). Exact byte + line:column positions come from the parser. Webpack
   module maps (classic and webpack-5 chunk forms) are split structurally on the AST, with a
   numeric/string-key discriminator that stops options objects being mistaken for module maps.

2. **Flow-sensitive taint.** Abstract interpretation over statements in source order with a
   proper lattice. **Reassignment now kills prior taint** (`x = hash; x = 'safe'; sink(x)` is
   clean) — the single biggest source of v4.5 false positives and false negatives is gone.
   Branches **join**: a guard applied on only one path does not protect the merge; a guard on all
   paths does.

3. **Inter-procedural analysis.** Summary-based **param→sink** and **param→return** with a
   bounded fixpoint that composes across wrapper chains. Taint now flows *into* called functions
   and *out* through return values — including **across webpack `n(id)` require boundaries**
   (default and named exports), which v4.5 explicitly could not do. Inline callbacks (event
   handlers, `.then()`, array methods) are analysed instead of skipped, so `postMessage`
   handlers and friends are covered.

4. **Precision up, false positives down.**
   - Context-aware guards distinguish SANITIZED / PARTIAL / **MISMATCH** (right sanitizer, wrong
     context — e.g. `encodeURIComponent` into `innerHTML`).
   - Native-vs-jQuery insertion ambiguity is gated on a jQuery signature and carries lowered
     **confidence** (new per-finding high/medium/low signal).
   - String-method pass-through keeps `location.hash.slice(1)` / `userInput.replace(…)` tainted.
   - Detached-element `.src/.href` URL-parsing idiom still suppressed; numeric coercion,
     validators, template-literal construction all modelled.
   - New/expanded sinks: framework raw-HTML (`dangerouslySetInnerHTML` in JSX *and* object form,
     `v-html`, `bypassSecurityTrust*`, lit `unsafeHTML`), `setAttribute` on event/URL attributes,
     `setTimeout/Interval(string)` (only when the first arg is a string), `iframe.srcdoc`.
   - New/expanded sources: `URLSearchParams.get` (gated on a params-ish receiver), storage,
     form values, clipboard/drag-drop, `postMessage` (gated on a listener per unit).

5. **Configurable tables.** `--add-sink` and `--add-source` join the existing `--add-guard`;
   all tables are high-signal by default and their signature is hashed into the scan digest.

6. **Scale & CI.**
   - `--jobs N` parallelises parsing+analysis across files (deterministic — output is identical
     to serial).
   - `--sarif` writes SARIF 2.1.0 (code-flows included) for code-scanning dashboards.
   - `--ci-summary` writes a compact `ci.json`.
   - `--fail-on-confidence LEVEL` joins the CI exit-code options (fail only on P1/P2 at or above a
     confidence, so low-confidence noise doesn't break builds).
   - `--query` gains `--confidence` / `--min-confidence`, `--max-hops`, and `--guard-strength`.

7. **Engine versioning.** A distinct `ENGINE` capability id (`ast-flow-1`) is recorded in every
   report header, JSONL record and SARIF driver block; `--engine-info` prints exactly what the
   engine models and what it does not.

8. **Test suite.** 90+ unit/regression tests covering minified code, webpack modules (incl.
   require boundaries), HTML inline scripts, guard matching, flow-sensitivity, inter-procedural
   flow, framework sinks, false-positive idioms, touchpoint classification/manifest format, tier
   and verdict rules, ID stability, and byte-identical determinism (repeat and serial-vs-parallel).

### Preserved from v4.5

Fully offline, deterministic (byte-identical) output with scan/report digests; progressive
disclosure (probe → summary+ledger → index/jsonl → query); first-party/third-party lanes with
configurable globs and signatures; P1–P5 tiers; stable hashed IDs that survive unrelated edits;
touchpoints extraction in the live-probe `--manifest` format plus the cross-origin scope-trap
list; guard modelling with contexts/strength/notes; the jQuery/native, `location.hash` encoding,
and SQL-collision caveats; clean CLI, CI exit codes, and query mode on existing reports.

### Dependencies

New: `tree-sitter` and `tree-sitter-typescript` (~3 MB, install-time only; analysis is offline).
v4.5 was pure-Python/zero-dependency; v5 trades that for a real parser, which is the enabling
change behind everything above.
