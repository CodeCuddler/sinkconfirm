# Design note: parser, taint lattice, inter-procedural strategy

This note explains the three decisions that define sinkaudit v5's analysis core. It is written
to be read alongside the code: `parser.py`, `model.py`, `taint.py`.

## 1. Parser choice: tree-sitter `tsx`

v4.5 split statements and matched identifiers with regexes over a length-preserving "stripped"
copy of the source. That is fast and dependency-free but flow-*insensitive* and blind to
structure: it cannot tell an assignment `=` from a comparison `==`, a `.html` property access
from a `.html(` call, or a reassignment that kills prior taint.

v5 parses with **tree-sitter** using the **`tsx` grammar** from `tree-sitter-typescript`. The
choice was made empirically (see the probes in the build history), on four criteria:

- **One grammar for everything.** `tsx` is a strict superset of JS/JSX/TS/TSX. The plain
  `javascript` grammar rejects some modern inputs (e.g. import assertions report `has_error`);
  `tsx` parses import assertions, optional chaining, nullish coalescing, private/class fields,
  decorators and top-level await with `has_error = False`.
- **Error tolerance.** tree-sitter recovers past a syntax error and keeps emitting nodes, which
  matters for truncated or partial bundles — exactly the inputs this tool targets.
- **Exact positions, for free.** Every node carries byte offsets and 1-based-able row/column.
  Because string and comment *contents* are their own node types, there is no separate
  length-preserving strip pass any more: code simply never matches inside a string or comment.
- **Small and offline.** `tree-sitter` + `tree-sitter-typescript` is ~3 MB, two pip packages,
  and fully offline at runtime. At ~2.7 MB/s parsing throughput, parse time is a rounding error
  next to the analysis walk.

Columns are byte columns (exact for the ASCII that dominates JS; non-ASCII column drift is the
one documented caveat). HTML is not JS, so inline `<script>` bodies are still extracted
lexically and position-preserved by padding, then parsed.

Webpack module maps (`__webpack_modules__ = {id: factory}` and the webpack-5
`.push([[ids],{id: factory}])` chunk form) are split **structurally** on the AST: an object
whose keys are all numeric/string and whose values are all functions. Keying on numeric/string
IDs (never bare identifiers) is what keeps an ordinary options object from being mistaken for a
module map.

## 2. The taint lattice

A value's taint is a lattice element `TaintValue(marks, guards)`:

- `marks` — a frozenset of `TaintMark`, each a distinct user-input occurrence with provenance
  (label, kind, and the exact `file:line:col` where it entered). A value is tainted iff it has
  at least one mark.
- `guards` — the ordered tuple of sanitizers/validators applied to this value on its way here.

**Bottom** is `TaintValue(∅, ())` — untainted. The lattice **join** (used at every control-flow
merge) is deliberately asymmetric between the two components:

```
join(a, b).marks  = a.marks ∪ b.marks        # union: never lose taint
join(a, b).guards = a.guards ∩ b.guards       # intersection: a guard counts only if on BOTH paths
```

This is the heart of the flow-sensitivity. If a value is sanitized on one branch of an `if` and
not the other, the merged value keeps the union of taint but *drops* the guard that was only
applied on one path — so the engine never invents protection at a merge. It is conservative by
construction: at a merge it over-taints rather than under-taints.

**Guards are modelled, not just counted.** A `Guard` has a set of contexts it protects
(`html`, `url`, `css`, `path`, `sql`, `cmd`, `js`, `email`, `generic`, or `*` = any) and a
strength (`strong`/`weak`). A sink declares the contexts an adequate sanitizer must cover. The
`verdict` function then distinguishes:

- **UNSANITIZED** — no effective guard (a guard with an empty context set, like `trim`, protects
  nothing);
- **MISMATCH** — a strong guard, but for the wrong context (e.g. `encodeURIComponent` on an
  `innerHTML` sink — URL encoding does not make data HTML-safe);
- **PARTIAL** — only a weak guard in the right context;
- **SANITIZED** — a strong guard in the right context.

Validators (`isInt`, `Number.isInteger`, a regex `.test`) are checks, not transforms: they
return a boolean and tag the *argument's* cell as validated from that point forward.

**Field sensitivity** is limited but real: a cell is a static dotted name, so `obj.a` and
`obj.b` are distinct cells and `this.value` is tracked. Assigning to `obj` invalidates the
`obj.*` sub-cells. Computed/dynamic keys (`obj[x]`) widen to the object's taint.

## 3. Inter-procedural strategy: summaries + bounded fixpoint

Intra-procedurally, each scope (the program, each function/method/arrow) is abstractly
interpreted over its statements **in source order**, threading an environment `cell → TaintValue`.
Control flow is *structured* rather than a raw CFG: `if/else` analyses each branch on a copy of
the environment and joins; loops analyse the body (unrolled twice, to catch simple loop-carried
taint) and join with the pre-state; `try/catch/finally` and `switch` join across their arms.
Nested functions capture a snapshot of the defining environment (a closure-capture
approximation) and are analysed as their own scopes — including inline callbacks passed as
arguments (so `addEventListener("message", e => … e.data …)` is analysed).

Across functions, propagation is **summary-based**:

- Each function's parameters are seeded with synthetic `@param:i` marks. Wherever a param mark
  reaches a sink, the function gets a **param→sink** summary; wherever it reaches the return
  value, a **param→return** summary. Synthetic marks never appear in findings or the input
  inventory.
- A **bounded fixpoint** (a few passes) converges these summaries, which lets them *compose*:
  if `outer` passes its parameter to `inner`, and `inner` has a param→sink summary, then `outer`
  acquires one too — so taint flows through arbitrarily-named wrapper chains (up to the pass
  bound).
- A final recording pass **instantiates** findings: a call passing a *real* tainted argument to
  a param with a param→sink summary produces a finding at that sink, with call-site provenance
  (`source → callee(…) → sink`); a param→return summary makes the call result carry the
  argument's taint and guards, so utility/wrapper functions propagate.

**Webpack require boundaries.** The common cross-module pattern `var r = require(ID); r(x)` (or
`r.member(x)`) is resolved: a pre-pass learns each module factory's `exports`/`module`/`require`
params by position, records what each module assigns to its exports (default + named members),
and records `var v = require(ID)` bindings. A call through such a binding is then resolved to the
target module's export summary — so taint crosses the `n(id)` boundary. (Method-named exports
like `r.render(x)` also resolve by name through the ordinary summary table.)

Calls to *unknown* functions return bottom (no laundering is assumed), except method calls on a
tainted receiver, which pass the receiver's taint through (string/array methods derive their
result from the receiver — this is what makes `location.hash.slice(1)` and
`userInput.replace(…)` stay tainted).

## Determinism

Everything is processed in source order; all joins are order-free; all output collections are
sorted by stable keys; IDs are SHA-1 of (side, file, unit, scope, code window, sink, input).
Parallelism fans whole *sources* out to worker processes and reassembles results in task order,
so `--jobs` never changes the output. The scan digest hashes the version, the engine id, the
file SHAs, the active table signature, and the options; the report digest hashes the JSONL.

## Engine versioning

The report format version (`VERSION`) and the **analysis-engine capability version** (`ENGINE`,
currently `ast-flow-1`) are distinct and both recorded in every report header, JSONL record, and
SARIF driver block. Bump `ENGINE` whenever a transfer function or sink/source semantic changes in
a way that could change findings, even if the CLI/report format is unchanged — so any finding can
be traced to the exact analytical capabilities that produced it. `--engine-info` prints them.

## Limitations

Honest and deliberate:

- **Path sensitivity: none.** Branch *conditions* are not evaluated; both arms are joined. A
  guard that only runs when an unrelated condition holds is treated as running on that path only.
- **Field/alias sensitivity: limited.** Static dotted cells only; no prototype-chain modelling,
  no general heap or alias analysis, no tracking through arbitrary data structures. Computed
  property keys widen.
- **Dynamic code: flagged, not resolved.** `eval`, `new Function`, `importScripts`, and
  dynamic-property writes are reported structurally as sinks; the engine does not model what the
  dynamically-built code then does.
- **Inter-procedural depth is bounded** by the fixpoint pass count; pathologically deep call
  chains may truncate. **Cross-file** inter-procedural flow is not tracked — each file/bundle is
  its own module graph (webpack modules within one bundle *are* connected).
- **jQuery vs native ambiguity** cannot always be resolved from source; jQuery-ambiguous sinks
  (`$()`, `.html()`, `.append()`) are gated on a jQuery signature and carry lowered confidence.
- **Throughput** on a single huge minified bundle is serial (parallelism is across files), at
  roughly 10–20 s per MB of dense code; `--probe` stays cheap for targeting.

None of these cause *silently* dropped findings: the lattice is conservative at merges, unknown
calls don't launder, and every tier is a triage order to verify by hand — never a proof.
