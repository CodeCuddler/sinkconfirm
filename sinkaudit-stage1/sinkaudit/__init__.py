"""sinkaudit - static, offline, read-only source-to-sink taint auditor for JS/TS/HTML.

v5 rewrite: tree-sitter AST foundation + flow-sensitive, inter-procedural taint analysis.
See README.md for the "what changed / why it is now 10/10" summary and DESIGN.md for the
parser choice, the taint lattice, and the inter-procedural strategy.
"""

# Report/format version. Bumping this changes report headers and the scan digest, so a
# report always records which release produced it.
VERSION = "5.2"

# Analysis-engine capability version. This is distinct from VERSION: it names the exact
# analytical capabilities used, and is recorded in every report header and JSONL/SARIF
# record so a finding can always be traced back to the engine that produced it. Bump it
# whenever the *analysis* changes in a way that could change findings (new transfer
# functions, new sink/source semantics), even if the CLI/report format is unchanged.
ENGINE = "ast-flow-1"

# Human-readable description of what the engine models, surfaced by --engine-info and in
# the SARIF driver record. Honest about depth and limits.
ENGINE_CAPABILITIES = {
    "parser": "tree-sitter tsx grammar (JS/JSX/TS/TSX), error-tolerant",
    "flow_sensitivity": "intra-procedural, statement-ordered, join (union) at branch merges",
    "field_sensitivity": "limited (obj.prop + object-literal fields tracked as distinct cells; computed/dynamic keys widen; no aliasing across object identity)",
    "interprocedural": "summary-based (param->sink, param->return), bounded call-graph fixpoint",
    "context_sensitivity": "call-site provenance recorded; summaries are context-insensitive",
    "path_sensitivity": "none (branch conditions not evaluated)",
    "aliasing": "none beyond last-assignment; no prototype-chain / heap modelling",
    "dynamic_code": "eval/Function/dynamic-property flagged structurally, not resolved",
    "opaque_provenance": "a known source surviving an UNMODELLED transform (unknown fn body, "
                         "container read) is kept and reported as a distinct lower-confidence "
                         "tier, never silently dropped; distinguishes 'proven' from 'could not "
                         "determine' instead of collapsing both to 'clean'",
    "source_recovery": "object-pattern destructuring and string-literal computed access resolve "
                       "known sources that bracket/destructure syntax previously laundered",
}

__all__ = ["VERSION", "ENGINE", "ENGINE_CAPABILITIES"]
