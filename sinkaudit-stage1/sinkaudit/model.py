"""Core data model: locations, guards, sources, sinks, taint marks, flows, findings.

The taint lattice lives here as `TaintValue`:

    a value carries a set of TaintMark (each = one user-input source, with provenance)
    and, per value, the ordered tuple of Guards applied to it on the way.

  bottom  = TaintValue(marks=frozenset(), guards=())      -> untainted
  join    = union of marks; guards kept per-mark-less value are unioned structurally
            (a guard only "counts" for a mark if it was applied after that mark entered)

We keep guards as an ordered tuple on the value and let the verdict logic decide whether
they are effective for a given sink context. Joining two values at a branch merge takes the
union of marks; a mark that is unguarded on *either* incoming edge stays unguarded in the
result (conservative - we never silently drop taint or invent a guard).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Sequence, Tuple


# --------------------------------------------------------------------------- guards
@dataclass(frozen=True)
class Guard:
    name: str
    kind: str                       # "sanitizer" | "validator"
    contexts: FrozenSet[str]        # html url css path sql cmd js email generic | "*" = any
    strength: str                   # "strong" | "weak"
    note: str = ""

    @property
    def effective(self) -> bool:
        # A guard with an empty context set (e.g. trim) protects nothing.
        return bool(self.contexts)


def mkguard(name, kind, ctx, strength, note=""):
    return Guard(name, kind, frozenset(ctx), strength, note)


# --------------------------------------------------------------------------- sources / sinks
@dataclass(frozen=True)
class SourceDef:
    label: str
    kind: str                       # url document http-request cli storage message network form ...
    note: str = ""


@dataclass(frozen=True)
class SinkDef:
    label: str
    contexts: FrozenSet[str]        # contexts an adequate sanitizer must cover
    impact: str                     # critical | high | medium | low
    note: str = ""
    requires_jquery: bool = False   # gate: only a real sink if jQuery is present in the source
    family: str = "generic"         # html | code | url | path | cmd | sql | css | selector


# --------------------------------------------------------------------------- locations
@dataclass(frozen=True)
class Location:
    file: str
    line: int
    col: int
    unit: str                       # webpack module / inline script id, "" for a plain file
    origin: str                     # app | vendor | analytics | loader | css-data
    context: str                    # enclosing scope label, e.g. "function render"
    snippet: str

    def short(self) -> str:
        return f"{self.file}:{self.line}:{self.col}"

    @property
    def lane(self) -> str:
        from .tables import THIRD_ORIGINS
        if self.origin == "css-data":
            return "asset"
        return "third-party" if self.origin in THIRD_ORIGINS else "app"


# --------------------------------------------------------------------------- taint lattice
@dataclass(frozen=True)
class TaintMark:
    """One user-input occurrence. `key` makes a mark unique per source site so provenance
    (and the input inventory) can point back to the exact spot the taint entered."""
    label: str
    kind: str
    key: str                        # stable: file:line:col of the source read
    loc: Location
    text: str                       # the matched source expression, e.g. "location.hash"


@dataclass(frozen=True)
class TaintValue:
    """A lattice element: which user inputs this value carries, the guards applied, and
    whether its provenance is OPAQUE - i.e. the value descends from its marks through at
    least one transformation the engine could not inspect (an unknown function body, a
    container read, a lost alias). Opacity is the analyzer's representation of its own loss
    of precision: `tainted` says a known input is present; `opaque` says we could not see
    what happened to it on the way here, so whether it was sanitized is UNKNOWN. This is a
    third epistemic state distinct from both "proven to reach the sink unguarded" and
    "proven clean" - without it, an unmodeled step silently collapses to "clean", which is
    exactly how a real flow disappears."""
    marks: FrozenSet[TaintMark] = frozenset()
    guards: Tuple[Guard, ...] = ()
    opaque: bool = False
    opaque_via: Tuple[str, ...] = ()     # names of the unmodelled transforms that made it opaque

    @property
    def tainted(self) -> bool:
        return bool(self.marks)

    def add_guard(self, g: Guard) -> "TaintValue":
        if g.name in {x.name for x in self.guards}:
            return self
        return TaintValue(self.marks, self.guards + (g,), self.opaque, self.opaque_via)

    def with_marks(self, marks: FrozenSet[TaintMark]) -> "TaintValue":
        return TaintValue(marks, self.guards, self.opaque, self.opaque_via)

    def as_opaque(self, via: str = "") -> "TaintValue":
        vias = tuple(dict.fromkeys(self.opaque_via + ((via,) if via else ())))
        if self.opaque and vias == self.opaque_via:
            return self
        return TaintValue(self.marks, self.guards, True, vias)


BOTTOM = TaintValue()


def join(a: TaintValue, b: TaintValue) -> TaintValue:
    """Branch-merge join. Union the marks. For guards we keep only those present on BOTH
    sides (a guard applied on just one path cannot be relied on) - this keeps the engine
    from inventing protection at merges. Order is deterministic."""
    if a is b:
        return a
    marks = a.marks | b.marks
    an = {g.name: g for g in a.guards}
    bn = {g.name: g for g in b.guards}
    common = [an[n] for n in (g.name for g in a.guards) if n in bn]
    vias = tuple(dict.fromkeys(a.opaque_via + b.opaque_via))
    return TaintValue(marks, tuple(common), a.opaque or b.opaque, vias)


def meet_guards(v: TaintValue, extra: Sequence[Guard]) -> TaintValue:
    out = v
    for g in extra:
        out = out.add_guard(g)
    return out


# --------------------------------------------------------------------------- flows & findings
@dataclass
class FlowStep:
    """One hop in a provenance chain, for human-readable path display."""
    node: str                       # variable / param / sink receiver name
    at: Optional[str]               # file:line:col
    via: str                        # input | assign | call | return | param | sink
    guards: Tuple[str, ...] = ()


@dataclass
class SinkObservation:
    sink: SinkDef
    value: TaintValue
    loc: Location
    receiver: str = ""
    arg_text: str = ""


@dataclass
class Finding:
    obs: SinkObservation
    verdict: str                    # UNSANITIZED | MISMATCH | PARTIAL | SANITIZED
    guards: Tuple[Guard, ...]
    chain: List[FlowStep]
    root_mark: Optional[TaintMark]  # None when no user input identified
    confidence: str                 # high | medium | low
    score: int


SEV = {"UNSANITIZED": 3, "MISMATCH": 3, "PARTIAL": 1, "SANITIZED": 0}
IMPACT_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
