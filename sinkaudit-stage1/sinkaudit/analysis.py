"""Per-side analysis: run the engine over every source, aggregate observations, inputs,
touchpoints, and probe counts into one `Analysis` object the report layer consumes.

Parallelism: parsing + analysis of each source is independent, so with --jobs>1 we fan the
work out across processes. Workers receive source TEXT (tree-sitter trees are not picklable)
and return picklable results plus a tree-free SourceMeta; results are reassembled in the
deterministic task order, so --jobs never changes the output.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import tables as T
from .model import FlowStep, Location, TaintMark
from .parser import Source, Unit, enumerate_tasks, make_source
from .taint import Engine, callee_name, static_name
from .touchpoints import collect_touchpoints


# ===========================================================================
# tree-free, picklable view of a Source (all the report/probe layers need)
# ===========================================================================
@dataclass
class SourceMeta:
    rel: str
    kind: str
    label: str
    sha: str
    nbytes: int
    nlines: int
    maxline: int
    minified: bool
    has_jquery: bool
    frameworks: frozenset
    origin: str
    units: List[Unit]
    default: Unit

    @property
    def name(self) -> str:
        return self.rel + (f"#{self.label}" if self.label else "")


def _meta(src: Source) -> SourceMeta:
    return SourceMeta(src.rel, src.kind, src.label, src.sha, src.nbytes, src.nlines, src.maxline,
                      src.minified, src.has_jquery, src.frameworks, src.origin, src.units, src.default)


@dataclass
class Obs:
    sink_label: str
    contexts: frozenset
    impact: str
    family: str
    sink_note: str
    loc: Location
    value_marks: Tuple[TaintMark, ...]
    guards: Tuple
    chain: List[FlowStep]
    root: Optional[TaintMark]
    confidence: str
    receiver: str
    opaque: bool = False
    opaque_via: Tuple[str, ...] = ()
    recovery: dict = field(default_factory=dict)
    frameworks: Tuple[str, ...] = ()


@dataclass
class Analysis:
    label: str
    name: str
    sources: List[SourceMeta] = field(default_factory=list)
    obs: List[Obs] = field(default_factory=list)
    inputs: List[TaintMark] = field(default_factory=list)
    touchpoints: List[dict] = field(default_factory=list)
    skipped: Dict[str, int] = field(default_factory=dict)
    suppressed_href: int = 0


# ===========================================================================
# cheap probe counts (no flow)
# ===========================================================================
def probe_counts(src: Source) -> None:
    data = src.data
    counts_in: Dict[int, int] = defaultdict(int)
    counts_sink: Dict[int, int] = defaultdict(int)

    def visit(n):
        t = n.type
        if t == "member_expression":
            nm = static_name(n, data)
            if nm:
                for rx, sd in T.SOURCE_MEMBERS:
                    if rx.search(nm):
                        counts_in[id(src.unit_at(n.start_byte))] += 1
                        break
        elif t == "identifier":
            nm = data[n.start_byte:n.end_byte].decode("utf-8", "replace")
            if nm in T.SOURCE_IDENTS:
                counts_in[id(src.unit_at(n.start_byte))] += 1
        elif t in ("call_expression", "new_expression"):
            cn, is_new = callee_name(n, data)
            if cn is None:
                fn = n.child_by_field_name("function")
                if fn is not None and fn.type == "member_expression":
                    p = fn.child_by_field_name("property")
                    if p is not None:
                        cn = "." + data[p.start_byte:p.end_byte].decode("utf-8", "replace")
            if cn:
                for rx, sd in T.SOURCE_CALLS:
                    if rx.search(cn):
                        counts_in[id(src.unit_at(n.start_byte))] += 1
                        break
                for rx, sd in T.CALL_SINKS:
                    if rx.search(cn) and not (sd.requires_jquery and not src.has_jquery):
                        counts_sink[id(src.unit_at(n.start_byte))] += 1
                        break
        elif t == "assignment_expression":
            left = n.child_by_field_name("left")
            if left is not None and left.type == "member_expression":
                p = left.child_by_field_name("property")
                pn = data[p.start_byte:p.end_byte].decode("utf-8", "replace") if p else ""
                if pn in T.ASSIGN_SINKS:
                    counts_sink[id(src.unit_at(n.start_byte))] += 1
        for c in n.children:
            visit(c)

    visit(src.tree.root_node)
    for u in (src.units or [src.default]):
        u.n_in = counts_in.get(id(u), 0)
        u.n_sink = counts_sink.get(id(u), 0)


# ===========================================================================
# scope recovery  (read-only, deterministic): the nearest facts the engine saw in the
# enclosing function BEFORE it lost the data-flow thread. This is what turns a bare
# "dangerous sink, no known input" into an actionable starting point for a confirmer:
# which HTTP call fills this scope, which storage key / route param / postMessage it reads,
# which object field flows to the sink. Every fact here is something the code literally names;
# none of it asserts reachability or exploitability.
# ===========================================================================
_HTTP_CALL = re.compile(r"(?:^|\.)(?:get|post|put|patch|delete|request|ajax|getJSON|fetch|"
                        r"subscribe|pipe|toPromise|lastValueFrom|firstValueFrom)$")
# Broad "this came from off the page" hint: raw HTTP APIs, async plumbing (.subscribe/.pipe/
# .toPromise/await), and the ubiquitous Angular/service idiom `xxxService.yyy()`.
_HTTP_HINT = re.compile(r"(?i)\bhttp\b|HttpClient|\$http|axios|fetch|XMLHttpRequest|"
                        r"[A-Za-z]\w*Service\b|\.subscribe\b|\.pipe\b|\.toPromise\b|"
                        r"lastValueFrom|firstValueFrom")


def _compress(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()[:160]
_STORAGE = re.compile(r"(?:localStorage|sessionStorage)\.(?:getItem|get)$")
_ROUTE = re.compile(r"(?:route|activatedRoute|\$route|router)\.|queryParams|paramMap|snapshot|"
                    r"useParams|useSearchParams")
_MSG = re.compile(r"postMessage|addEventListener\(['\"]message")


def _enclosing_function(root, byte_off):
    """Smallest function/method node containing byte_off (else root)."""
    FUNC = {"function_declaration", "function_expression", "arrow_function", "method_definition",
            "generator_function", "generator_function_declaration", "function"}
    stack = [root]
    found = root
    while stack:
        n = stack.pop()
        if n.start_byte <= byte_off < n.end_byte:
            if n.type in FUNC:
                found = n
            stack.extend(n.children)
    return found


def scope_recovery(src, loc, carrier_name: str = "") -> dict:
    """Walk the function enclosing a sink and collect nearby, code-named facts."""
    try:
        byte_off = src.line_starts[loc.line - 1] + (loc.col - 1)
    except Exception:
        return {}
    fn = _enclosing_function(src.tree.root_node, byte_off)
    data = src.data
    http, storage, route, msg = [], [], [], []

    def txt(n):
        return data[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def visit(n):
        t = n.type
        if t in ("call_expression", "new_expression"):
            cn, _ = callee_name(n, data)
            if cn:
                ctext = txt(n)
                if _HTTP_CALL.search(cn) and (_HTTP_HINT.search(ctext) or cn.endswith(".subscribe")
                                              or cn.endswith("fetch") or "getJSON" in cn):
                    http.append(_compress(ctext))  # whitespace-compressed; deduped later
                if _STORAGE.search(cn):
                    args = n.child_by_field_name("arguments")
                    key = ""
                    if args and args.named_children:
                        a0 = args.named_children[0]
                        if a0.type == "string":
                            key = txt(a0).strip("'\"")
                    storage.append({"api": cn, "key": key})
        if t in ("member_expression", "identifier", "call_expression") and _ROUTE.search(txt(n)[:120]):
            route.append(txt(n).split("\n")[0][:120])
        if t == "string" and _MSG.search(txt(n)):
            msg.append(txt(n)[:80])
        for c in n.children:
            visit(c)

    visit(fn)

    # Async-callback case: the sink is inside a callback (e.g. .subscribe(data => sink(data.x)))
    # whose feeding data comes from the call the callback is PASSED TO - which lives in the
    # parent scope, outside `fn`. Climb to the enclosing call and scan its receiver chain too,
    # so the HTTP/service call that fills this callback is recovered.
    anc = fn.parent
    for _ in range(4):
        if anc is None:
            break
        if anc.type == "call_expression":
            callee = anc.child_by_field_name("function")
            if callee is not None:
                ctext = txt(callee)
                # the callback's feeder is the call it is passed to (its receiver chain):
                # e.g. this.feedbackService.find().pipe(...).subscribe(cb). callee_name is None
                # for such chains, so match on the compressed callee text directly.
                if _HTTP_HINT.search(ctext):
                    http.insert(0, _compress(ctext))
            break
        anc = anc.parent

    def dedup(xs, n=5):
        out = []
        for x in xs:
            if x not in out:
                out.append(x)
            if len(out) >= n:
                break
        return out

    rec = {}
    if http:
        rec["http_calls"] = dedup(http)
    if storage:
        seen = set(); st = []
        for s in storage:
            k = (s["api"], s["key"])
            if k not in seen:
                seen.add(k); st.append(s)
        rec["storage_reads"] = st[:5]
    if route:
        rec["route_reads"] = dedup(route)
    if msg:
        rec["message_listeners"] = dedup(msg)
    if carrier_name:
        rec["sink_field"] = carrier_name
    return rec


# ===========================================================================
# per-source worker
# ===========================================================================
def _run_task(task) -> Tuple:
    rel, text, kind, label, by_name, probe_only = task
    src = make_source(rel, text, kind, label, by_name)
    probe_counts(src)
    tps = collect_touchpoints(src)
    obs: List[Obs] = []
    inputs: List[TaintMark] = []
    supp = 0
    if not probe_only:
        eng = Engine(src).run()
        fw = tuple(sorted(src.frameworks))
        for oid, o in enumerate(eng.observations):
            is_opaque = eng.obs_opaque.get(oid, False)
            no_source = eng.obs_root.get(oid) is None
            # recover nearby facts only where it helps: opaque or source-lost findings
            rec = scope_recovery(src, o.loc, o.receiver) if (is_opaque or no_source) else {}
            obs.append(Obs(
                sink_label=o.sink.label, contexts=o.sink.contexts, impact=o.sink.impact,
                family=o.sink.family, sink_note=o.sink.note, loc=o.loc,
                value_marks=tuple(sorted(o.value.marks, key=lambda m: m.key)),
                guards=o.value.guards, chain=eng.obs_chain.get(oid, []),
                root=eng.obs_root.get(oid), confidence=eng.obs_conf.get(oid, "high"),
                receiver=o.receiver, opaque=is_opaque,
                opaque_via=eng.obs_opaque_via.get(oid, ()), recovery=rec, frameworks=fw,
            ))
        inputs = list(eng.inputs)
        supp = eng.suppressed_href
    return (_meta(src), obs, inputs, tps, supp)


# multiprocessing worker needs module-level tables configured identically. The CLI sets
# tables before fork; on spawn platforms we re-install defaults + re-apply extensions via
# an initializer.
_WORKER_EXT = None


def _worker_init(ext):
    T.install_defaults()
    for kind, spec in ext.get("add", []):
        {"guard": T.add_guard, "sink": T.add_sink, "source": T.add_source}[kind](spec)
    T.FIRST_PARTY_GLOBS[:] = ext.get("fp", [])
    T.THIRD_PARTY_GLOBS[:] = ext.get("tp", [])
    T.SPLIT_LIBS = ext.get("split", False)
    import re as _re
    T.THIRD_PARTY_SIGS[:] = [_re.compile(x) for x in ext.get("tpsig", [])]
    if ext.get("skip_sink"):
        _apply_skip_sink(ext["skip_sink"])


def _apply_skip_sink(subs):
    T.CALL_SINKS[:] = [(rx, sd) for rx, sd in T.CALL_SINKS if not any(s in sd.label for s in subs)]
    for k in [k for k in T.ASSIGN_SINKS if any(s in T.ASSIGN_SINKS[k].label for s in subs)]:
        del T.ASSIGN_SINKS[k]


def scan_path(path, label, skip_dirs, only, probe_only=False, jobs=1, ext=None) -> Analysis:
    p = Path(path)
    tasks, skipped = enumerate_tasks(p, skip_dirs, only)
    tasks = [(rel, text, kind, lbl, by_name, probe_only) for (rel, text, kind, lbl, by_name) in tasks]
    an = Analysis(label=label, name=p.name, skipped=skipped)

    if jobs and jobs > 1 and len(tasks) > 1:
        import multiprocessing as mp
        ctx = mp.get_context("spawn")
        with ctx.Pool(processes=jobs, initializer=_worker_init, initargs=(ext or {},)) as pool:
            results = pool.map(_run_task, tasks, chunksize=1)
    else:
        results = [_run_task(t) for t in tasks]

    for meta, obs, inputs, tps, supp in results:
        an.sources.append(meta)
        an.obs.extend(obs)
        an.inputs.extend(inputs)
        an.touchpoints.extend(tps)
        an.suppressed_href += supp
    return an
