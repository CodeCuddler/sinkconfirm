"""Report model + renderers: verdicts, priority tiers, stable IDs, sets, ledger, and the
progressive reports (probe/summary/index/jsonl) plus SARIF and a compact CI summary.

Verdict and tier rules are unchanged from v4.5 (a tier is a triage order, not a proof), with
one addition: every finding now also carries a `confidence` (high/medium/low) from the engine
- direct intra-procedural flows are high; inter-procedural and jQuery-ambiguous ones are lower.
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from typing import Dict, List, Sequence, Set, Tuple

from . import ENGINE, ENGINE_CAPABILITIES, VERSION
from .model import CONFIDENCE_RANK, IMPACT_RANK, SEV, Guard
from .tables import SOURCE_MEMBERS

TIER_SHORT = {
    1: "user input -> dangerous sink, no effective guard",
    2: "user input -> sink, weak guard or lower-impact sink",
    3: "no known input; dangerous sink unguarded",
    4: "no known input; low-impact sink / weak guard",
    5: "strong guard present",
}



# ===========================================================================
# verdict / tier
# ===========================================================================
def effective(guards: Sequence[Guard]) -> List[Guard]:
    return [g for g in guards if g.contexts]


def verdict(guards: Sequence[Guard], ctxs: frozenset) -> str:
    guards = effective(guards)
    if not guards:
        return "UNSANITIZED"
    ok = [g for g in guards if "*" in g.contexts or (g.contexts & ctxs)]
    if not ok:
        return "MISMATCH"
    return "SANITIZED" if any(g.strength == "strong" for g in ok) else "PARTIAL"


def classify(verd: str, has_input: bool, impact: str) -> int:
    if verd == "SANITIZED":
        return 5
    strong = impact in ("critical", "high")
    bad = verd in ("UNSANITIZED", "MISMATCH")
    if has_input:
        if bad:
            return 1 if strong else 2
        return 2 if strong else 3
    if bad:
        return 3 if strong else 4
    return 4


def h8(*parts) -> str:
    return hashlib.sha1("\x1f".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:8]


def guard_notes(gs: Sequence[Guard], ctxs: frozenset = frozenset()) -> List[str]:
    notes = []
    for g in gs:
        if g.note and (g.strength == "weak" or (ctxs and not ("*" in g.contexts or g.contexts & ctxs))):
            notes.append(f"{g.name}: {g.note}")
    return notes


def condense(names: Sequence[str], keep: int = 2) -> str:
    if len(names) <= 2 * keep + 1:
        return ">".join(names)
    return ">".join(list(names[:keep]) + [f"..({len(names) - 2 * keep})"] + list(names[-keep:]))


def where(r: dict) -> str:
    return f'{r["file"]}:{r["line"]}:{r["col"]}'


# ===========================================================================
# records
# ===========================================================================
def build_records(an, other_orphans: Set[str]) -> Tuple[List[dict], List[dict]]:
    side = an.label
    # input inventory, keyed by file:line:col
    inp_base: Dict[str, str] = {}
    inp_meta: Dict[str, object] = {}
    for m in an.inputs:
        if m.key not in inp_base:
            inp_base[m.key] = h8(side, "I", m.loc.file, m.loc.context, m.loc.snippet, m.label)
            inp_meta[m.key] = m

    cands: List[dict] = []
    for o in an.obs:
        root = o.root
        has_input = root is not None
        impact = o.impact
        verd = verdict(o.guards, o.contexts)
        prio = classify(verd, has_input, impact)
        # Opaque provenance: a KNOWN input reaches this sink, but through a transformation the
        # engine could not inspect (an unknown function body, a container read). We cannot
        # claim the proven-unguarded-flow certainty of a P1, but it is a far stronger lead than
        # a no-known-input sink: demote a would-be P1 one tier and lower confidence, and say so.
        opaque = bool(getattr(o, "opaque", False)) and has_input
        if opaque:
            if prio == 1:
                prio = 2
            o = o  # keep ref; confidence adjusted below in the record
        names = [c.node for c in o.chain]
        chain = []
        for c in o.chain:
            chain.append({"node": c.node, "at": c.at, "via": c.via, "guards": list(c.guards)})
        inp = None
        if has_input:
            inp = {"label": root.label, "kind": root.kind, "text": root.text,
                   "at": root.loc.short(), "unit": root.loc.unit, "note": root.loc and ""}
            # source caveat (location.hash etc.)
            note = ""
            for rx, sd in SOURCE_MEMBERS:
                if sd.label == root.label and sd.note:
                    note = sd.note
                    break
            inp["note"] = note
        rootkey = inp_base.get(root.key, "") if has_input else f"internal@{o.loc.file}"
        cands.append({
            "type": "finding", "id": "", "set": "", "side": side, "engine": ENGINE,
            "prio": prio, "verdict": verd, "impact": impact,
            "confidence": "low" if opaque else o.confidence, "opaque": opaque,
            "sink": o.sink_label, "family": o.family, "needs": sorted(o.contexts),
            "file": o.loc.file, "line": o.loc.line, "col": o.loc.col, "unit": o.loc.unit,
            "origin": o.loc.origin, "lane": o.loc.lane, "scope": o.loc.context, "snippet": o.loc.snippet,
            "input": inp, "hops": max(0, len(o.chain) - 2),
            "path": names, "chain": chain, "sink_note": o.sink_note,
            "guards": [{"name": g.name, "contexts": sorted(g.contexts), "strength": g.strength,
                        "effective": bool(g.contexts)} for g in o.guards],
            "notes": guard_notes(o.guards, o.contexts) + (
                ["input reaches this sink through a transformation the analyzer could not "
                 "inspect (unknown function/container); it may or may not sanitize - verify "
                 "the transform"] if opaque else []),
            "xref": sorted({n for n in names[1:-1] if n in other_orphans}),
            "_root": root.key if has_input else "",
            "_rootkey": rootkey,
            "_site": (o.loc.file, o.loc.line, o.loc.col, o.sink_label),
            "_sev": SEV[verd],
            "_opaque_via": list(getattr(o, "opaque_via", ()) or ()),
            "_recovery": getattr(o, "recovery", {}) or {},
            "_frameworks": list(getattr(o, "frameworks", ()) or ()),
            "_has_input": has_input,
        })

    # un-sourced twins at the same sink site add nothing when a sourced one exists
    sourced_sev: Dict[tuple, int] = {}
    for c in cands:
        if c["input"] is not None:
            sourced_sev[c["_site"]] = max(sourced_sev.get(c["_site"], -1), c["_sev"])
    cands = [c for c in cands if c["input"] is not None or sourced_sev.get(c["_site"], -1) < c["_sev"]]

    for c in cands:
        c["id"] = f"{side}_F_" + h8(side, c["file"], c["unit"], c["scope"], c["snippet"], c["sink"], c["_rootkey"])
    cands.sort(key=lambda c: (c["prio"], c["lane"] != "app", IMPACT_RANK.get(c["impact"], 9),
                              CONFIDENCE_RANK.get(c["confidence"], 9), c["hops"],
                              c["file"], c["line"], c["col"], c["sink"], c["id"], c["_root"]))
    seen: Dict[str, int] = {}
    for c in cands:
        n = seen.get(c["id"], 0)
        seen[c["id"]] = n + 1
        if n:
            c["id"] += f"x{n + 1}"
    for c in cands:
        c["set"] = f"{side}_S_" + h8(side, "S", c["prio"], c["lane"], c["_rootkey"], c["sink"])

    # input records
    by_root: Dict[str, List[dict]] = defaultdict(list)
    for c in cands:
        if c["_root"]:
            by_root[c["_root"]].append(c)
    inputs: List[dict] = []
    seen_i: Set[str] = set()
    for m in an.inputs:
        if m.key in seen_i:
            continue
        seen_i.add(m.key)
        reach = by_root.get(m.key, [])
        prios = [c["prio"] for c in reach]
        note = ""
        for rx, sd in SOURCE_MEMBERS:
            if sd.label == m.label and sd.note:
                note = sd.note
                break
        inputs.append({
            "type": "input", "id": f"{side}_I_" + inp_base[m.key], "side": side,
            "prio": min(prios) if prios else None, "kind": m.kind, "label": m.label, "text": m.text,
            "file": m.loc.file, "line": m.loc.line, "col": m.loc.col, "unit": m.loc.unit,
            "origin": m.loc.origin, "lane": m.loc.lane, "scope": m.loc.context, "snippet": m.loc.snippet,
            "reaches": sorted({c["id"] for c in reach}), "note": note,
        })
    inputs.sort(key=lambda r: (r["prio"] if r["prio"] else 9, r["lane"] != "app", r["file"], r["line"],
                               r["col"], r["label"], r["id"]))
    seen = {}
    for r in inputs:
        n = seen.get(r["id"], 0)
        seen[r["id"]] = n + 1
        if n:
            r["id"] += f"x{n + 1}"
    return cands, inputs


def public(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if not k.startswith("_")}


def group_sets(recs: List[dict]) -> List[dict]:
    order: List[str] = []
    sets: Dict[str, dict] = {}
    for r in recs:
        if r["type"] != "finding":
            continue
        s = sets.get(r["set"])
        if s is None:
            s = sets[r["set"]] = {"id": r["set"], "prio": r["prio"], "sink": r["sink"], "lane": r["lane"],
                                  "impact": r["impact"], "input": r["input"], "verdicts": [], "members": []}
            order.append(r["set"])
        if r["verdict"] not in s["verdicts"]:
            s["verdicts"].append(r["verdict"])
        s["members"].append(r)
    return [sets[k] for k in order]


# ===========================================================================
# index / detail
# ===========================================================================
INDEX_COLS = ["type", "prio", "verdict", "impact", "conf", "id", "set", "side", "lane", "where",
              "unit", "what", "input", "hops", "path", "guards"]


def index_line(r: dict) -> str:
    if r["type"] == "finding":
        gs = [g for g in r["guards"] if g["effective"]]
        gtxt = " + ".join(f'{g["name"]}{{{",".join(g["contexts"])}}}' + ("~weak" if g["strength"] == "weak" else "")
                          for g in gs) or "-"
        inp = r["input"]["text"] if r["input"] else "-"
        cols = ["F", f'P{r["prio"]}', r["verdict"], r["impact"], r["confidence"][:4], r["id"], r["set"],
                r["side"], r["lane"], where(r), r["unit"] or "-", r["sink"], inp, str(r["hops"]),
                condense(r["path"]), gtxt]
    else:
        pr = f'P{r["prio"]}' if r["prio"] else "--"
        cols = ["I", pr, "-", "-", "-", r["id"], "-", r["side"], r["lane"], where(r), r["unit"] or "-",
                f'{r["kind"]}:{r["label"]}', r["text"], "-", "-", f'reach={len(r["reaches"])}']
    return "\t".join(c.replace("\t", " ") for c in cols)


# ===========================================================================
# Stage-1 hand-off package  (candidates.jsonl)
# ===========================================================================
# A machine contract for a downstream CONFIRMATION tool. It is deliberately decoupled from
# the P1-P5 human-triage tiers: a confirmer should not have to reverse-engineer what "P2
# opaque" meant. Every candidate carries orthogonal axes - what we KNOW (source, sink, path),
# how far our vision reached (opacity / evidence_kind), and the nearest facts we recovered
# before losing the thread - plus an always-"unverified" status. Nothing here asserts
# reachability or exploitability; recovered facts are labelled as best-effort.
HANDOFF_SCHEMA_VERSION = "1.0"

_BYPASS_APIS = ("bypassSecurityTrust", "unsafeHTML", "unsafeSVG", "v-html",
                "dangerouslySetInnerHTML", "__tpl_html__", "__tpl_url__", "__tpl_js__")


def _evidence_kind(has_input: bool, opaque: bool) -> str:
    if has_input and not opaque:
        return "static_fully_modeled"
    if has_input and opaque:
        return "static_opaque"
    return None  # decided below (source_lost vs sink_only) for no-input findings


def _opacity_and_evidence(r: dict) -> Tuple[str, str]:
    has_input = r.get("_has_input", r.get("input") is not None)
    opaque = bool(r.get("opaque"))
    if has_input and not opaque:
        return "fully_modeled", "static_fully_modeled"
    if has_input and opaque:
        return "opaque_transform", "static_opaque"
    # no recoverable source. Distinguish "we saw input-ish facts nearby but lost the thread"
    # (source_lost) from "a dynamic value with nothing input-ish around it" (sink_only).
    rec = r.get("_recovery") or {}
    if rec.get("http_calls") or rec.get("storage_reads") or rec.get("route_reads") or rec.get("message_listeners"):
        return "source_lost", "static_source_lost"
    return "none", "static_sink_only"


def _framework_context(r: dict) -> dict:
    fws = r.get("_frameworks") or []
    sink = r.get("sink", "")
    guards = r.get("guards", []) or []
    bypass = next((a for a in _BYPASS_APIS if a in sink), None)
    sanitizers = [g["name"] for g in guards if g.get("name")]
    return {
        "frameworks": fws or ["unknown"],
        "bypass_api": bypass,              # the escape-hatch API in use, if any
        "sanitizers_seen": sanitizers,     # guards the engine recognised (soundness NOT verified)
    }


def _suggested_injection(r: dict, opacity: str) -> dict:
    """Best-effort, code-named hints for a confirmer. Every value here is something the engine
    literally observed; none asserts that the sink is reachable."""
    out = {}
    inp = r.get("input")
    rec = r.get("_recovery") or {}
    # the parameter / key / field most likely attacker-controlled
    if inp:
        out["source_expression"] = inp.get("text")
        out["source_kind"] = inp.get("kind")
    if rec.get("sink_field"):
        out["sink_field"] = rec["sink_field"]
    if rec.get("route_reads"):
        out["route_params"] = rec["route_reads"]
    if rec.get("storage_reads"):
        out["storage_keys"] = [s for s in rec["storage_reads"]]
    if rec.get("http_calls"):
        out["feeding_http_calls"] = rec["http_calls"]
    if rec.get("message_listeners"):
        out["message_listeners"] = rec["message_listeners"]
    # a best-effort page/route guess from the component/file path
    f = r.get("file", "")
    comp = _component_hint(f)
    if comp:
        out["exercises_component"] = comp
    out["note"] = ("Hints are code-named facts only; the confirmation tool must determine "
                   "reachability and a working injection point itself.")
    return out


def _component_hint(path: str) -> str:
    base = path.rsplit("/", 1)[-1]
    for suf in (".component.ts", ".component.html", ".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte"):
        if base.endswith(suf):
            return base[: -len(suf)]
    return base or ""


def _readiness(opacity: str, impact: str, has_input: bool) -> str:
    """Purely derived triage of how ready a candidate is for IMMEDIATE runtime confirmation.
    NOT a vulnerability score. fully_modeled + known source + high-impact = most ready."""
    strong = impact in ("critical", "high")
    if opacity == "fully_modeled" and strong:
        return "high"
    if opacity in ("fully_modeled", "opaque_transform"):
        return "medium"
    if opacity == "source_lost":
        return "low"
    return "minimal"


def _link_touchpoints(r: dict, tp_index: list) -> list:
    """Link a candidate to server-reaching strings the client names in the SAME file - the
    endpoints whose responses might feed a source-lost/opaque candidate. Heuristic by file
    co-location; the confirmer decides which actually feeds the sink."""
    f = r.get("file", "")
    ids = []
    for tp in tp_index:
        if tp["kind"] not in ("endpoint", "path"):
            continue
        if any(occ.get("file") == f for occ in tp.get("occurrences", [])):
            ids.append(tp["id"])
    return ids


def build_candidates(findings: List[dict], touchpoints: list) -> Tuple[List[dict], list]:
    """-> (candidate hand-off records, touchpoint records with stable ids)."""
    # stable touchpoint ids (content-addressed on path+kind)
    tp_index = []
    for tp in touchpoints:
        tid = "T_" + h8(tp["path"], tp["kind"])
        tp2 = dict(tp)
        tp2["id"] = tid
        tp_index.append(tp2)
    # back-link: touchpoint -> candidate ids it may feed
    cands = []
    for r in findings:
        opacity, evidence = _opacity_and_evidence(r)
        has_input = r.get("_has_input", r.get("input") is not None)
        tp_ids = _link_touchpoints(r, tp_index)
        detail = _opacity_detail(r, opacity)
        cands.append({
            "schema_version": HANDOFF_SCHEMA_VERSION,
            "candidate_id": r["id"],
            "engine": ENGINE,
            "engine_version": VERSION,
            "verification_status": "unverified",
            "evidence_kind": evidence,
            "opacity": opacity,
            "opacity_detail": detail,
            "sink": {"family": r.get("family"), "label": r.get("sink"),
                     "code": r.get("snippet"), "at": where(r),
                     "needs_contexts": r.get("needs", [])},
            "source": ({"kind": r["input"].get("kind"), "expression": r["input"].get("text"),
                        "at": r["input"].get("at"), "caveat": r["input"].get("note") or None}
                       if has_input and r.get("input") else None),
            "path": r.get("chain", []),
            "impact": r.get("impact"),
            "confidence": r.get("confidence"),
            "framework_context": _framework_context(r),
            "suggested_injection": _suggested_injection(r, opacity),
            "touchpoint_ids": tp_ids,
            "verification_readiness": _readiness(opacity, r.get("impact", "low"), has_input),
            "human_tier": f"P{r.get('prio')}",   # cross-reference only; NOT the machine contract
            "lane": r.get("lane"),
        })
    # fill touchpoint -> candidate backlinks
    by_tp = {}
    for c in cands:
        for tid in c["touchpoint_ids"]:
            by_tp.setdefault(tid, []).append(c["candidate_id"])
    for tp in tp_index:
        tp["may_feed_candidates"] = by_tp.get(tp["id"], [])
    return cands, tp_index


def _opacity_detail(r: dict, opacity: str) -> dict:
    """Explicit, labelled account of WHERE the engine's vision ended and the nearest facts it
    had just before. Never omitted when opaque/source_lost - says so rather than staying silent."""
    if opacity == "fully_modeled":
        return {"lost": False,
                "note": "source and path fully modelled by the static engine (still a candidate, "
                        "not a proof of reachability)"}
    rec = r.get("_recovery") or {}
    if opacity == "opaque_transform":
        return {"lost": True, "cause": "opaque_transform",
                "transforms": r.get("_opaque_via") or [],
                "last_modeled": _last_modeled_step(r),
                "nearest_recoverable_facts": rec,
                "note": "a known source reaches this sink through a transform the engine could not "
                        "inspect; it may or may not sanitize - resolve the named transform(s)"}
    if opacity == "source_lost":
        return {"lost": True, "cause": "source_not_recovered",
                "last_modeled": _last_modeled_step(r),
                "nearest_recoverable_facts": rec,
                "note": "a dynamic value reaches this sink but the engine could not trace it to a "
                        "source (async/container/cross-file). The facts above were visible in the "
                        "same function and are the most likely feeders - verify which, if any"}
    return {"lost": True, "cause": "no_input_evidence",
            "note": "a dynamic value reaches this sink with no input-ish facts recovered nearby; "
                    "lowest-readiness lead"}


def _last_modeled_step(r: dict) -> dict:
    chain = r.get("chain", [])
    for step in chain:
        if step.get("via") in ("opaque",):
            # the step just before the opacity marker is the last thing we modelled
            idx = chain.index(step)
            return chain[idx - 1] if idx > 0 else {}
    return chain[0] if chain else {}


def render_candidates(ctx: dict) -> str:
    findings = ctx.get("findings", [])
    cands, _tp = build_candidates(findings, ctx.get("touchpoints", []))
    return "".join(json.dumps(c, sort_keys=True, separators=(",", ":")) + "\n" for c in cands)


def render_touchpoints_linked_json(ctx: dict) -> str:
    _c, tp = build_candidates(ctx.get("findings", []), ctx.get("touchpoints", []))
    return json.dumps(tp, indent=2, sort_keys=True)


def render_index(recs: List[dict]) -> str:
    L = ["# " + "\t".join(INDEX_COLS),
         "# one record per line, TAB separated, worst-first. type: F=finding I=user input",
         "# prio P1(worst)..P5; conf = engine confidence (high/med/low). lane: app | third-party",
         "# examples: awk -F'\\t' '$1==\"F\" && $2==\"P1\" && $9==\"app\"' index.txt",
         "#           grep -P '^F\\tP[12]\\t' index.txt | cut -f6,10,12,13",
         "#           grep -F 'innerHTML' index.txt"]
    L += [index_line(r) for r in recs]
    return "\n".join(L) + "\n"


def render_detail(r: dict, set_size: int = 0) -> str:
    L: List[str] = []
    loc = f'{where(r)}' + (f'  unit {r["unit"]}' if r["unit"] else "")
    if r["type"] == "input":
        pr = f'P{r["prio"]}' if r["prio"] else "--"
        L.append(f'{r["id"]}  {pr}  USER INPUT  {r["kind"]}: {r["text"]}   [{r["lane"]}]')
        L.append(f'  at      {loc}  [{r["scope"]}]')
        L.append(f'  code    {r["snippet"]}')
        L.append(f'  reaches {", ".join(r["reaches"]) or "no sink"}')
        if r["note"]:
            L.append(f'  caveat  {r["note"]}')
        return "\n".join(L) + "\n"
    L.append(f'{r["id"]}  P{r["prio"]}  {r["verdict"]}  {r["sink"]}  [{r["impact"]} impact, '
             f'{r["confidence"]} confidence, needs {"/".join(r["needs"])}]  [{r["lane"]}]')
    L.append(f'  at      {loc}  [{r["scope"]}]')
    L.append(f'  code    {r["snippet"]}')
    if r["input"]:
        i = r["input"]
        L.append(f'  input   {i["text"]}  ({i["kind"]})  at {i["at"]}')
        if i.get("note"):
            L.append(f'  caveat  {i["note"]}')
    else:
        L.append("  input   none identified (chain starts at an internal variable / parameter)")
    if r.get("sink_note"):
        L.append(f'  caveat  {r["sink_note"]}')
    L.append("  path")
    for k, c in enumerate(r["chain"]):
        pre = "   *" if k == 0 else "   └─"
        g = f'  +{"+".join(c["guards"])}' if c["guards"] else ""
        L.append(f'{pre} {c["node"]}  ({c["via"]}{g})  {c["at"] or ""}')
    L.append("  guards  " + (", ".join(f'{g["name"]}{{{",".join(g["contexts"]) or "-"}}}'
                                       + ("~weak" if g["strength"] == "weak" else "")
                                       + ("" if g["effective"] else " (ineffective)") for g in r["guards"]) or "none"))
    for n in r["notes"]:
        L.append(f"  note    {n}")
    if r["xref"]:
        L.append(f'  xref    also an orphan name in the other side: {", ".join(r["xref"])}')
    L.append(f'  set     {r["set"]}' + (f"  ({set_size} findings)" if set_size else ""))
    return "\n".join(L) + "\n"


# ===========================================================================
# probe
# ===========================================================================
def kb(n: int) -> str:
    return f"{n / 1024:.0f}K" if n >= 1024 else f"{n}B"


def render_probe(ctx: dict) -> str:
    L: List[str] = [f"PROBE v{VERSION} (engine {ENGINE})   scan-digest {ctx['scan_digest']}"]
    for a in ctx["sides"]:
        srcs = a.sources
        nb = sum(s.nbytes for s in srcs)
        L.append(f"{a.label} = {a.name}   {len(srcs)} code source(s), {kb(nb)} of JavaScript")
        sk = dict(a.skipped)
        if a.suppressed_href:
            sk["'.href=/.src=' on a detached, never-attached element (URL-parsing idiom)"] = a.suppressed_href
        if sk:
            L.append("  skipped  " + ", ".join(f"{k} x{v}" for k, v in sorted(sk.items(), key=lambda kv: (-kv[1], kv[0]))))
        by_rel: Dict[str, List] = defaultdict(list)
        for s in srcs:
            by_rel[s.rel].append(s)
        L.append(f"  {'source':<46}{'origin':<10}{'units':>6}{'size':>7}{'longest':>9}  {'min':<4}{'inputs':>7}{'sinks':>6}")
        for rel in sorted(by_rel):
            ss = by_rel[rel]
            units = [u for s in ss for u in (s.units or [s.default])]
            oc: Dict[str, int] = defaultdict(int)
            for u in units:
                oc[u.origin] += 1
            main = sorted(oc.items(), key=lambda kv: (-kv[1], kv[0]))
            label = rel + (f" ({len(ss)} inline scripts)" if ss[0].kind == "html-inline" else "")
            fw = sorted({f for s in ss for f in s.frameworks})
            extra = ("  [" + ", ".join(f"{k} {v}" for k, v in main) + "]") if len(oc) > 1 else ""
            extra += ("  {" + ",".join(fw) + "}") if fw else ""
            L.append(f"  {label[:45]:<46}{main[0][0]:<10}{len(units):>6}{kb(sum(s.nbytes for s in ss)):>7}"
                     f"{max(s.maxline for s in ss):>9}  {'yes' if any(s.minified for s in ss) else 'no':<4}"
                     f"{sum(u.n_in for u in units):>7}{sum(u.n_sink for u in units):>6}{extra}")
        hot = []
        for s in srcs:
            for u in (s.units or [s.default]):
                if u.origin != "css-data" and u.n_in and u.n_sink:
                    hot.append((-min(u.n_in, u.n_sink), -(u.n_in + u.n_sink), s.name, u))
        hot.sort(key=lambda t: t[:3])
        allu = sum(len(s.units or [s.default]) for s in srcs)
        L.append(f"  plan     observe all {allu} units; {len(hot)} are candidates (both a user input and a sink)")
        for _, _, nme, u in hot[:8]:
            tag = f"{nme}" + (f"#{u.name}" if u.kind == "webpack-module" else "")
            L.append(f"    hot  {tag[:52]:<54}{u.origin:<10}inputs {u.n_in:<4} sinks {u.n_sink}")
        if len(hot) > 8:
            L.append(f"    ... +{len(hot) - 8} more candidate units (see index.txt)")
    tps = ctx.get("touchpoints", [])
    if tps:
        same = [t for t in tps if t["same_origin"]]
        cross = [t for t in tps if not t["same_origin"]]
        bk: Dict[str, int] = defaultdict(int)
        for t in same:
            bk[t["kind"]] += 1
        L.append(f"touchpoints  {len(same)} same-origin literal(s) -> touchpoints.txt/.json "
                 f"(endpoint {bk.get('endpoint', 0)}, path {bk.get('path', 0)}, asset {bk.get('asset', 0)} in .json only)")
        if cross:
            import re as _re
            hosts = sorted({_re.sub(r'^(?:https?:)?//', '', c['path']).split('/')[0] for c in cross})[:6]
            L.append(f"  scope-trap watch: {len(cross)} cross-origin reference(s) OUT OF SCOPE for a same-host "
                     f"liveprobe.py run - e.g. {', '.join(hosts)} (touchpoints.json, same_origin=false)")
    L.append("origin -> lane: app = your code | vendor, analytics, loader = third-party (change with --first-party/--third-party)")
    return "\n".join(L) + "\n"


# ===========================================================================
# summary (with ledger)
# ===========================================================================
def render_summary(ctx: dict, view: dict) -> str:
    recs, inputs, sides = ctx["findings"], ctx["inputs"], ctx["sides"]
    tiers, lane, note = view["tiers"], view["lane"], view["note"]
    in_lane = lambda r: lane == "all" or r["lane"] == lane
    L: List[str] = []
    L.append(f"CROSSREF v{VERSION} (engine {ENGINE})   scan {ctx['scan_digest']}   report {ctx['report_digest']}   "
             f"view: lane={lane} tiers=" + "+".join(f"P{t}" for t in tiers))
    for a in sides:
        srcs = a.sources
        nunits = sum(len(s.units or [s.default]) for s in srcs)
        css = sum(1 for s in srcs for u in s.units if u.origin == "css-data")
        L.append(f"{a.label} = {a.name}: {len(srcs)} code sources -> {nunits} units"
                 + (f" ({css} css-data skipped)" if css else "")
                 + (f" | {sum(a.skipped.values())} non-code files skipped" if a.skipped else "")
                 + "   [probe.txt]")
    L.append("-" * 92)
    L.append(f"{'lane':<13}{'P1':>5}{'P2':>5}{'P3':>6}{'P4':>6}{'P5':>5}   {'inputs':>7}{'reach a sink':>14}")
    for ln in ("app", "third-party"):
        fr = [r for r in recs if r["lane"] == ln]
        ir = [r for r in inputs if r["lane"] == ln]
        cells = "".join(f"{sum(1 for r in fr if r['prio'] == p):>{5 if p in (1, 2, 5) else 6}}" for p in range(1, 6))
        mark = "*" if lane in (ln, "all") else " "
        L.append(f"{mark}{ln:<12}{cells}   {len(ir):>7}{sum(1 for r in ir if r['reaches']):>14}")
    L.append("P1 input->critical/high sink, unguarded | P2 input->sink, weak/lower-impact | "
             "P3/P4 no known input | P5 guarded")
    L.append("=" * 92)
    if note:
        L.append(note)
    sets = [s for s in group_sets(recs) if s["prio"] in tiers and in_lane(s["members"][0])]
    cap, mem = ctx["max_sets"], ctx["members"]
    for s in sets[:cap]:
        n = len(s["members"])
        confs = sorted({m["confidence"] for m in s["members"]}, key=lambda c: CONFIDENCE_RANK.get(c, 9))
        L.append(f'{s["id"]}  P{s["prio"]}  {"/".join(s["verdicts"])}  {s["sink"]} [{s["impact"]}, {confs[0]} conf]'
                 f'  x{n}  ({s["lane"]})')
        if s["input"]:
            i = s["input"]
            L.append(f'   input {i["text"]} ({i["kind"]}) @ {i["at"]}' + (f' [{i["unit"]}]' if i["unit"] else ""))
        else:
            L.append("   input none identified")
        for m in s["members"][:mem]:
            trail = f'  <- {condense([c for c in m["path"][1:-1]])}' if m["hops"] else "  (direct)"
            L.append(f'   {m["id"]}  {where(m)}' + (f' [{m["unit"]}]' if m["unit"] else "")
                     + f'  {m["snippet"][:80]}{trail}')
        if n > mem:
            L.append(f'   +{n - mem} more in this set')
        first = s["members"][0]
        eff = [g for g in first["guards"] if g["effective"]]
        if eff:
            L.append("   guard " + " + ".join(f'{g["name"]}{{{",".join(g["contexts"])}}}' for g in eff)
                     + (f'  -- {first["notes"][0]}' if first["notes"] else ""))
        if first["xref"]:
            L.append(f'   xref  also orphan in other side: {", ".join(first["xref"][:4])}')
    if len(sets) > cap:
        L.append(f"... +{len(sets) - cap} more sets in the shown view (--max-sets)")
    if not sets:
        L.append("(nothing in the shown view)")
    hot = [i for i in inputs if i["prio"] and i["prio"] in tiers and in_lane(i)]
    if hot:
        L.append("-" * 92)
        L.append(f"USER INPUTS REACHING THE SHOWN VIEW ({len(hot)})")
        for i in hot[:cap]:
            L.append(f'   {i["id"]}  P{i["prio"]}  {i["kind"]}:{i["text"]}  {where(i)}  -> {len(i["reaches"])} finding(s)')
    L.append("-" * 92)
    shown_n = sum(len(s["members"]) for s in sets[:cap])
    hidden = [r for r in recs if not (r["prio"] in tiers and in_lane(r))] + \
             [m for s in sets[cap:] for m in s["members"]]
    L.append(f"HIDDEN but kept in index.txt: {len(hidden)}   (shown {shown_n} + hidden {len(hidden)} = {len(recs)} findings)")
    for ln in ("app", "third-party"):
        parts = [f"P{p} {n}" for p in range(1, 6) for n in [sum(1 for r in hidden if r["lane"] == ln and r["prio"] == p)] if n]
        if parts:
            L.append(f"   {ln:<12} " + " | ".join(parts) + f"    -> --query DIR --lane {ln} --prio N")
    L.append("drill down: --query DIR --id <set|finding|input id>      widen: --tier 2 | --lane third-party | --lane all")
    L.append(f"Engine {ENGINE}: flow-sensitive intra-proc + summary inter-proc. A tier is a triage order, not a verdict. Verify each hit.")
    return "\n".join(L) + "\n"


# ===========================================================================
# SARIF 2.1.0
# ===========================================================================
_SARIF_LEVEL = {1: "error", 2: "error", 3: "warning", 4: "note", 5: "none"}


def render_sarif(ctx: dict) -> str:
    rules: Dict[str, dict] = {}
    results = []
    for r in ctx["findings"]:
        rule_id = "sinkaudit/" + r["family"] + "/" + _slug(r["sink"])
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": _camel(r["sink"]),
                "shortDescription": {"text": f'{r["sink"]} sink ({r["impact"]} impact)'},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(r["prio"], "warning")},
                "properties": {"security-severity": {"critical": "9.3", "high": "8.1",
                               "medium": "5.5", "low": "3.1"}.get(r["impact"], "5.0")},
            }
        msg = (f'{r["verdict"]}: {r["sink"]} reached'
               + (f' by {r["input"]["label"]} ({r["input"]["text"]})' if r["input"] else " (no identified user input)")
               + f'. Priority P{r["prio"]}, {r["confidence"]} confidence.')
        locs = [{"physicalLocation": {
            "artifactLocation": {"uri": r["file"]},
            "region": {"startLine": r["line"], "startColumn": r["col"], "snippet": {"text": r["snippet"]}},
        }}]
        flows = []
        for c in r["chain"]:
            if not c["at"]:
                continue
            f, l, col = _parse_loc(c["at"])
            flows.append({"location": {"physicalLocation": {
                "artifactLocation": {"uri": f},
                "region": {"startLine": l, "startColumn": col}},
                "message": {"text": f'{c["via"]}: {c["node"]}'}}})
        result = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(r["prio"], "warning"),
            "message": {"text": msg},
            "locations": locs,
            "partialFingerprints": {"sinkauditId": r["id"]},
            "properties": {"priority": r["prio"], "verdict": r["verdict"], "lane": r["lane"],
                           "confidence": r["confidence"], "impact": r["impact"], "engine": ENGINE,
                           "unit": r["unit"]},
        }
        if flows:
            result["codeFlows"] = [{"threadFlows": [{"locations": flows}]}]
        results.append(result)
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "sinkaudit",
                "version": VERSION,
                "informationUri": "https://example.invalid/sinkaudit",
                "rules": [rules[k] for k in sorted(rules)],
                "properties": {"engine": ENGINE, "capabilities": ENGINE_CAPABILITIES},
            }},
            "results": results,
            "columnKind": "utf16CodeUnits",
        }],
    }
    return json.dumps(doc, indent=2, sort_keys=True)


def render_ci(ctx: dict) -> str:
    recs = ctx["findings"]
    def count(lane, p):
        return sum(1 for r in recs if (lane == "all" or r["lane"] == lane) and r["prio"] == p)
    worst = min((r["prio"] for r in recs), default=5)
    out = {
        "version": VERSION, "engine": ENGINE,
        "scan_digest": ctx["scan_digest"], "report_digest": ctx["report_digest"],
        "totals": {"findings": len(recs), "inputs": len(ctx["inputs"]),
                   "touchpoints_same_origin": sum(1 for t in ctx["touchpoints"] if t["same_origin"]),
                   "worst_priority": worst},
        "by_lane": {lane: {f"P{p}": count(lane, p) for p in range(1, 6)} for lane in ("app", "third-party")},
        "unsanitized": sum(1 for r in recs if r["verdict"] in ("UNSANITIZED", "MISMATCH")),
        "top": [{"id": r["id"], "prio": r["prio"], "verdict": r["verdict"], "confidence": r["confidence"],
                 "sink": r["sink"], "where": where(r), "lane": r["lane"],
                 "input": (r["input"]["label"] if r["input"] else None)}
                for r in recs if r["prio"] <= 2][:50],
    }
    return json.dumps(out, indent=2, sort_keys=True)


def render_engine_info() -> str:
    L = [f"sinkaudit {VERSION}  (analysis engine: {ENGINE})", ""]
    for k, v in ENGINE_CAPABILITIES.items():
        L.append(f"  {k:18} {v}")
    return "\n".join(L) + "\n"


def _slug(s: str) -> str:
    import re
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def _camel(s: str) -> str:
    return "".join(w.capitalize() for w in _slug(s).split("-"))


def _parse_loc(loc: str):
    parts = loc.rsplit(":", 2)
    try:
        return parts[0], int(parts[1]), int(parts[2])
    except (IndexError, ValueError):
        return loc, 1, 1
