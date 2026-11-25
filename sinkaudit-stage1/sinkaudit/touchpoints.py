"""Touchpoints: every server-reaching string literal the client code itself names.

This is the other half of PROBE - where probe answers "how much is here", this answers
"where does this code point off the page": a literal API/service path, an asset src, a
form action, a socket URL. It is lexical by design (a path the code merely mentions is
worth a human's look before anything is fetched), but now walks STRING NODES in the AST
rather than regexing raw text, so it naturally skips comments and respects unit/origin.

Output is split exactly as liveprobe.py expects:
  touchpoints.txt   same-origin "/leading-slash" endpoint+path literals, one per line,
                    in the manifest format liveprobe.py's --manifest/--touchpoints reads
                    (blank lines and '#'-comment lines ignored; every other line a bare path).
  touchpoints.json  the full picture incl. assets (kept out of .txt) and cross-origin
                    literals (same_origin=false - the "scope trap": the app's own code may
                    reference an out-of-scope sibling domain; surfaced, never auto-requested).
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

from . import tables as T
from .parser import Source

_ABS_PATH_RE = re.compile(r"^/(?!/)[A-Za-z0-9_][A-Za-z0-9_\-./%?=&:+~@,;!*'()$]{1,300}$")
_ABS_URL_RE = re.compile(r"^https?://[^\s'\"]{3,300}$", re.I)
_PROTO_REL_RE = re.compile(r"^//[A-Za-z0-9][A-Za-z0-9_.\-]*\.[A-Za-z]{2,}(?:/[^\s'\"]*)?$")
_NAMESPACE_HOST_RE = re.compile(
    r"(?i)^(?:https?:)?//(?:www\.)?(?:w3\.org|schemas\.[\w.]+|purl\.org|ns\.adobe\.com|"
    r"json-schema\.org|registry\.npmjs\.org|xmlns\.[\w.]+)(?:/|$)")
_STATIC_EXT_RE = re.compile(
    r"\.(?:js|mjs|cjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|json|html?|txt|pdf)"
    r"(?:[?#]|$)", re.I)
_ENDPOINT_HINT_RE = re.compile(
    r"(?i)(?:^|[/_\-])(?:api|service|graphql|gql|rest|gateway|ws|socket|websocket|webhook|"
    r"oauth|auth|token|sso|login|session|account|admin|internal|v[0-9]+)(?:[/_\-]|$)")


def classify_touchpoint(literal: str) -> Optional[Tuple[str, bool]]:
    if _NAMESPACE_HOST_RE.search(literal):
        return None
    if _ABS_URL_RE.match(literal) or _PROTO_REL_RE.match(literal):
        same_origin = False
    elif _ABS_PATH_RE.match(literal):
        same_origin = True
    else:
        return None
    if _ENDPOINT_HINT_RE.search(literal):
        return "endpoint", same_origin
    if _STATIC_EXT_RE.search(literal):
        return "asset", same_origin
    return "path", same_origin


def _string_value(data: bytes, node) -> Optional[Tuple[str, int]]:
    """Return (unquoted literal, byte offset of the content) for string/template nodes with
    no interpolation; None otherwise."""
    if node.type == "string":
        frag = next((c for c in node.named_children if c.type == "string_fragment"), None)
        if frag is not None:
            return data[frag.start_byte:frag.end_byte].decode("utf-8", "replace"), frag.start_byte
        raw = data[node.start_byte:node.end_byte].decode("utf-8", "replace")
        return raw[1:-1] if len(raw) >= 2 else "", node.start_byte + 1
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        raw = data[node.start_byte:node.end_byte].decode("utf-8", "replace")
        return raw[1:-1] if len(raw) >= 2 else "", node.start_byte + 1
    return None


def collect_touchpoints(src: Source) -> List[dict]:
    out: List[dict] = []
    data = src.data

    def visit(n):
        if n.type in ("string", "template_string"):
            sv = _string_value(data, n)
            if sv is not None:
                lit, off = sv
                if 3 <= len(lit) <= 300:
                    cls = classify_touchpoint(lit)
                    if cls is not None:
                        kind, same = cls
                        u = src.unit_at(n.start_byte)
                        if u.origin != "css-data":
                            ln, col = src.line_col(off)
                            out.append({
                                "path": lit, "kind": kind, "same_origin": same,
                                "file": src.rel, "line": ln, "col": col,
                                "unit": u.name if u.kind != "file" else "", "origin": u.origin,
                                "lane": "third-party" if u.origin in T.THIRD_ORIGINS else "app",
                                "snippet": src.snippet(off),
                            })
            return  # strings have no code children worth visiting
        for c in n.children:
            visit(c)

    visit(src.tree.root_node)
    return out


def build_touchpoints(sides) -> List[dict]:
    by_path: Dict[str, dict] = {}
    order: List[str] = []
    for a in sides:
        for t in a.touchpoints:
            rec = by_path.get(t["path"])
            if rec is None:
                rec = by_path[t["path"]] = {**t, "sides": [], "count": 0, "occurrences": []}
                order.append(t["path"])
            rec["count"] += 1
            if a.label not in rec["sides"]:
                rec["sides"].append(a.label)
            if len(rec["occurrences"]) < 5:
                rec["occurrences"].append({"side": a.label, "file": t["file"], "line": t["line"],
                                           "col": t["col"], "unit": t["unit"], "snippet": t["snippet"]})
    kind_rank = {"endpoint": 0, "path": 1, "asset": 2}
    recs = [by_path[p] for p in order]
    recs.sort(key=lambda r: (kind_rank.get(r["kind"], 9), r["lane"] != "app", not r["same_origin"], r["path"]))
    return recs


def render_touchpoints_txt(recs: List[dict]) -> str:
    same = [r for r in recs if r["same_origin"] and r["kind"] in ("endpoint", "path")]
    L = [f"# touchpoints.txt - {len(same)} same-origin path(s) found by sinkaudit.py",
         "# generated file: feed straight to `liveprobe.py ... --touchpoints touchpoints.txt`",
         "# (asset-kind and cross-origin literals are omitted here - see touchpoints.json for those)"]
    for r in same:
        L.append(f"# {r['kind']}, seen {r['count']}x, e.g. {r['occurrences'][0]['file']}:{r['occurrences'][0]['line']}")
        L.append(r["path"])
    return "\n".join(L) + "\n"


def render_touchpoints_json(recs: List[dict]) -> str:
    return json.dumps([{k: v for k, v in r.items()} for r in recs], indent=2, sort_keys=True)
