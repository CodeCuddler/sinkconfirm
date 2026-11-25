"""Parsing + source/unit model, built on the tree-sitter `tsx` grammar.

Why tsx: it is a strict superset of JS/JSX/TS/TSX, parses import assertions, optional
chaining, nullish coalescing, private/class fields and top-level await without error, and
is error-tolerant (keeps producing nodes past a syntax error - essential for partial or
truncated bundles). One grammar covers every input this tool accepts. See DESIGN.md.

Positions come straight from tree-sitter (byte-based row/column), so there is no separate
length-preserving strip pass any more: string and comment *contents* are their own nodes
and are simply never matched as code. Line/column are 1-based; columns are byte columns
(exact for the ASCII that dominates JS; non-ASCII columns are a documented minor caveat).
"""
from __future__ import annotations

import bisect
import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from . import tables as T
from .model import Location

_PARSER = None


def get_parser():
    global _PARSER
    if _PARSER is None:
        import tree_sitter_typescript as tst
        from tree_sitter import Language, Parser
        _PARSER = Parser(Language(tst.language_tsx()))
    return _PARSER


def parse(data: bytes):
    return get_parser().parse(data)


# ===========================================================================
# Unit = analysable span with its own origin (a file, a webpack module, an inline script)
# ===========================================================================
@dataclass
class Unit:
    name: str                  # "" plain file | m36233 webpack module | runtime | script#3
    kind: str                  # file | webpack-module | webpack-runtime | html-inline
    start: int                 # byte offset (inclusive)
    end: int                   # byte offset (exclusive)
    origin: str                # app | vendor | analytics | loader | css-data
    suppress: frozenset = frozenset()
    n_in: int = 0
    n_sink: int = 0
    relonly: bool = False

    @property
    def lane(self) -> str:
        if self.origin == "css-data":
            return "asset"
        return "third-party" if self.origin in T.THIRD_ORIGINS else "app"


@dataclass
class Source:
    rel: str
    kind: str                  # file | html-inline
    label: str                 # "" or script#N
    data: bytes                # raw bytes (positions index into this)
    tree: object               # tree-sitter Tree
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
    line_starts: List[int]     # byte offset of each line start
    _ustarts: List[int] = field(default_factory=list)

    def unit_at(self, pos: int) -> Unit:
        if not self.units:
            return self.default
        k = bisect.bisect_right(self._ustarts, pos) - 1
        if 0 <= k < len(self.units) and pos < self.units[k].end:
            return self.units[k]
        return self.default

    @property
    def name(self) -> str:
        return self.rel + (f"#{self.label}" if self.label else "")

    def line_col(self, byte_off: int) -> Tuple[int, int]:
        ln = bisect.bisect_right(self.line_starts, byte_off)
        return ln, byte_off - self.line_starts[ln - 1] + 1

    def snippet(self, byte_off: int, long_line: int = 300) -> str:
        ln = bisect.bisect_right(self.line_starts, byte_off)
        a = self.line_starts[ln - 1]
        b = self.line_starts[ln] - 1 if ln < len(self.line_starts) else len(self.data)
        if b - a <= long_line:
            return self.data[a:b].decode("utf-8", "replace").strip()[:110]
        x, y = max(a, byte_off - 40), min(b, byte_off + 90)
        core = " ".join(self.data[x:y].decode("utf-8", "replace").split())
        return ("…" if x > a else "") + core + ("…" if y < b else "")

    def text(self, a: int, b: int) -> str:
        return self.data[a:b].decode("utf-8", "replace")

    def mk_location(self, byte_off: int, unit: Unit, context: str) -> Location:
        byte_off = max(0, min(byte_off, len(self.data)))
        ln, col = self.line_col(byte_off)
        return Location(self.rel, ln, col, unit.name if unit.kind != "file" else "",
                        unit.origin, context, self.snippet(byte_off))


# ===========================================================================
# Webpack module splitting (AST-based, robust to minification)
# ===========================================================================
_CSS_MODULE = re.compile(r"\.push\(\[\w+\.(?:id|i)\s*,")
_MSG_LISTENER = re.compile(r"""['"]message['"]|\bonmessage\b""")
_BANNER = re.compile(r"/\*!\s*([^*]*?)\s*\*/")


def _node_text(data: bytes, n) -> str:
    return data[n.start_byte:n.end_byte].decode("utf-8", "replace")


def _find_webpack_module_objects(data: bytes, root) -> List[Tuple[int, int, str]]:
    """Return [(start,end,id)] for webpack module factories, from either:
         __webpack_modules__ = { ID: function(){...}, ... }
         X.push([[chunkids],{ ID: function(){...}, ... }])   (webpack 5 chunk form)
       Detected structurally: an object literal whose pairs are (numeric|string)->function,
       with at least two such pairs (avoids matching ordinary small option objects).
    """
    out: List[Tuple[int, int, str]] = []
    seen_obj = set()

    def is_module_object(obj) -> bool:
        pairs = [c for c in obj.named_children if c.type == "pair"]
        if len(pairs) < 2:
            return False
        for p in pairs:
            key = p.child_by_field_name("key")
            val = p.child_by_field_name("value")
            if key is None or val is None:
                return False
            # webpack module IDs are numeric or quoted-string (path/hash), never bare
            # identifiers - that is what separates a module map from an options object.
            if key.type not in ("number", "string"):
                return False
            if val.type not in ("function_expression", "arrow_function", "function"):
                return False
        return True

    def key_id(key, data) -> str:
        t = _node_text(data, key)
        return "m" + t.strip('"\'')

    def visit(n):
        if n.type == "object" and n.id not in seen_obj and is_module_object(n):
            seen_obj.add(n.id)
            for p in n.named_children:
                if p.type != "pair":
                    continue
                key = p.child_by_field_name("key")
                val = p.child_by_field_name("value")
                out.append((val.start_byte, val.end_byte, key_id(key, data)))
            return  # don't descend into module bodies looking for more module maps
        for c in n.children:
            visit(c)

    visit(root)
    return out


def relonly_module(raw_mod: str) -> bool:
    imps = [x for x in _BANNER.findall(raw_mod) if not x.startswith("-!") and "node_modules" not in x]
    return len(imps) >= 3 and all(x.startswith(("./", "../")) for x in imps)


def _detect_frameworks(data: bytes) -> frozenset:
    txt = data.decode("utf-8", "replace")
    return frozenset(name for name, rx in T.FRAMEWORK_SIGS.items() if rx.search(txt))


# ===========================================================================
# HTML inline <script> extraction (HTML is not JS; keep a lexical extractor,
# position-preserved by padding the body with leading newlines/spaces)
# ===========================================================================
_SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.S | re.I)
_JS_TYPES = {"", "text/javascript", "application/javascript", "module", "text/ecmascript",
             "application/x-javascript", "module/javascript"}


# --------------------------------------------------------------------------- template bindings
# Framework template markup is not JavaScript, so the tree-sitter engine never sees it. Rather
# than build a second analyzer, we COMPILE the dangerous bindings into equivalent JS calls
# (one synthetic sink call per binding, positioned on the binding's own line) and let the
# ordinary engine analyze that. The bound expression is pasted verbatim, so a template-local
# or clearly-sourced value still resolves; a bare component member becomes a no-known-input
# finding (P3/P4), which is the honest outcome until cross-file member resolution exists.
#
# Only bindings that the framework does NOT auto-sanitize are compiled (see tables.py note).
_TPL_VHTML = re.compile(r"""(?:v-html|\[innerHTML\]\s*=\s*(?=['"])|:inner-html\.prop)\s*=\s*(['"])(.*?)\1""", re.S)
_TPL_SVELTE_HTML = re.compile(r"""\{@html\s+(.*?)\}""", re.S)
_TPL_VUE_URL = re.compile(r"""(?:v-bind:|:)(href|src|xlink:href|formaction|action)\s*=\s*(['"])(.*?)\2""", re.S)
_TPL_NG_ATTR = re.compile(r"""\[attr\.([\w:-]+)\]\s*=\s*(['"])(.*?)\2""", re.S)
_TPL_NG_EVENT = re.compile(r"""\((\w+)\)\s*=\s*(['"])(.*?)\2""", re.S)
_URLISH_ATTR = {"href", "src", "xlink:href", "formaction", "action", "data", "poster",
                "background", "cite", "longdesc", "usemap"}

# Angular [innerHTML] is auto-sanitized; only compile it when it is clearly NOT Angular (no
# other Angular binding syntax present) i.e. a Vue/plain template reusing [innerHTML].
def _looks_angular(markup: str) -> bool:
    return bool(re.search(r"\*ng[A-Z]\w+|\(\w+\)\s*=|\[\w[\w.]*\]\s*=|\{\{.*?\}\}|routerLink", markup))


def _clean_expr(e: str) -> str:
    """A template expression -> a JS-parseable expression. Drop Vue/Angular pipe filters
    (`x | foo`) and Angular template refs; keep the leading sub-expression. Never invent."""
    e = e.strip()
    # strip a trailing pipe filter chain, but not the || operator
    out = []
    i = 0
    while i < len(e):
        if e[i] == "|" and not (i + 1 < len(e) and e[i + 1] == "|") and not (i > 0 and e[i - 1] == "|"):
            break
        out.append(e[i]); i += 1
    e = "".join(out).strip()
    return e or '""'


def template_binding_texts(rel: str, markup: str) -> List[Tuple[str, str]]:
    """-> [(label, synthetic-js)] - at most one synthetic source, line-positions preserved."""
    is_vue = rel.endswith(".vue")
    is_svelte = rel.endswith(".svelte")
    angular = (not is_vue and not is_svelte) and _looks_angular(markup)
    # In a .vue file, only scan inside <template>…</template>; elsewhere scan whole markup.
    region, region_off = markup, 0
    if is_vue:
        m = re.search(r"<template[^>]*>(.*)</template\s*>", markup, re.S | re.I)
        if m:
            region, region_off = m.group(1), m.start(1)

    hits: List[Tuple[int, str]] = []   # (byte offset in markup, synthetic call)

    def add(off_in_region: int, call: str):
        hits.append((region_off + off_in_region, call))

    for m in _TPL_VHTML.finditer(region):
        # [innerHTML] in a clearly-Angular template is auto-sanitized -> skip it.
        if m.group(0).lstrip().startswith("[innerHTML]") and angular:
            continue
        add(m.start(), f"__tpl_html__({_clean_expr(m.group(2))});")
    for m in _TPL_SVELTE_HTML.finditer(region):
        if is_svelte or not angular:
            add(m.start(), f"__tpl_html__({_clean_expr(m.group(1))});")
    for m in _TPL_VUE_URL.finditer(region):
        add(m.start(), f"__tpl_url__({_clean_expr(m.group(3))});")
    if angular:
        for m in _TPL_NG_ATTR.finditer(region):
            attr = m.group(1).lower()
            fn = "__tpl_js__" if attr.startswith("on") else ("__tpl_url__" if attr in _URLISH_ATTR else None)
            if fn:
                add(m.start(), f"{fn}({_clean_expr(m.group(3))});")
        for m in _TPL_NG_EVENT.finditer(region):
            # (click)="expr" - only a code sink if the handler body itself embeds a value;
            # Angular compiles these safely, so we do NOT emit them. Kept for documentation.
            pass

    if not hits:
        return []
    # assemble one synthetic file, each call on the binding's own 1-based line.
    by_line: Dict[int, List[str]] = {}
    for off, call in hits:
        line0 = markup.count("\n", 0, off)
        by_line.setdefault(line0, []).append(call)
    maxline = max(by_line)
    lines = []
    for ln in range(maxline + 1):
        lines.append(" ".join(by_line.get(ln, [])))
    return [("tpl", "\n".join(lines))]


def html_inline_scripts(rel: str, html: str, by_name: bool) -> List["Source"]:
    return [make_source(rel, text, "html-inline", label, by_name)
            for label, text in html_inline_script_texts(rel, html)]


def html_inline_script_texts(rel: str, html: str) -> List[Tuple[str, str]]:
    """Lexical (no-parse) split of inline <script> bodies, each position-preserved by padding
    with leading newlines/spaces so line/col line up with the HTML file. Returns (label, text)."""
    out: List[Tuple[str, str]] = []
    k = 0
    for m in _SCRIPT_RE.finditer(html):
        attrs, body = m.group(1), m.group(2)
        if re.search(r"\bsrc\s*=", attrs, re.I) or not body.strip():
            continue
        tm = re.search(r"""\btype\s*=\s*["']?([^"'\s>]*)""", attrs, re.I)
        if (tm.group(1).lower() if tm else "") not in _JS_TYPES:
            continue
        k += 1
        line0 = html.count("\n", 0, m.start(2))
        last_nl = html.rfind("\n", 0, m.start(2))
        col0 = m.start(2) - (last_nl + 1)
        out.append((f"script#{k}", "\n" * line0 + " " * col0 + body))
    return out


# ===========================================================================
# Source construction
# ===========================================================================
def _line_starts(data: bytes) -> List[int]:
    starts = [0]
    i = data.find(b"\n")
    while i != -1:
        starts.append(i + 1)
        i = data.find(b"\n", i + 1)
    return starts


def make_source(rel: str, text: str, kind: str = "file", label: str = "", by_name: bool = True) -> Source:
    data = text.encode("utf-8", "replace")
    tree = parse(data)
    ls = _line_starts(data)
    lens = [(ls[i + 1] - ls[i] - 1) for i in range(len(ls) - 1)] + [len(data) - ls[-1]]
    maxline = max(lens) if lens else 0
    minified = maxline > 1000
    has_jquery = bool(T.JQUERY_SIG.search(text))
    frameworks = _detect_frameworks(data)
    origin = T.file_origin(rel, by_name)
    if by_name and kind == "html-inline" and origin == "app" and T._ANALYTICS_CONTENT.search(text):
        origin = "analytics"

    units: List[Unit] = []
    mods = _find_webpack_module_objects(data, tree.root_node)
    if mods:
        default = Unit("runtime", "webpack-runtime", 0, len(data), origin)
        for a, b, nm in sorted(mods):
            raw_mod = text_slice(data, a, b)
            o = origin
            if T._glob_hit(T.FIRST_PARTY_GLOBS, f"{rel}#{nm}"):
                o = "app"
            elif T._glob_hit(T.THIRD_PARTY_GLOBS, f"{rel}#{nm}"):
                o = "vendor"
            elif _CSS_MODULE.search(raw_mod):
                o = "css-data"
            elif "loaderVersion" in raw_mod:
                o = "loader"
            ro = relonly_module(raw_mod)
            if o == "app" and ((T.SPLIT_LIBS and ro) or any(p.search(raw_mod) for p in T.THIRD_PARTY_SIGS)):
                o = "vendor"
            suppress = frozenset() if _MSG_LISTENER.search(raw_mod) else frozenset({"postMessage data"})
            units.append(Unit(nm, "webpack-module", a, b, o, suppress, relonly=ro))
    else:
        o = origin
        if o == "app" and any(p.search(text) for p in T.THIRD_PARTY_SIGS):
            o = "vendor"
        default_kind = "html-inline" if kind == "html-inline" else "file"
        suppress = frozenset() if _MSG_LISTENER.search(text) else frozenset({"postMessage data"})
        default = Unit(label, default_kind, 0, len(data), o, suppress)
    units.sort(key=lambda u: u.start)

    return Source(
        rel=rel, kind=kind, label=label, data=data, tree=tree,
        sha=hashlib.sha1(data).hexdigest(), nbytes=len(data), nlines=len(ls),
        maxline=maxline, minified=minified, has_jquery=has_jquery, frameworks=frameworks,
        origin=origin, units=units, default=default, line_starts=ls,
        _ustarts=[u.start for u in units],
    )


def text_slice(data: bytes, a: int, b: int) -> str:
    return data[a:b].decode("utf-8", "replace")


# ===========================================================================
# Task enumeration (no parsing) - so parsing can happen in parallel workers
# ===========================================================================
def enumerate_tasks(path, skip_dirs, only) -> Tuple[List[Tuple[str, str, str, str, bool]], Dict[str, int]]:
    """-> ([(rel, text, kind, label, by_name)], skipped-by-reason). No parsing here."""
    import fnmatch
    import sys
    from collections import defaultdict
    from pathlib import Path
    tasks: List[Tuple[str, str, str, str, bool]] = []
    skipped: Dict[str, int] = defaultdict(int)
    path = Path(path)
    by_name = not path.is_file()
    if path.is_file():
        files, base = [path], path.parent
    else:
        files = sorted((p for p in path.rglob("*") if p.is_file()),
                       key=lambda p: p.relative_to(path).as_posix())
        base = path
    for p in files:
        rel = p.relative_to(base).as_posix()
        ext = p.suffix.lower()
        if any(x in p.relative_to(base).parts[:-1] for x in skip_dirs):
            skipped["excluded dir"] += 1
            continue
        if only and not any(fnmatch.fnmatchcase(rel, g) or g in rel for g in only):
            skipped["not selected (--only)"] += 1
            continue
        if ext in T.CODE_EXT:
            try:
                tasks.append((rel, p.read_text(encoding="utf-8", errors="ignore"), "file", "", by_name))
            except Exception as e:  # pragma: no cover
                print(f"[warn] {p}: {e}", file=sys.stderr)
        elif ext in T.HTML_EXT or ext in T.TEMPLATE_EXT:
            try:
                html = p.read_text(encoding="utf-8", errors="ignore")
            except Exception as e:  # pragma: no cover
                print(f"[warn] {p}: {e}", file=sys.stderr)
                continue
            inl = html_inline_script_texts(rel, html) if ext in T.HTML_EXT else []
            for label, body in inl:
                tasks.append((rel, body, "html-inline", label, by_name))
            tpl = template_binding_texts(rel, html)
            for label, body in tpl:
                tasks.append((rel, body, "file", label, by_name))
            if not inl and not tpl:
                skipped["html/template without analysable content"] += 1
        else:
            skipped[f"non-JS {ext or 'file'}"] += 1
    return tasks, dict(skipped)


# ===========================================================================
# File enumeration (deterministic)
# ===========================================================================
def collect_sources(path, skip_dirs, only) -> Tuple[List[Source], Dict[str, int]]:
    import fnmatch
    import sys
    from collections import defaultdict
    from pathlib import Path
    srcs: List[Source] = []
    skipped: Dict[str, int] = defaultdict(int)
    path = Path(path)
    by_name = not path.is_file()
    if path.is_file():
        files, base = [path], path.parent
    else:
        files = sorted((p for p in path.rglob("*") if p.is_file()),
                       key=lambda p: p.relative_to(path).as_posix())
        base = path
    for p in files:
        rel = p.relative_to(base).as_posix()
        ext = p.suffix.lower()
        if any(x in p.relative_to(base).parts[:-1] for x in skip_dirs):
            skipped["excluded dir"] += 1
            continue
        if only and not any(fnmatch.fnmatchcase(rel, g) or g in rel for g in only):
            skipped["not selected (--only)"] += 1
            continue
        if ext in T.CODE_EXT or ext in T.HTML_EXT:
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception as e:  # pragma: no cover
                print(f"[warn] {p}: {e}", file=sys.stderr)
                continue
            if ext in T.CODE_EXT:
                srcs.append(make_source(rel, text, by_name=by_name))
            else:
                inl = html_inline_scripts(rel, text, by_name)
                srcs += inl
                if not inl:
                    skipped["html without inline script"] += 1
        else:
            skipped[f"non-JS {ext or 'file'}"] += 1
    return srcs, dict(skipped)
