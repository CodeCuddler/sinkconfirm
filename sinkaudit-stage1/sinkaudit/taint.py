"""Flow-sensitive, inter-procedural taint engine over the tree-sitter AST.

Strategy (full write-up in DESIGN.md):

  * Scopes are the program and each function/method/arrow. A scope is analysed by abstract
    interpretation over its statements IN SOURCE ORDER, threading an environment
    env: cell -> TaintValue. A cell is a static dotted name ("a", "obj.prop", "this.v"),
    giving limited field sensitivity.

  * Control flow is structured: if/else analyses each branch on a copy of env and JOINS the
    results (union of taint; a guard survives only if present on BOTH branches). Loops run the
    body (unrolled twice) and join with the pre-state. So the engine is flow-sensitive -
    reassignment kills prior taint, and a guard on one path does not protect the merge.

  * Inter-procedural propagation is summary-based. Each function's parameters are seeded with
    synthetic "@param:i" marks; wherever a param mark reaches a sink we record param->sink,
    wherever it reaches the return value we record param->return. A bounded fixpoint converges
    these summaries. Then, at every call site, a REAL tainted argument passed to a param with a
    param->sink summary instantiates a finding at that sink with full call-site provenance, and
    a param->return summary makes the call result carry the argument's taint (wrapper/util
    functions propagate). Synthetic marks never appear in findings or the input inventory.

Nested functions capture a snapshot of the defining scope's env (closure-capture approximation).
Everything is processed in source order and all joins are order-free, so output is deterministic.
"""
from __future__ import annotations

import re as _re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from . import tables as T
from .model import (BOTTOM, FlowStep, Guard, Location, SinkDef, SinkObservation,
                    TaintMark, TaintValue, join, meet_guards)
from .parser import Source, Unit

MAX_SUMMARY_PASSES = 4
LOOP_UNROLL = 2
FUNC_TYPES = {"function_declaration", "function_expression", "arrow_function",
              "generator_function_declaration", "generator_function", "method_definition", "function"}
_IDENT_RE = _re.compile(r"^[A-Za-z_$][\w$]*$")


# ===========================================================================
# Static-name resolution
# ===========================================================================
def static_name(node, data: bytes) -> Optional[str]:
    if node is None:
        return None
    t = node.type
    if t in ("identifier", "property_identifier", "shorthand_property_identifier",
             "private_property_identifier"):
        return data[node.start_byte:node.end_byte].decode("utf-8", "replace")
    if t == "this":
        return "this"
    if t in ("parenthesized_expression", "non_null_expression"):
        inner = node.named_children[0] if node.named_children else None
        return static_name(inner, data)
    if t == "member_expression":
        obj = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        base = static_name(obj, data)
        if base is None or prop is None:
            return None
        return f"{base}.{data[prop.start_byte:prop.end_byte].decode('utf-8', 'replace')}"
    return None


def callee_name(node, data: bytes) -> Tuple[Optional[str], bool]:
    if node.type == "new_expression":
        ctor = node.child_by_field_name("constructor")
        return static_name(ctor, data), True
    fn = node.child_by_field_name("function")
    return static_name(fn, data) if fn is not None else None, False


# ===========================================================================
# Scope + summary model
# ===========================================================================
@dataclass
class Scope:
    node: object
    kind: str
    name: str
    sid: str
    params: List[str]
    unit: Unit
    parent: Optional["Scope"] = None

    @property
    def label(self) -> str:
        if self.kind == "program":
            return "global"
        return f"{self.kind} {self.name}" if self.name else self.kind


@dataclass
class Summary:
    # param index -> list of (sink, sink-location, guards-applied-inside, carrier-name)
    param_to_sink: Dict[int, List[Tuple[SinkDef, Location, Tuple[Guard, ...], str]]] = field(
        default_factory=lambda: defaultdict(list))
    param_to_return: Dict[int, Tuple[Guard, ...]] = field(default_factory=dict)

    def signature(self) -> tuple:
        ps = tuple(sorted((i, tuple((s.label, l.short(), tuple(g.name for g in gs)) for s, l, gs, _ in v))
                          for i, v in self.param_to_sink.items()))
        pr = tuple(sorted((i, tuple(g.name for g in gs)) for i, gs in self.param_to_return.items()))
        return (ps, pr)


PARAM_PREFIX = "@param:"


def _param_mark(idx: int, pname: str, scope: Scope) -> TaintMark:
    loc = Location("", 0, 0, "", scope.unit.origin, scope.label, "")
    return TaintMark(f"{PARAM_PREFIX}{idx}", "param", f"{scope.sid}#p{idx}", loc, pname)


def _real_marks(v: TaintValue):
    return [m for m in v.marks if not m.label.startswith(PARAM_PREFIX)]


def _param_indices(v: TaintValue):
    return sorted({int(m.label[len(PARAM_PREFIX):]) for m in v.marks if m.label.startswith(PARAM_PREFIX)})


def _param_marks(v: TaintValue):
    return [m for m in v.marks if m.label.startswith(PARAM_PREFIX)]


# ===========================================================================
# Per-scope analysis state (avoids reentrancy bugs with instance attrs)
# ===========================================================================
@dataclass
class ScopeState:
    rets: List[Tuple[TaintValue, object]] = field(default_factory=list)
    deferred: List[Tuple[Scope, Dict[str, TaintValue]]] = field(default_factory=list)


# ===========================================================================
# Engine
# ===========================================================================
class Engine:
    def __init__(self, source: Source):
        self.src = source
        self.data = source.data
        self.observations: List[SinkObservation] = []
        self.obs_chain: Dict[int, List[FlowStep]] = {}
        self.obs_root: Dict[int, Optional[TaintMark]] = {}
        self.obs_conf: Dict[int, str] = {}
        self.obs_opaque: Dict[int, bool] = {}
        self.obs_opaque_via: Dict[int, Tuple[str, ...]] = {}
        self.inputs: List[TaintMark] = []
        self._input_keys: Set[str] = set()
        self.funcs: Dict[str, List[Scope]] = defaultdict(list)
        self.summaries: Dict[str, Summary] = {}
        self.suppressed_href = 0
        self.detached: Set[str] = set()
        self._scope_counter = 0
        self._record = False
        self._changed = False
        # scope ids with no name at all (anonymous function/arrow literals passed straight
        # in as an argument - the overwhelmingly common callback idiom: .then(x => ...),
        # .subscribe(x => ...), .map(x => ...), setTimeout(() => ...), event handlers, ...).
        # self.funcs only indexes *named* scopes, so an anonymous scope's own parameters can
        # never be reached by the cname-based call-site lookup that resolves pending @param
        # marks - there is no name to look them up by. A pending mark that lives only in
        # such a scope is therefore not "awaiting resolution"; it is a dead end exactly like
        # an unrecognized member/call expression, and should be reported the same way.
        self._anon_scopes: Set[str] = set()
        # sid -> Scope for named functions that are public entry points (see _is_exported).
        # Their undischarged param->sink summaries become entry-point findings after the run.
        self._exported_scopes: Dict[str, Scope] = {}
        self._st: Optional["ScopeState"] = None   # state of the scope currently executing
        self._node_to_scope: Dict[int, Scope] = {}
        # webpack require-boundary model (filled by _prescan_webpack):
        #   module_exports[id] = {"default": factory-body-export-node-id, member: node-id, ...}
        #   unit_requires[(unit_name, varname)] = module id   (from `var v = require(ID)`)
        self.module_exports: Dict[str, Dict[str, int]] = {}
        self.unit_requires: Dict[Tuple[str, str], str] = {}
        self._prescan_detached()
        self._prescan_webpack()

    # ---- detached-element URL-parsing idiom suppression -------------------
    def _prescan_detached(self):
        created: Set[str] = set()
        attached: Set[str] = set()
        ATTACH = {"appendChild", "insertBefore", "replaceChild", "append", "prepend", "before",
                  "after", "replaceWith", "insertAdjacentElement", "click", "dispatchEvent", "submit"}

        def visit(n):
            if n.type in ("variable_declarator", "assignment_expression"):
                tgt = n.child_by_field_name("name") or n.child_by_field_name("left")
                val = n.child_by_field_name("value") or n.child_by_field_name("right")
                if val is not None and val.type == "call_expression":
                    cn, _ = callee_name(val, self.data)
                    if cn and cn.endswith("createElement"):
                        nm = static_name(tgt, self.data)
                        if nm:
                            created.add(nm)
            if n.type == "call_expression":
                cn, _ = callee_name(n, self.data)
                if cn and cn.split(".")[-1] in ATTACH:
                    fn = n.child_by_field_name("function")
                    if fn is not None and fn.type == "member_expression":
                        rn = static_name(fn.child_by_field_name("object"), self.data)
                        if rn:
                            attached.add(rn)
                    args = n.child_by_field_name("arguments")
                    if args:
                        for a in args.named_children:
                            an = static_name(a, self.data)
                            if an:
                                attached.add(an)
            for c in n.children:
                visit(c)

        visit(self.src.tree.root_node)
        self.detached = created - attached

    # ---- webpack require-boundary modeling --------------------------------
    def _prescan_webpack(self):
        """For each webpack module factory `function(module, exports, require){...}`:
           - learn which name is `exports` (param 1) / `module` (param 0) / `require` (param 2);
           - record what the module assigns to its exports (default export + named members);
           - record `var v = require(ID)` so a later call v(x) / v.m(x) resolves to module ID.
           This is what lets taint cross an `n(id)` webpack import boundary."""
        units = [u for u in (self.src.units or []) if u.kind == "webpack-module"]
        if not units:
            return
        by_start = {u.start: u for u in units}

        def find_factories(n):
            if n.type in FUNC_TYPES and n.start_byte in by_start:
                yield by_start[n.start_byte], n
            for c in n.children:
                yield from find_factories(c)

        for unit, fnode in find_factories(self.src.tree.root_node):
            params = _param_names(fnode, self.data)
            mod_p = params[0] if len(params) > 0 else None
            exp_p = params[1] if len(params) > 1 else None
            req_p = params[2] if len(params) > 2 else None
            exports = self.module_exports.setdefault(unit.name, {})

            def scan(b):
                for n in _iter(b):
                    if n.type in ("assignment_expression",):
                        left = n.child_by_field_name("left")
                        right = n.child_by_field_name("right")
                        if right is None or right.type not in FUNC_TYPES:
                            continue
                        ln = static_name(left, self.data)
                        if ln is None:
                            continue
                        # default export: exports =, module.exports =, exports.default =
                        if ln in (exp_p, f"{mod_p}.exports", f"{exp_p}.exports", f"{exp_p}.default"):
                            exports["default"] = right.id
                        elif exp_p and ln.startswith(exp_p + "."):
                            exports[ln.split(".", 1)[1]] = right.id
                        elif mod_p and ln.startswith(f"{mod_p}.exports."):
                            exports[ln.split(".", 2)[2]] = right.id
                    elif n.type == "variable_declarator":
                        name = n.child_by_field_name("name")
                        val = n.child_by_field_name("value")
                        rid = self._require_id(val, req_p)
                        if rid and name is not None and name.type == "identifier":
                            vn = self.data[name.start_byte:name.end_byte].decode("utf-8", "replace")
                            self.unit_requires[(unit.name, vn)] = rid
                    elif n.type == "assignment_expression":
                        pass

            body = fnode.child_by_field_name("body")
            if body is not None:
                scan(body)

    def _require_id(self, val, req_p) -> Optional[str]:
        """If `val` is require(<literal id>) with the module's require param, return 'm<id>'."""
        if val is None or val.type != "call_expression" or not req_p:
            return None
        fn = val.child_by_field_name("function")
        if fn is None or fn.type != "identifier":
            return None
        if self.data[fn.start_byte:fn.end_byte].decode("utf-8", "replace") != req_p:
            return None
        args = val.child_by_field_name("arguments")
        if not args or not args.named_children:
            return None
        a0 = args.named_children[0]
        if a0.type in ("number", "string"):
            return "m" + self.data[a0.start_byte:a0.end_byte].decode("utf-8", "replace").strip('"\'')
        return None

    # ---- table matching ---------------------------------------------------
    def _src_member(self, name, unit):
        for rx, sd in T.SOURCE_MEMBERS:
            if rx.search(name):
                return None if sd.label in unit.suppress else sd
        return None

    def _src_call(self, cname, recv):
        for rx, sd in T.SOURCE_CALLS:
            if rx.search(cname):
                if sd.label == "URLSearchParams get" and not (recv and _paramsish(recv)):
                    continue
                return sd
        return None

    def _guard(self, cname):
        for rx, g in T.GUARD_CALLS:
            if rx.search(cname):
                return g
        return None

    def _validator(self, cname):
        for rx, label, strength in T.VALIDATOR_CALLS:
            if rx.search(cname):
                return label, strength
        return None

    def _call_sink(self, cname, is_new):
        probe = ("new " + cname) if (is_new and cname) else cname
        for rx, sd in T.CALL_SINKS:
            if (cname and rx.search(cname)) or (is_new and probe and rx.search(probe)):
                if sd.requires_jquery and not self.src.has_jquery:
                    continue
                return sd
        return None

    def _record_input(self, sd, node, unit, scope) -> TaintMark:
        loc = self.src.mk_location(node.start_byte, unit, scope.label)
        key = loc.short()
        text = self.data[node.start_byte:node.end_byte].decode("utf-8", "replace")[:80]
        mark = TaintMark(sd.label, sd.kind, key, loc, text)
        if self._record and key not in self._input_keys:
            self._input_keys.add(key)
            self.inputs.append(mark)
        return mark

    # ======================================================================
    # Expression evaluation
    # ======================================================================
    def eval_expr(self, node, env, scope, unit) -> TaintValue:
        if node is None:
            return BOTTOM
        # Resolve the owning unit by byte offset: webpack modules are nested inside a single
        # runtime-level push(), so a threaded top-level unit would misattribute them.
        unit = self.src.unit_at(node.start_byte)
        t = node.type

        if t == "identifier":
            nm = self.data[node.start_byte:node.end_byte].decode("utf-8", "replace")
            sd = T.SOURCE_IDENTS.get(nm)
            if sd and sd.label not in unit.suppress:
                return TaintValue(frozenset({self._record_input(sd, node, unit, scope)}))
            return env.get(nm, BOTTOM)

        if t in ("string", "number", "true", "false", "null", "undefined", "regex",
                 "private_property_identifier", "super"):
            return BOTTOM

        if t == "member_expression":
            nm = static_name(node, self.data)
            if nm:
                sd = self._src_member(nm, unit)
                if sd:
                    return TaintValue(frozenset({self._record_input(sd, node, unit, scope)}))
                if nm in env:
                    return env[nm]
                prop = node.child_by_field_name("property")
                pn = self.data[prop.start_byte:prop.end_byte].decode("utf-8", "replace") if prop else ""
                if pn in ("length", "size", "byteLength"):
                    return BOTTOM
                return self.eval_expr(node.child_by_field_name("object"), env, scope, unit)
            return self.eval_expr(node.child_by_field_name("object"), env, scope, unit)

        if t == "subscript_expression":
            obj = node.child_by_field_name("object")
            idx = node.child_by_field_name("index")
            # A string-literal subscript is semantically identical to a dotted access:
            # location['hash'] === location.hash. Reconstruct the dotted path so the source
            # catalog (and the env's path-keyed cells) see it the same way, instead of
            # silently laundering the source through bracket notation.
            key = _string_lit(idx, self.data) if idx is not None else None
            if key is not None and _IDENT_RE.match(key):
                base_name = static_name(obj, self.data)
                if base_name:
                    dotted = f"{base_name}.{key}"
                    sd = self._src_member(dotted, unit)
                    if sd:
                        return TaintValue(frozenset({self._record_input(sd, node, unit, scope)}))
                    if dotted in env:
                        return env[dotted]
            base = self.eval_expr(obj, env, scope, unit)
            if idx is not None:
                self.eval_expr(idx, env, scope, unit)
            return base

        if t == "template_string":
            v = BOTTOM
            for c in node.named_children:
                if c.type == "template_substitution":
                    inner = c.named_children[0] if c.named_children else None
                    v = join(v, self.eval_expr(inner, env, scope, unit))
            return v

        if t == "binary_expression":
            return join(self.eval_expr(node.child_by_field_name("left"), env, scope, unit),
                        self.eval_expr(node.child_by_field_name("right"), env, scope, unit))

        if t == "ternary_expression":
            self.eval_expr(node.child_by_field_name("condition"), env, scope, unit)
            return join(self.eval_expr(node.child_by_field_name("consequence"), env, scope, unit),
                        self.eval_expr(node.child_by_field_name("alternative"), env, scope, unit))

        if t in ("parenthesized_expression", "non_null_expression", "as_expression",
                 "satisfies_expression", "type_assertion"):
            inner = node.named_children[0] if node.named_children else None
            return self.eval_expr(inner, env, scope, unit)

        if t == "sequence_expression":
            v = BOTTOM
            for c in node.named_children:
                v = self.eval_expr(c, env, scope, unit)
            return v

        if t in ("unary_expression", "await_expression", "yield_expression", "spread_element"):
            inner = node.named_children[-1] if node.named_children else None
            return self.eval_expr(inner, env, scope, unit)

        if t == "object":
            v = BOTTOM
            for p in node.named_children:
                if p.type == "pair":
                    key = p.child_by_field_name("key")
                    kname = self.data[key.start_byte:key.end_byte].decode("utf-8", "replace").strip('"\'') if key else ""
                    val = p.child_by_field_name("value")
                    if kname == "dangerouslySetInnerHTML" and "dangerouslySetInnerHTML" in T.SPECIAL_SINKS:
                        self._observe(p, T.SPECIAL_SINKS["dangerouslySetInnerHTML"],
                                      self.eval_expr(val, env, scope, unit), scope, unit, carrier=val, conf="high")
                    else:
                        v = join(v, self.eval_expr(val, env, scope, unit))
                elif p.type == "shorthand_property_identifier":
                    v = join(v, env.get(self.data[p.start_byte:p.end_byte].decode("utf-8", "replace"), BOTTOM))
                elif p.type == "spread_element":
                    v = join(v, self.eval_expr(p.named_children[0] if p.named_children else None, env, scope, unit))
            return v

        if t == "array":
            v = BOTTOM
            for c in node.named_children:
                v = join(v, self.eval_expr(c, env, scope, unit))
            return v

        if t in ("call_expression", "new_expression"):
            return self._eval_call(node, env, scope, unit)

        if t == "jsx_expression":
            v = BOTTOM
            for c in node.named_children:
                v = join(v, self.eval_expr(c, env, scope, unit))
            return v

        if t in FUNC_TYPES:
            # a function value in expression position (callback arg, object value, ...):
            # defer its body for analysis with the current env captured (closure).
            if self._st is not None:
                self._defer(node, None, scope, unit, env, self._st)
            return BOTTOM

        if t.startswith("jsx"):
            self._eval_jsx(node, env, scope, unit)
            return BOTTOM

        v = BOTTOM
        for c in node.named_children:
            v = join(v, self.eval_expr(c, env, scope, unit))
        return v

    def _eval_call(self, node, env, scope, unit) -> TaintValue:
        cname, is_new = callee_name(node, self.data)
        args_node = node.child_by_field_name("arguments")
        arg_nodes = list(args_node.named_children) if args_node else []
        recv = None
        recv_val = BOTTOM
        fn = node.child_by_field_name("function") if not is_new else node.child_by_field_name("constructor")
        if fn is not None and fn.type == "member_expression":
            obj = fn.child_by_field_name("object")
            recv = static_name(obj, self.data)
            # evaluate the receiver so sources in it are recorded (e.g. location.hash.slice(1))
            # and its taint can pass through unknown string/array methods.
            recv_val = self.eval_expr(obj, env, scope, unit)
            if cname is None:
                prop = fn.child_by_field_name("property")
                if prop is not None:
                    cname = "." + self.data[prop.start_byte:prop.end_byte].decode("utf-8", "replace")

        if cname:
            sd = self._src_call(cname, recv)
            if sd:
                for a in arg_nodes:
                    self.eval_expr(a, env, scope, unit)
                return TaintValue(frozenset({self._record_input(sd, node, unit, scope)}))

            g = self._guard(cname)
            if g is not None:
                inner = self.eval_expr(arg_nodes[0], env, scope, unit) if arg_nodes else BOTTOM
                for a in arg_nodes[1:]:
                    self.eval_expr(a, env, scope, unit)
                return inner.add_guard(g)

            v = self._validator(cname)
            if v and arg_nodes:
                self.eval_expr(arg_nodes[0], env, scope, unit)
                nm = static_name(arg_nodes[0], self.data)
                if nm and env.get(nm, BOTTOM).tainted:
                    env[nm] = env[nm].add_guard(Guard(v[0], "validator", frozenset({"*"}), v[1]))
                for a in arg_nodes[1:]:
                    self.eval_expr(a, env, scope, unit)
                return BOTTOM

        arg_vals: List[TaintValue] = []
        for a in arg_nodes:
            arg_vals.append(self.eval_expr(a, env, scope, unit))

        if cname:
            sink = self._call_sink(cname, is_new)
            if sink is not None:
                self._observe_call_sink(node, cname, sink, arg_nodes, arg_vals, env, scope, unit)
            self._special_call_sinks(cname, node, arg_nodes, arg_vals, env, scope, unit)

        # inter-procedural: param->sink instantiation + param->return taint
        ret = None
        summaries = []
        if cname:
            for target in dict.fromkeys([cname, cname.split(".")[-1]]):
                defs = self.funcs.get(target)
                if defs:
                    summ = self._def_summary(defs, scope)
                    if summ is not None:
                        summaries.append(summ)
                        break
        wsumm = self._webpack_summary(fn, is_new, node)
        if wsumm is not None:
            summaries.append(wsumm)
        for summ in summaries:
            for idx, av in enumerate(arg_vals):
                if not av.tainted:
                    # not tainted by any *known* source - but if this parameter feeds a
                    # sink (per the callee's summary) and the argument expression here is
                    # not a provable constant either, that is a local call site passing an
                    # unresolved value straight into a sink: worth a no-known-input finding
                    # at the sink, the same way an unresolved local assignment is. (A value
                    # still carrying only synthetic @param marks of its own is left alone -
                    # that chain keeps propagating through the fixpoint instead.)
                    if (idx < len(arg_nodes) and self._unresolvable(av)
                            and idx in summ.param_to_sink and not _is_const_expr(arg_nodes[idx], self.data)):
                        for sink, sloc, inside_guards, carrier in summ.param_to_sink[idx]:
                            self._emit_interproc(av, sink, sloc, inside_guards, cname or "fn", node, scope, unit,
                                                 dynamic=True)
                    continue
                if idx in summ.param_to_sink:
                    for sink, sloc, inside_guards, carrier in summ.param_to_sink[idx]:
                        # real taint reaching a summarised sink -> a finding here
                        self._emit_interproc(av, sink, sloc, inside_guards, cname or "fn", node, scope, unit)
                        # synthetic param taint -> compose the sink into THIS scope's summary
                        # so multi-level chains (outer->inner->sink) converge via the fixpoint
                        for pi in _param_indices(av):
                            self._add_param_sink(scope, pi, sink, sloc,
                                                 tuple(dict.fromkeys(list(inside_guards) + list(av.guards))), carrier)
                if idx in summ.param_to_return:
                    contrib = meet_guards(av, summ.param_to_return[idx])
                    ret = contrib if ret is None else join(ret, contrib)
        if ret is not None and ret.tainted:
            return ret
        # No summary for this callee: we are at the boundary of a function body we cannot see
        # (an import, a global, a library). The old behaviour returned BOTTOM for a free call
        # f(x) - silently dropping the taint of x and, worse, treating EVERY unknown function
        # as a perfect sanitizer that also erases provenance. That contradicts the lattice's
        # own documented invariant ("never silently drop taint"). Instead:
        #   - receiver-derived taint (recv.m(), e.g. tainted.replace()/.slice()) is a concrete
        #     string/array derivation that does NOT sanitize for HTML -> keep it as-is (loud);
        #   - argument-derived taint through an unknown body (f(x), obj.m(x)) is OPAQUE: the
        #     function might sanitize or might not, so carry the marks but flag the value so
        #     the sink tiers it as "known input via unverified transform", not as a proven P1.
        result = BOTTOM
        if fn is not None and fn.type == "member_expression" and recv_val.tainted:
            result = recv_val
        arg_taint = BOTTOM
        for av in arg_vals:
            reals = _real_marks(av)
            if reals:
                arg_taint = join(arg_taint, TaintValue(frozenset(reals), av.guards))
        if arg_taint.tainted:
            via = (cname or "").split(".")[-1] if cname else "(anonymous call)"
            result = join(result, arg_taint).as_opaque(via)
        return result if result.tainted else BOTTOM

    def _webpack_summary(self, fn, is_new, node) -> Optional[Summary]:
        """Resolve r(x) / r.m(x) where r = require(ID) to module ID's export summary."""
        if fn is None or is_new or not self.unit_requires:
            return None
        unit = self.src.unit_at(node.start_byte)
        var = member = None
        if fn.type == "identifier":
            var = self.data[fn.start_byte:fn.end_byte].decode("utf-8", "replace")
            member = "default"
        elif fn.type == "member_expression":
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            if obj is not None and obj.type == "identifier" and prop is not None:
                var = self.data[obj.start_byte:obj.end_byte].decode("utf-8", "replace")
                member = self.data[prop.start_byte:prop.end_byte].decode("utf-8", "replace")
        if var is None:
            return None
        mod_id = self.unit_requires.get((unit.name, var))
        if mod_id is None:
            return None
        exp_node = self.module_exports.get(mod_id, {}).get(member)
        if exp_node is None:
            return None
        sc = self._node_to_scope.get(exp_node)
        return self.summaries.get(sc.sid) if sc else None

    def _add_param_sink(self, scope, pidx, sink, sloc, guards, carrier):
        summ = self.summaries.setdefault(scope.sid, Summary())
        keysig = (sink.label, sloc.short(), tuple(g.name for g in guards))
        existing = summ.param_to_sink[pidx]
        if keysig not in {(s.label, l.short(), tuple(g.name for g in gs)) for s, l, gs, _ in existing}:
            existing.append((sink, sloc, guards, carrier))
            self._changed = True

    def _def_summary(self, defs, caller) -> Optional[Summary]:
        if len(defs) == 1:
            return self.summaries.get(defs[0].sid)
        chain = set()
        s = caller
        while s:
            chain.add(s.sid)
            s = s.parent
        vis = [d for d in defs if d.parent and d.parent.sid in chain]
        return self.summaries.get(vis[0].sid) if len(vis) == 1 else None

    # ---- sink observation helpers ----------------------------------------
    def _dangerous_args(self, sink, cname, arg_nodes, arg_vals):
        last = cname.split(".")[-1]
        if last == "insertAdjacentHTML":
            return [1] if len(arg_vals) > 1 else [0]
        if last in ("setTimeout", "setInterval"):
            return [] if (arg_nodes and arg_nodes[0].type in FUNC_TYPES) else [0]
        if last in ("assign", "replace", "open") or sink.family == "url":
            return [0] if arg_vals else []
        if last == "write" or last == "writeln":
            return list(range(len(arg_vals)))
        return list(range(len(arg_vals)))

    def _sql_shape_ok(self, cname, arg_nodes) -> bool:
        """`.query`/`.execute` is a real SQL/command sink only when it is actually being
        used as one. The Angular testing API `DebugElement.query(predicate)` collides on
        the method name but is structurally distinct: its argument is a *predicate*, never a
        query string - either `By.css(...)`/`By.directive(...)`/`By.all` or a callback. We
        read that structural fact off the AST (not off receiver names, which would be a
        brittle denylist) and decline the SQL reading when the argument is a predicate. A
        tainted string flowing into a genuine `db.query(x)` is unaffected."""
        if not arg_nodes:
            return True
        a0 = arg_nodes[0]
        if a0.type in FUNC_TYPES:               # query(el => ...) predicate callback
            return False
        if a0.type == "call_expression":
            cn, _ = callee_name(a0, self.data)
            if cn and (cn == "By" or cn.startswith("By.") or cn.endswith(".By") or ".By." in cn):
                return False                    # query(By.css('...')) Angular DebugElement
        return True

    def _observe_call_sink(self, node, cname, sink, arg_nodes, arg_vals, env, scope, unit):
        if sink.family in ("sql", "cmd") and not self._sql_shape_ok(cname, arg_nodes):
            return
        v = BOTTOM
        carrier = None
        dangerous = self._dangerous_args(sink, cname, arg_nodes, arg_vals)
        for i in dangerous:
            if i < len(arg_vals):
                v = join(v, arg_vals[i])
                if arg_vals[i].tainted and carrier is None:
                    carrier = arg_nodes[i]
        dyn_nodes = [arg_nodes[i] for i in dangerous if i < len(arg_nodes)]
        if carrier is None and dyn_nodes:
            carrier = dyn_nodes[0]
        dynamic = any(not _is_const_expr(n, self.data) for n in dyn_nodes) if dyn_nodes else False
        self._observe(node, sink, v, scope, unit, carrier=carrier, conf=self._confidence(sink),
                      dynamic=dynamic)

    def _special_call_sinks(self, cname, node, arg_nodes, arg_vals, env, scope, unit):
        if cname.split(".")[-1] == "setAttribute" and len(arg_nodes) >= 2:
            attr = _string_lit(arg_nodes[0], self.data)
            if attr and (attr.lower().startswith("on") or attr.lower() in
                         ("href", "src", "srcdoc", "formaction", "xlink:href", "action")):
                on = attr.lower().startswith("on")
                sd = SinkDef(f"setAttribute({attr})", frozenset({"js"} if on else {"url"}),
                             "high" if on else "medium", family="html" if on else "url")
                self._observe(node, sd, arg_vals[1], scope, unit, carrier=arg_nodes[1], conf="high",
                              dynamic=not _is_const_expr(arg_nodes[1], self.data))

    def _unresolvable(self, value: TaintValue) -> bool:
        """True if every pending @param mark on `value` belongs to a scope that can never
        be resolved by the name-based call-site lookup (an anonymous callback) - i.e. there
        is no live chance a later fixpoint pass turns this into a real/guarded finding."""
        pms = _param_marks(value)
        if not pms:
            return True
        return all(m.key.split("#p")[0] in self._anon_scopes for m in pms)

    def _confidence(self, sink):
        if sink.requires_jquery:
            return "high" if self.src.has_jquery else "low"
        if sink.label.startswith("chainable insertion"):
            return "high" if self.src.has_jquery else "low"
        if sink.label == "SQL query":
            return "medium"
        return "high"

    def _eval_jsx(self, node, env, scope, unit):
        if node.type == "jsx_attribute":
            nm_node = node.named_children[0] if node.named_children else None
            aname = self.data[nm_node.start_byte:nm_node.end_byte].decode("utf-8", "replace") if nm_node else ""
            if aname in ("dangerouslySetInnerHTML", "v-html") and aname in T.SPECIAL_SINKS:
                expr = node.named_children[1] if len(node.named_children) > 1 else None
                v = self.eval_expr(expr, env, scope, unit) if expr is not None else BOTTOM
                self._observe(node, T.SPECIAL_SINKS[aname], v, scope, unit, carrier=expr, conf="high",
                              dynamic=expr is not None and not _is_const_expr(expr, self.data))
                return
        for c in node.named_children:
            if c.type == "jsx_attribute":
                self._eval_jsx(c, env, scope, unit)
            else:
                self.eval_expr(c, env, scope, unit)

    # ---- the single observation entry point ------------------------------
    def _observe(self, node, sink, value, scope, unit, receiver="", carrier=None, conf="high",
                 dynamic=True):
        """Record a sink reached by `value`. Splits real vs synthetic-param taint:
           - param marks feed the enclosing scope's param->sink summary (every pass);
           - real marks (recording pass) become a finding right here (intra-procedural);
           - with no real marks at all, a finding is STILL recorded when `dynamic` says the
             carrier is not a provable compile-time constant: the sink's own value could not
             be resolved to a known source, but that is unresolved provenance, not proof of
             safety, and the documented no-known-input tiers exist for exactly this case. A
             provable literal carrier (dynamic=False) is the one case genuinely safe to drop."""
        unit = self.src.unit_at(node.start_byte)
        loc = self.src.mk_location(node.start_byte, unit, scope.label)
        # summary contribution (always, so the fixpoint can converge)
        pidx = _param_indices(value)
        if pidx:
            summ = self.summaries.setdefault(scope.sid, Summary())
            carrier_name = static_name(carrier, self.data) if carrier is not None else ""
            for i in pidx:
                entry = (sink, loc, value.guards, carrier_name or "")
                existing = summ.param_to_sink[i]
                keysig = (sink.label, loc.short(), tuple(g.name for g in value.guards))
                if keysig not in {(s.label, l.short(), tuple(g.name for g in gs)) for s, l, gs, _ in existing}:
                    existing.append(entry)
                    self._changed = True
        reals = _real_marks(value)
        # A value that still carries pending @param marks is not a dead end *if* some call
        # site could still resolve them: it is a function parameter whose real provenance
        # (and guards) depend on its call sites, and _emit_interproc will record the
        # correctly-resolved finding once the fixpoint reaches them (or correctly record
        # nothing, if every call site is itself a dead end). Reporting it here too, before
        # that resolution, would both duplicate and pre-empt that finding with a worse
        # (unguarded, no-input) verdict. But when every one of those pending marks can only
        # ever belong to an anonymous callback - no name exists to look up a caller by, so
        # no fixpoint pass will ever visit it - deferring forever means never reporting at
        # all, which silently drops exactly the ordinary `.then(x => sink(x))` idiom.
        if self._record and (reals or (dynamic and self._unresolvable(value))):
            self._finding(node, sink, value, loc, receiver, carrier, conf, extra_chain=[])

    def _finding(self, node, sink, value, loc, receiver, carrier, conf, extra_chain):
        reals = _real_marks(value)
        realval = TaintValue(frozenset(reals), value.guards, value.opaque)
        obs = SinkObservation(sink, realval, loc, receiver,
                              self.data[node.start_byte:node.end_byte].decode("utf-8", "replace")[:120])
        oid = len(self.observations)
        self.observations.append(obs)
        self.obs_opaque[oid] = bool(reals) and value.opaque
        self.obs_opaque_via[oid] = value.opaque_via if (bool(reals) and value.opaque) else ()
        cname = static_name(carrier, self.data) if carrier is not None else None
        if reals:
            root = sorted(reals, key=lambda m: m.key)[0]
            chain = [FlowStep(root.text, root.loc.short(), "input")]
            if value.opaque:
                chain.append(FlowStep("(unverified transform)", None, "opaque"))
            if cname and cname != root.text:
                chain.append(FlowStep(cname, None, "assign", tuple(g.name for g in value.guards)))
        else:
            # unresolved provenance: no known source, but the carrier is not a provable
            # constant either - record what reached the sink so a human can trace it back.
            root = None
            chain = [FlowStep(cname or "(unresolved)", None, "assign",
                               tuple(g.name for g in value.guards))]
        chain += extra_chain
        chain.append(FlowStep(sink.label, loc.short(), "sink", tuple(g.name for g in value.guards)))
        self.obs_chain[oid] = chain
        self.obs_root[oid] = root
        self.obs_conf[oid] = conf

    def _emit_interproc(self, argval, sink, sloc, inside_guards, callee, call_node, scope, unit,
                        dynamic=False):
        if not self._record:
            return
        reals = _real_marks(argval)
        if not reals and not dynamic:
            return
        guards = tuple(dict.fromkeys(list(argval.guards) + list(inside_guards)))
        realval = TaintValue(frozenset(reals), guards)
        obs = SinkObservation(sink, realval, sloc, "",
                              self.data[call_node.start_byte:call_node.end_byte].decode("utf-8", "replace")[:120])
        oid = len(self.observations)
        self.observations.append(obs)
        call_loc = self.src.mk_location(call_node.start_byte, unit, scope.label)
        if reals:
            root = sorted(reals, key=lambda m: m.key)[0]
            lead = FlowStep(root.text, root.loc.short(), "input")
        else:
            root = None
            lead = FlowStep("(unresolved)", None, "assign")
        chain = [lead,
                 FlowStep(f"{callee}(…)", call_loc.short(), "call", tuple(g.name for g in argval.guards)),
                 FlowStep(sink.label, sloc.short(), "sink", tuple(g.name for g in guards))]
        self.obs_chain[oid] = chain
        self.obs_root[oid] = root
        self.obs_conf[oid] = "medium"   # inter-procedural: one step less certain than a direct flow
        self.obs_opaque[oid] = bool(reals) and argval.opaque
        self.obs_opaque_via[oid] = argval.opaque_via if (bool(reals) and argval.opaque) else ()

    # ======================================================================
    # Statement interpretation
    # ======================================================================
    def _assign_cell(self, env, name, value):
        env[name] = value
        pref = name + "."
        for k in [k for k in env if k.startswith(pref)]:
            del env[k]

    def exec_block(self, node, env, scope, unit, st: ScopeState):
        for c in node.named_children:
            self.exec_stmt(c, env, scope, unit, st)

    def exec_stmt(self, node, env, scope, unit, st: ScopeState):
        unit = self.src.unit_at(node.start_byte)
        if unit.origin == "css-data":
            return
        t = node.type

        if t in ("lexical_declaration", "variable_declaration"):
            for d in node.named_children:
                if d.type != "variable_declarator":
                    continue
                name_node = d.child_by_field_name("name")
                val_node = d.child_by_field_name("value")
                if val_node is not None and val_node.type in FUNC_TYPES:
                    self._defer(val_node, name_node, scope, unit, env, st)
                    self._bind_pattern(name_node, BOTTOM, env, scope, unit)
                    continue
                v = self.eval_expr(val_node, env, scope, unit) if val_node is not None else BOTTOM
                self._bind_pattern(name_node, v, env, scope, unit, rhs_node=val_node)
            return

        if t == "expression_statement":
            inner = node.named_children[0] if node.named_children else None
            if inner is not None:
                self._exec_expr_stmt(inner, env, scope, unit, st)
            return

        if t == "if_statement":
            self.eval_expr(node.child_by_field_name("condition"), env, scope, unit)
            cons = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            e1 = dict(env)
            if cons is not None:
                self._exec_child(cons, e1, scope, unit, st)
            e2 = dict(env)
            if alt is not None:
                self._exec_child(alt, e2, scope, unit, st)
            self._merge(env, e1, e2)
            return

        if t in ("for_statement", "for_in_statement", "while_statement", "do_statement"):
            for f in ("initializer", "condition", "increment", "left", "right", "value"):
                c = node.child_by_field_name(f)
                if c is not None:
                    if c.type in ("lexical_declaration", "variable_declaration"):
                        self.exec_stmt(c, env, scope, unit, st)
                    else:
                        self.eval_expr(c, env, scope, unit)
            body = node.child_by_field_name("body")
            if body is not None:
                e1 = dict(env)
                for _ in range(LOOP_UNROLL):
                    self._exec_child(body, e1, scope, unit, st)
                self._merge(env, dict(env), e1)
            return

        if t == "try_statement":
            body = node.child_by_field_name("body")
            e1 = dict(env)
            if body is not None:
                self._exec_child(body, e1, scope, unit, st)
            handler = node.child_by_field_name("handler")
            e2 = dict(env)
            if handler is not None:
                self._exec_child(handler, e2, scope, unit, st)
            self._merge(env, e1, e2)
            fin = node.child_by_field_name("finalizer")
            if fin is not None:
                self._exec_child(fin, env, scope, unit, st)
            return

        if t == "switch_statement":
            self.eval_expr(node.child_by_field_name("value"), env, scope, unit)
            body = node.child_by_field_name("body")
            merged = dict(env)
            if body is not None:
                for case in body.named_children:
                    ec = dict(env)
                    self._exec_child(case, ec, scope, unit, st)
                    for k, v in ec.items():
                        merged[k] = join(merged.get(k, BOTTOM), v)
            env.clear(); env.update(merged)
            return

        if t == "return_statement":
            inner = node.named_children[0] if node.named_children else None
            v = self.eval_expr(inner, env, scope, unit) if inner is not None else BOTTOM
            if v.tainted:
                st.rets.append((v, inner))
            return

        if t in FUNC_TYPES:
            self._defer(node, node.child_by_field_name("name"), scope, unit, env, st)
            return

        if t in ("class_declaration", "class"):
            self._exec_class(node, env, scope, unit, st)
            return

        if t in ("export_statement", "labeled_statement"):
            for c in node.named_children:
                if _is_statementish(c.type):
                    self.exec_stmt(c, env, scope, unit, st)
                elif c.type in FUNC_TYPES:
                    self._defer(c, c.child_by_field_name("name"), scope, unit, env, st)
                else:
                    self.eval_expr(c, env, scope, unit)
            return

        if t in ("statement_block", "else_clause", "switch_case", "switch_default",
                 "catch_clause", "finally_clause"):
            self._exec_child(node, env, scope, unit, st)
            return

        for c in node.named_children:
            if c.type in FUNC_TYPES:
                self._defer(c, c.child_by_field_name("name"), scope, unit, env, st)
            elif _is_statementish(c.type):
                self.exec_stmt(c, env, scope, unit, st)
            else:
                self.eval_expr(c, env, scope, unit)

    def _exec_child(self, node, env, scope, unit, st):
        """Execute a child that may be a block, a clause-wrapper, or a bare statement."""
        t = node.type
        if t in ("statement_block", "else_clause", "switch_case", "switch_default",
                 "catch_clause", "finally_clause", "class_body"):
            for c in node.named_children:
                self.exec_stmt(c, env, scope, unit, st)
        else:
            self.exec_stmt(node, env, scope, unit, st)

    def _exec_expr_stmt(self, inner, env, scope, unit, st):
        t = inner.type
        if t == "assignment_expression":
            self._do_assignment(inner.child_by_field_name("left"), inner.child_by_field_name("right"),
                                env, scope, unit, st, augmented=False)
        elif t == "augmented_assignment_expression":
            self._do_assignment(inner.child_by_field_name("left"), inner.child_by_field_name("right"),
                                env, scope, unit, st, augmented=True)
        else:
            self.eval_expr(inner, env, scope, unit)

    def _do_assignment(self, left, right, env, scope, unit, st, augmented):
        if right is not None and right.type in FUNC_TYPES:
            self._defer(right, left, scope, unit, env, st)
            nm = static_name(left, self.data)
            if nm:
                self._assign_cell(env, nm, BOTTOM)
            return
        rhs = self.eval_expr(right, env, scope, unit)
        if left is not None and left.type == "member_expression":
            prop = left.child_by_field_name("property")
            pn = self.data[prop.start_byte:prop.end_byte].decode("utf-8", "replace") if prop else ""
            sink = T.ASSIGN_SINKS.get(pn)
            if sink is not None:
                recv = static_name(left.child_by_field_name("object"), self.data) or ""
                if pn in ("src", "href", "action", "formAction") and recv in self.detached:
                    self.suppressed_href += 1
                else:
                    self._observe(left, sink, rhs, scope, unit, receiver=recv, carrier=right, conf="high",
                                  dynamic=not _is_const_expr(right, self.data))
                return
        name = static_name(left, self.data)
        if name:
            if augmented:
                rhs = join(env.get(name, BOTTOM), rhs)
            self._assign_cell(env, name, rhs)
            if not augmented and right is not None and right.type == "object":
                self._store_object_fields(env, name, right, scope, unit)
        else:
            self.eval_expr(left, env, scope, unit)

    def _store_object_fields(self, env, name, obj_node, scope, unit):
        """`const o = {a: taint, b: 'safe'}` currently collapses to one scalar under `o`, so a
        later read of the SAFE field `o.b` inherits the whole-object taint - a false positive.
        Extend the path-keyed field tracking the engine already applies to explicit `o.b = x`
        writes: record env['o.a'], env['o.b'] per static field. Whole-object reads/spreads still
        use env['o'] (the join), so this only ADDS precision for the common safe-sibling read.
        Field-insensitivity through aliases/containers remains (that needs an object model)."""
        for p in obj_node.named_children:
            if p.type != "pair":
                continue
            k = p.child_by_field_name("key")
            v = p.child_by_field_name("value")
            if k is None or v is None:
                continue
            kt = k.type
            if kt in ("property_identifier", "identifier"):
                key = self.data[k.start_byte:k.end_byte].decode("utf-8", "replace")
            elif kt in ("string",):
                key = _string_lit(k, self.data)
            else:
                continue  # computed key -> cannot path-track; whole-object taint still applies
            if key and _IDENT_RE.match(key):
                self._assign_cell(env, f"{name}.{key}", self.eval_expr(v, env, scope, unit))

    def _bind_pattern(self, name_node, value, env, scope=None, unit=None, rhs_node=None):
        if name_node is None:
            return
        if name_node.type == "identifier":
            nm = self.data[name_node.start_byte:name_node.end_byte].decode("utf-8", "replace")
            self._assign_cell(env, nm, value)
            if rhs_node is not None and rhs_node.type == "object":
                self._store_object_fields(env, nm, rhs_node, scope, unit)
        elif name_node.type == "object_pattern":
            # Destructuring is a per-FIELD read: const {q} = route.queryParams is exactly
            # route.queryParams.q. Resolve each field against the source catalog (and the
            # path-keyed env) using the RHS's static name, so a destructured known source is
            # not laundered into the collapsed whole-object value. Fall back to `value` (the
            # whole-RHS taint) when the field has no specific source - conservative.
            base = static_name(rhs_node, self.data) if rhs_node is not None else None
            u = unit if unit is not None else self.src.default
            for c in name_node.named_children:
                field = _pattern_field_name(c, self.data)
                fv = value
                if base and field:
                    dotted = f"{base}.{field}"
                    sd = self._src_member(dotted, u)
                    if sd:
                        fv = TaintValue(frozenset({self._record_input(sd, c, u, scope or self._root_scope())}))
                    elif dotted in env:
                        fv = env[dotted]
                if c.type in ("shorthand_property_identifier_pattern", "object_assignment_pattern"):
                    # local binding name == the field name
                    if field:
                        self._assign_cell(env, field, fv)
                elif c.type == "pair_pattern":
                    self._bind_pattern(c.child_by_field_name("value"), fv, env, scope, unit)
                else:
                    self._bind_pattern(_pattern_target(c), fv, env, scope, unit)
        elif name_node.type == "array_pattern":
            for c in name_node.named_children:
                self._bind_pattern(_pattern_target(c), value, env, scope, unit)
        else:
            nm = static_name(name_node, self.data)
            if nm:
                self._assign_cell(env, nm, value)

    def _root_scope(self):
        return Scope(None, "program", "", "s0", [], self.src.default, None)

    def _exec_class(self, node, env, scope, unit, st):
        body = node.child_by_field_name("body")
        if body is None:
            return
        cname = static_name(node.child_by_field_name("name"), self.data) or ""
        for m in body.named_children:
            if m.type == "method_definition":
                mname = static_name(m.child_by_field_name("name"), self.data) or ""
                self._defer(m, None, scope, unit, env, st, forced_name=f"{cname}.{mname}" if cname else mname)
            elif m.type in ("field_definition", "public_field_definition", "property_signature"):
                val = m.child_by_field_name("value")
                if val is not None and val.type in FUNC_TYPES:
                    self._defer(val, m.child_by_field_name("name"), scope, unit, env, st)
                elif val is not None:
                    self.eval_expr(val, env, scope, unit)

    def _merge(self, env, e1, e2):
        keys = set(e1) | set(e2)
        env.clear()
        for k in keys:
            env[k] = join(e1.get(k, BOTTOM), e2.get(k, BOTTOM))

    # ======================================================================
    # Scope registration + analysis
    # ======================================================================
    def _mk_scope(self, node, kind, name, unit, parent) -> Scope:
        self._scope_counter += 1
        sc = Scope(node, kind, name, f"{kind}:{name}:{self._scope_counter}",
                   _param_names(node, self.data), unit, parent)
        self._node_to_scope[node.id] = sc
        return sc

    def _defer(self, fnode, name_node, parent, unit, env, st, forced_name=None):
        unit = self.src.unit_at(fnode.start_byte)
        name = forced_name if forced_name is not None else (static_name(name_node, self.data) or "" if name_node else "")
        sc = self._mk_scope(fnode, _func_kind(fnode), name, unit, parent)
        if name:
            self.funcs[name].append(sc)
            if "." in name:
                self.funcs[name.split(".")[-1]].append(sc)
        else:
            self._anon_scopes.add(sc.sid)
        if name and self._is_exported(fnode):
            self._exported_scopes[sc.sid] = sc
        st.deferred.append((sc, dict(env)))

    def _is_exported(self, fnode) -> bool:
        """True if this function is a public entry point: `export function/const`, or a CJS
        `exports.x = fn` / `module.exports = fn` / webpack `t.exports = fn`. An exported
        function's parameters are an external-input boundary - a caller in another module (or
        another part of this one we don't see) can pass anything - so a parameter reaching an
        unguarded dangerous sink is a real, if lower-confidence, finding even with no call
        site visible here. This is also the sound base case for cross-file resolution: a
        concrete source at a call site only *raises* such a finding's confidence/priority."""
        n = fnode
        for _ in range(5):
            p = n.parent
            if p is None:
                break
            if p.type == "export_statement":
                return True
            if p.type in ("assignment_expression",):
                left = p.child_by_field_name("left")
                nm = static_name(left, self.data) if left is not None else ""
                if nm and ("exports" in nm.split(".")):
                    return True
            if p.type not in ("variable_declarator", "lexical_declaration",
                              "variable_declaration", "parenthesized_expression"):
                # stop climbing once we leave a declarator/decl wrapper chain
                if p.type != "export_statement":
                    break
            n = p
        return False

    def _analyze_scope(self, scope, entry_env):
        env = dict(entry_env)
        for i, p in enumerate(scope.params):
            if p:
                env[p] = TaintValue(frozenset({_param_mark(i, p, scope)}))
        st = ScopeState()
        prev_st = self._st
        self._st = st
        body = scope.node.child_by_field_name("body") if scope.kind != "program" else scope.node
        if body is not None:
            if body.type in ("statement_block", "program", "class_body"):
                self.exec_block(body, env, scope, scope.unit, st)
            else:
                v = self.eval_expr(body, env, scope, scope.unit)
                if v.tainted:
                    st.rets.append((v, body))
        self._st = prev_st
        self._update_summary(scope, st)
        for sc, cap in st.deferred:
            self._analyze_scope(sc, cap)

    def _update_summary(self, scope, st: ScopeState):
        summ = self.summaries.setdefault(scope.sid, Summary())
        new_ret = {}
        for v, _ in st.rets:
            for i in _param_indices(v):
                new_ret[i] = v.guards
        if new_ret != summ.param_to_return:
            summ.param_to_return = new_ret
            self._changed = True

    # ======================================================================
    # Driver
    # ======================================================================
    def run(self):
        root = self.src.tree.root_node
        for _ in range(MAX_SUMMARY_PASSES):
            self._record = False
            self._reset()
            self._analyze_top(root)
            if not self._changed:
                break
        self._record = True
        self._reset()
        self._analyze_top(root)
        self._emit_exported_entrypoints()
        return self

    def _emit_exported_entrypoints(self):
        """After the recording pass, any exported (public) function whose parameter reaches a
        sink but whose summary was never discharged by an in-file call site would otherwise be
        a silent drop. Emit it as a no-known-input finding at the sink, carrying the guards the
        function applies internally (so a guarded path still lands as SANITIZED/P5). Dedup
        against sinks already reported at the same site by a concrete in-file flow."""
        seen_sites = {(o.loc.file, o.loc.line, o.loc.col, o.sink.label) for o in self.observations}
        for sid, scope in self._exported_scopes.items():
            summ = self.summaries.get(sid)
            if not summ:
                continue
            for pidx, entries in sorted(summ.param_to_sink.items()):
                pname = scope.params[pidx] if pidx < len(scope.params) else f"arg{pidx}"
                for sink, sloc, guards, carrier in entries:
                    site = (sloc.file, sloc.line, sloc.col, sink.label)
                    if site in seen_sites:
                        continue
                    seen_sites.add(site)
                    oid = len(self.observations)
                    realval = TaintValue(frozenset(), tuple(guards))
                    self.observations.append(SinkObservation(sink, realval, sloc, "", carrier or ""))
                    chain = [FlowStep(f"{pname} (exported param)", None, "param"),
                             FlowStep(f"{scope.name}(…)", sloc.short(), "call",
                                      tuple(g.name for g in guards)),
                             FlowStep(sink.label, sloc.short(), "sink",
                                      tuple(g.name for g in guards))]
                    self.obs_chain[oid] = chain
                    self.obs_root[oid] = None
                    self.obs_conf[oid] = "low"   # external-boundary input, no concrete source seen

    def _reset(self):
        self.observations = []
        self.obs_chain = {}
        self.obs_root = {}
        self.obs_conf = {}
        self.obs_opaque = {}
        self.obs_opaque_via = {}
        self.inputs = []
        self._input_keys = set()
        self._changed = False
        self._scope_counter = 0
        self.funcs = defaultdict(list)
        self._node_to_scope = {}
        self._anon_scopes = set()
        self._exported_scopes = {}

    def _analyze_top(self, root):
        prog = self._mk_scope(root, "program", "", self.src.default, None)
        env: Dict[str, TaintValue] = {}
        st = ScopeState()
        self._st = st
        for c in root.named_children:
            unit = self.src.unit_at(c.start_byte)
            if unit.origin == "css-data":
                continue
            if _is_statementish(c.type):
                self.exec_stmt(c, env, prog, unit, st)
            elif c.type in FUNC_TYPES:
                self._defer(c, c.child_by_field_name("name"), prog, unit, env, st)
            else:
                self.eval_expr(c, env, prog, unit)
        self._st = None
        self._update_summary(prog, st)
        for sc, cap in st.deferred:
            self._analyze_scope(sc, cap)


# ===========================================================================
# module helpers
# ===========================================================================
def _is_statementish(t):
    return t.endswith("_statement") or t in (
        "lexical_declaration", "variable_declaration", "class_declaration",
        "export_statement", "import_statement", "statement_block", "empty_statement",
        "labeled_statement")


def _func_kind(node):
    return {"arrow_function": "arrow", "method_definition": "method"}.get(node.type, "function")


def _param_names(node, data):
    out = []
    params = node.child_by_field_name("parameters")
    if params is None:
        if node.type == "arrow_function":
            for c in node.children:
                if c.type == "identifier":
                    return [data[c.start_byte:c.end_byte].decode("utf-8", "replace")]
        return out
    for p in params.named_children:
        tgt = _pattern_target(p)
        if tgt is not None and tgt.type == "identifier":
            out.append(data[tgt.start_byte:tgt.end_byte].decode("utf-8", "replace"))
        else:
            out.append("")
    return out


def _pattern_field_name(p, data):
    """The source-object field a destructuring entry reads: {field} or {field: alias} or
    {field = default}. Returns None for rest/spread (no single field)."""
    t = p.type
    if t in ("shorthand_property_identifier_pattern", "shorthand_property_identifier"):
        return data[p.start_byte:p.end_byte].decode("utf-8", "replace")
    if t in ("pair_pattern",):
        k = p.child_by_field_name("key")
        return data[k.start_byte:k.end_byte].decode("utf-8", "replace").strip("'\"") if k is not None else None
    if t == "object_assignment_pattern":
        left = p.child_by_field_name("left") or (p.named_children[0] if p.named_children else None)
        if left is not None and left.type in ("shorthand_property_identifier_pattern", "identifier"):
            return data[left.start_byte:left.end_byte].decode("utf-8", "replace")
    return None


def _pattern_target(p):
    t = p.type
    if t in ("required_parameter", "optional_parameter"):
        inner = p.child_by_field_name("pattern")
        if inner is None:
            for c in p.named_children:
                if c.type in ("identifier", "object_pattern", "array_pattern", "rest_pattern"):
                    inner = c
                    break
        return inner
    if t in ("identifier", "object_pattern", "array_pattern"):
        return p
    if t == "rest_pattern":
        return p.named_children[0] if p.named_children else None
    if t == "assignment_pattern":
        return p.child_by_field_name("left") or (p.named_children[0] if p.named_children else None)
    if t == "pair_pattern":
        return p.child_by_field_name("value")
    return p


_CONST_LEAF = {"string", "number", "true", "false", "null", "undefined", "regex"}


def _is_const_expr(node, data, _depth=0) -> bool:
    """True iff `node` is provably a compile-time constant (a literal, or a literal
    combined with other literals) - i.e. its value cannot vary with any runtime input,
    known or unknown. Anything else (identifier, member/subscript access, call, await,
    ternary, unknown-method result, ...) is NOT constant, even if no taint source was
    recognized in it: absence of a known taint mark is not evidence of safety, and this
    predicate exists precisely to tell "proven-safe literal" apart from "unresolved
    provenance" so the latter can still surface as a (lower-priority) finding."""
    if node is None or _depth > 6:
        return False
    t = node.type
    if t in _CONST_LEAF:
        return True
    if t == "template_string":
        return not any(c.type == "template_substitution" for c in node.named_children)
    if t == "parenthesized_expression":
        inner = node.named_children[0] if node.named_children else None
        return _is_const_expr(inner, data, _depth + 1)
    if t == "unary_expression":
        arg = node.child_by_field_name("argument")
        return _is_const_expr(arg, data, _depth + 1)
    if t == "binary_expression":
        op = node.child_by_field_name("operator")
        opname = data[op.start_byte:op.end_byte].decode("utf-8", "replace") if op else ""
        if opname != "+":
            return False
        l = node.child_by_field_name("left")
        r = node.child_by_field_name("right")
        return _is_const_expr(l, data, _depth + 1) and _is_const_expr(r, data, _depth + 1)
    if t == "array":
        return all(_is_const_expr(c, data, _depth + 1) for c in node.named_children)
    if t == "object":
        for pair in node.named_children:
            if pair.type != "pair":
                return False
            v = pair.child_by_field_name("value")
            if not _is_const_expr(v, data, _depth + 1):
                return False
        return True
    return False


def _string_lit(node, data):
    if node is None:
        return None
    if node.type == "string":
        s = data[node.start_byte:node.end_byte].decode("utf-8", "replace")
        return s[1:-1] if len(s) >= 2 else ""
    if node.type == "template_string" and not any(c.type == "template_substitution" for c in node.named_children):
        s = data[node.start_byte:node.end_byte].decode("utf-8", "replace")
        return s[1:-1] if len(s) >= 2 else ""
    return None


def _paramsish(recv):
    low = recv.lower()
    base = low.split(".")[-1]
    return any(k in low for k in ("param", "search", "query", "url", "qs")) or base in ("params", "sp", "q")


def _iter(node):
    """Yield node and all descendants (pre-order)."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))
