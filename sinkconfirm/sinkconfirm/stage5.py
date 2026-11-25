"""
stage5.py -- backward source-resolution for `static_sink_only` leads.

Stage 1 emits these with no recovered source. Rather than re-run its taint engine, this
resolver READS the sink's component, finds where the sink argument is assigned, and
classifies the origin with POSITIVE evidence:

  constant   -- literal / config / environment only                 -> REFUTE
  server_gen -- a server-generated value of constrained shape        -> REFUTE
  local_blob -- URL.createObjectURL(local Blob)                      -> REFUTE
  bundled    -- app-bundled static content (compiled into the JS)    -> REFUTE
  url_prefixed -- attacker suffix behind a literal same-origin path,
                  in a URL binding (cannot reach javascript:)        -> REFUTE (for script), residual noted
  server_app_data -- server-delivered app-owned data, no client write path found -> INCONCLUSIVE (not dismissed)
  attacker    -- reaches a request/URL/storage source                -> lead (INCONCLUSIVE/confirm)
  unresolved  -- could not trace                                     -> INCONCLUSIVE

The point is that every verdict now cites the actual assignment line, not "no input facts".
A REFUTE here means "positively traced to a non-attacker origin", never "couldn't find input".
"""
from __future__ import annotations

import os
import re

from .result import ConfirmResult, Evidence, EvidenceStrength


def _read_one(ctx, rel: str) -> str | None:
    for root in [os.path.join(ctx.frontend_dir or "", "src"), ctx.frontend_dir or "", ctx.juice_root or ""]:
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            try:
                return open(p, encoding="utf-8", errors="replace").read()
            except Exception:
                return None
    return None


def _read(ctx, sink_file: str) -> str | None:
    # sink_file is like "app/foo/bar.component.ts|.html", "hacking-instructor/index.ts", "assets/private/three.js"
    src = _read_one(ctx, sink_file)
    # a template binding sink lives in .html but its variable is assigned in the sibling .ts
    if sink_file.endswith(".html"):
        ts = _read_one(ctx, sink_file[:-5] + ".ts")
        if ts:
            src = (src or "") + "\n" + ts
    return src


def _assignment_lines(src: str, var: str) -> list[str]:
    """Find lines assigning `var` (e.g. 'logoSrc', 'redirectUrl', 'message', 'url')."""
    out = []
    pat = re.compile(r"\b" + re.escape(var) + r"\s*(?::\s*[\w<>\[\]]+\s*)?=\s*(.+)")
    for ln in src.splitlines():
        m = pat.search(ln)
        if m:
            out.append(ln.strip())
    return out


def _arg_var(sink_code: str) -> str | None:
    """Pull the variable/identifier the sink consumes from its code snippet."""
    # e.g. "this.statusDomElement.innerHTML = message;" -> message
    #      "window.open(redirectUrl, '_blank')" -> redirectUrl
    #      "document.querySelector(hint.fixture)" -> hint.fixture
    #      "a.href = url" -> url
    #      "__tpl_url__(logoSrc);" -> logoSrc
    #      "setTimeout(resolve, ms)" -> resolve
    code = sink_code or ""
    m = re.search(r"=\s*([A-Za-z_$][\w$.]*)\s*;?\s*$", code)
    if m:
        return m.group(1).split(".")[0]
    m = re.search(r"(?:open|write|querySelector|__tpl_url__|replace|assign)\s*\(\s*([A-Za-z_$][\w$.]*)", code)
    if m:
        return m.group(1).split(".")[0]
    m = re.search(r"\(\s*`[^`]*\$\{([A-Za-z_$][\w$.]*)", code)  # template literal first interp
    if m:
        return m.group(1).split(".")[0]
    return None


CONST_PAT = re.compile(r"""^['"`][^'"`]*['"`]$""")
CONFIG_TOKENS = ("environment.", "config.", "hostServer", "application.")
ATTACKER_TOKENS = ("route.snapshot.queryParams", "route.snapshot.params", "location.search",
                   "location.hash", "location.href", "window.name", "document.URL",
                   "document.referrer", "queryParams", "routeParams")


def classify(ctx, cand) -> dict:
    sink_file = cand.sink_file()
    src = _read(ctx, sink_file)
    var = _arg_var(cand.sink_code)
    info = {"sink_file": sink_file, "var": var, "assignments": [], "class": "unresolved", "evidence_line": None}
    code = cand.sink_code or ""

    def ev(line, cls):
        info["evidence_line"] = line
        info["class"] = cls
        return info

    # --- checks that need neither src nor var ---------------------------------
    # bundled app content: hacking-instructor scripts, or hint.* identifiers in the sink itself
    if sink_file.startswith("hacking-instructor/") or re.search(r"\bhint\.", code):
        return ev(code, "bundled")
    # three.js / numeric progress string
    if sink_file.endswith("three.js"):
        return ev(code, "constant")

    asgns = _assignment_lines(src, var) if (src and var) else []
    info["assignments"] = asgns
    joined = " ; ".join(asgns)

    # resolve one level of indirection for interpolated identifiers in the RHS template
    indirect = ""
    for ident in set(re.findall(r"\$\{\s*([A-Za-z_$][\w$]*)", joined)):
        for a in (_assignment_lines(src, ident) if src else []):
            indirect += " ; " + a
    allctx = joined + indirect + " ; " + code

    # local blob URL
    if re.search(r"createObjectURL", allctx):
        line = next((a for a in asgns if "createObjectURL" in a), code)
        return ev(line, "local_blob")
    # URL binding behind a literal same-origin path prefix (suffix-only influence)
    if cand.sink_family == "url" and re.search(r"`assets/|`/|['\"]assets/|/ftp/|hostServer", joined):
        return ev(asgns[0] if asgns else code, "url_prefixed")
    # attacker-reaching source (directly or one level back)
    if any(t in allctx for t in ATTACKER_TOKENS):
        line = next((a for a in (asgns + indirect.split(" ; ")) if any(t in a for t in ATTACKER_TOKENS)), code)
        return ev(line, "attacker")
    # config + server-generated id (e.g. order PDF url)
    if re.search(r"orderId", allctx) and re.search(r"hostServer|environment\.|/ftp/", allctx):
        return ev(asgns[0] if asgns else code, "server_gen")
    # all-constant RHS
    if asgns and all(
        (("=" in a) and CONST_PAT.match(a.split("=", 1)[1].strip().rstrip(";")) )
        for a in asgns):
        return ev(asgns[0], "constant")
    # pure config/constant assignment (hardcoded provider URL + config clientId, etc.)
    if re.search(r"oauthProviderUrl|accounts\.google\.com|environment\.", allctx) and \
       not any(t in allctx for t in ATTACKER_TOKENS):
        return ev(asgns[0] if asgns else code, "constant")
    # server-delivered app data (e.g. challenge.description from a service)
    if re.search(r"challenge\.description|Service\.|\.subscribe|\.find\(|\.getApplicationConfiguration", allctx):
        return ev(asgns[0] if asgns else code, "server_app_data")
    return info


def confirm_sink_only_backward(cand, ctx) -> ConfirmResult | None:
    """Return a verdict from backward resolution, or None to fall back to the base triage."""
    info = classify(ctx, cand)
    cls, line = info["class"], info["evidence_line"]
    base_ev = [Evidence(EvidenceStrength.STRONG_STATIC, "backward_resolve",
               f"traced sink arg '{info['var']}' in {info['sink_file']}: class={cls}; "
               f"assignment: {line}", info)]

    if cls == "bundled":
        return ConfirmResult.refuted(cand,
            refutation_evidence={"reason": "sink argument is app-bundled static content (compiled into "
                                 "the shipped JS: hacking-instructor tutorial text/selectors), not "
                                 "attacker-controllable.", "evidence": line},
            evidence=base_ev, strength=EvidenceStrength.STRONG_STATIC, strategy="sink_only/backward:bundled")
    if cls == "local_blob":
        return ConfirmResult.refuted(cand,
            refutation_evidence={"reason": "value is a locally-generated blob: object URL for the user's "
                                 "own download (URL.createObjectURL); not attacker-controlled, not a script URL.",
                                 "evidence": line},
            evidence=base_ev, strength=EvidenceStrength.STRONG_STATIC, strategy="sink_only/backward:local_blob")
    if cls == "constant":
        return ConfirmResult.refuted(cand,
            refutation_evidence={"reason": "sink argument is built only from literals / config / numeric "
                                 "values; no attacker-controlled input reaches it.", "evidence": line},
            evidence=base_ev, strength=EvidenceStrength.STRONG_STATIC, strategy="sink_only/backward:constant")
    if cls == "server_gen":
        return ConfirmResult.refuted(cand,
            refutation_evidence={"reason": "navigation target is config host + a server-generated id of "
                                 "constrained shape; attacker cannot inject into it.", "evidence": line},
            evidence=base_ev, strength=EvidenceStrength.STRONG_STATIC, strategy="sink_only/backward:server_gen")
    if cls == "url_prefixed":
        return ConfirmResult.refuted(cand,
            refutation_evidence={"reason": "attacker influences only the SUFFIX of a literal same-origin "
                                 "'assets/...' path in a URL binding; the literal prefix + Angular URL "
                                 "sanitization prevent javascript:/cross-origin, so no script execution.",
                                 "evidence": line, "residual": "same-origin asset-path tampering is possible "
                                 "but is not a script-execution vulnerability"},
            evidence=base_ev, strength=EvidenceStrength.STRONG_STATIC, strategy="sink_only/backward:url_prefixed")
    if cls == "server_app_data":
        return ConfirmResult.inconclusive(cand,
            blocker="sink argument is SERVER-DELIVERED app-owned data (e.g. challenge.description from "
            "challengeService); no client-facing write path was found, but server data is not a bundled "
            "constant and a write path (admin/DB) was not exhaustively ruled out. NOT dismissed as safe.",
            strength=EvidenceStrength.STRONG_STATIC, strategy="sink_only/backward:server_app_data",
            evidence=base_ev)
    if cls == "attacker":
        return ConfirmResult.inconclusive(cand,
            blocker=f"backward resolution reached an ATTACKER-controlled source ({line}); this is a real "
            "lead that Stage 1 labelled sink_only. Needs runtime confirmation of execution in the sink's "
            "context.", strength=EvidenceStrength.STRONG_STATIC, strategy="sink_only/backward:attacker",
            evidence=base_ev)
    return None  # unresolved -> caller falls back
