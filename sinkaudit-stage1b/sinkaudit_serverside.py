#!/usr/bin/env python3
"""
sinkaudit_serverside.py -- STAGE 1-B candidate generator (engine `serverside-flow-1`).

A SECOND, independent upstream generator for the vuln CLASSES the original Stage-1
(`sinkaudit-stage1/`, engine `ast-flow-1`, frontend DOM taint) structurally cannot emit:

    * server_injection   -- SQLi / NoSQLi / SSTI / sandboxed-eval sinks in the server tier
    * prototype_pollution -- recursive-merge / dynamic-key-assign sinks
    * dom_clobbering      -- client reads of a *clobberable named reference* (the gadget a
                             DOM-clobbering payload would need a consumer for)

Like Stage 1 it is static, offline, read-only, and asserts NO verdicts -- it only locates
candidate sink sites and hands them to the SAME confirmer (`sinkconfirm/`), which reaches the
honest CONFIRMED/REFUTED/INCONCLUSIVE verdict under the SAME four-label evidence contract.

Output schema is identical to Stage 1 (schema_version "1.0") so `sinkconfirm` consumes it with
no change beyond accepting this engine name and dispatching the three new evidence_kinds.
Candidate IDs are content-hash based (sha1 of class|file|line|code), so a re-scan of the same
source reproduces identical IDs -- verified the same way Stage 1's are.

Run:
    python3 sinkaudit-stage1b/sinkaudit_serverside.py <juice-shop-dir> -o out/
    # -> out/candidates.jsonl   (the INPUT the confirmer consumes)

This is deliberately pattern-based rather than a full server-tier taint engine: it encodes the
specific, auditable sink shapes that exist in this target, each tagged with the challenge key it
corresponds to, so every emitted candidate is traceable to a concrete line of source. A real
Stage-1-B would generalize these patterns; the confirmer contract is identical either way.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

ENGINE = "serverside-flow-1"
ENGINE_VERSION = "1.0"
SCHEMA = "1.0"


def _id(vuln_class: str, rel: str, line: int, code: str) -> str:
    lane = {"server_injection": "S", "prototype_pollution": "P", "dom_clobbering": "C",
            "access_control": "B", "open_redirect": "R", "broken_auth": "A"}.get(vuln_class, "X")
    h = hashlib.sha1(f"{ENGINE}\n{vuln_class}\n{rel}\n{line}\n{code.strip()}".encode()).hexdigest()[:8]
    return f"{lane}_{h}"


def _cand(vuln_class, evidence_kind, rel, line, code, *, label, family, challenge=None,
          source_kind, source_expr, readiness, confidence, impact, note):
    at = f"{rel}:{line}"
    return {
        "candidate_id": _id(vuln_class, rel, line, code),
        "schema_version": SCHEMA, "engine": ENGINE, "engine_version": ENGINE_VERSION,
        "evidence_kind": evidence_kind,
        "vuln_class": vuln_class,
        "challenge_hint": challenge,
        "lane": "server" if vuln_class != "dom_clobbering" else "client",
        "confidence": confidence, "impact": impact, "human_tier": "P1",
        "opacity": "server_tier" if vuln_class != "dom_clobbering" else "client_tier",
        "sink": {"at": at, "label": label, "family": family, "code": code.strip(),
                 "vuln_class": vuln_class, "needs_contexts": []},
        "source": {"at": at, "kind": source_kind, "expression": source_expr, "caveat": None},
        "suggested_injection": {"source_kind": source_kind, "source_expression": source_expr,
                                "note": "Code-named facts only; the confirmer must determine reachability "
                                        "and a working injection/probe itself."},
        "framework_context": {"frameworks": ["express", "sequelize", "marsdb", "pug"], "sanitizers_seen": []},
        "opacity_detail": {"lost": False, "note": note},
        "touchpoint_ids": [],
        "verification_readiness": readiness, "verification_status": "unverified",
        "path": [{"at": at, "node": source_expr, "via": "input"},
                 {"at": at, "node": label, "via": "sink"}],
    }


def _read(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return []


def _findline(lines, pattern, start=0):
    rx = re.compile(pattern)
    for i in range(start, len(lines)):
        if rx.search(lines[i]):
            return i + 1, lines[i]
    return None, None


# ---------------------------------------------------------------------------
# server_injection -- SQLi / NoSQLi / SSTI / sandboxed-eval
# ---------------------------------------------------------------------------
def scan_server_injection(root):
    out = []
    R = lambda p: os.path.join(root, p)

    # 1) SQLi: login -- string-built SELECT with req.body.email
    ln, code = _findline(_read(R("routes/login.ts")), r"sequelize\.query\(`SELECT \* FROM Users WHERE email")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/login.ts", ln, code,
                         label="sequelize.query(string-built SQL)", family="sqli",
                         challenge="loginAdminChallenge", source_kind="http_body",
                         source_expr="req.body.email", readiness="high", confidence="high", impact="critical",
                         note="email interpolated into a SQL string literal; classic auth-bypass SQLi."))

    # 2) SQLi: product search -- UNION-reachable string-built SELECT with req.query.q
    ln, code = _findline(_read(R("routes/search.ts")), r"sequelize\.query\(`SELECT \* FROM Products WHERE")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/search.ts", ln, code,
                         label="sequelize.query(string-built SQL)", family="sqli",
                         challenge="unionSqlInjectionChallenge", source_kind="http_query",
                         source_expr="req.query.q (criteria)", readiness="high", confidence="high", impact="critical",
                         note="search criteria interpolated into a SQL string; UNION-based exfiltration."))

    # 3) SSTI -> eval: userProfile username matched /#{...}/ then eval'd server-side
    up = _read(R("routes/userProfile.ts"))
    ln, code = _findline(up, r"eval\(code\)")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/userProfile.ts", ln, code,
                         label="eval(username template expr)", family="ssti",
                         challenge="sstiChallenge", source_kind="profile_username",
                         source_expr="user.username (#{...})", readiness="high", confidence="high", impact="critical",
                         note="username matching /#{...}/ has its inner expression eval'd during pug template fill."))

    # 4) NoSQLi: updateProductReviews -- req.body.id into a mongo-style query, multi:true
    upr = _read(R("routes/updateProductReviews.ts"))
    ln, code = _findline(upr, r"\{ _id: req\.body\.id \}")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/updateProductReviews.ts", ln, code,
                         label="reviewsCollection.update({_id:req.body.id}, ..., {multi:true})", family="nosqli",
                         challenge="noSqlReviewsChallenge", source_kind="http_body",
                         source_expr="req.body.id", readiness="high", confidence="high", impact="high",
                         note="attacker object (e.g. {$ne:-1}) reaches a mongo-style selector with multi-update."))

    # 5) Sandboxed-eval RCE/DoS: b2bOrder vm.runInContext over user order lines
    b2b = _read(R("routes/b2bOrder.ts"))
    ln, code = _findline(b2b, r"vm\.runInContext\(")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/b2bOrder.ts", ln, code,
                         label="vm.runInContext(safeEval(orderLinesData))", family="code_injection",
                         challenge="rceChallenge", source_kind="http_body",
                         source_expr="req.body.orderLinesData", readiness="medium", confidence="high", impact="critical",
                         note="user order-lines run in a vm sandbox with a 2s timeout; detonation is a DoS."))

    # 6) XXE: fileUpload parses an uploaded .xml with external entities enabled.
    fu = _read(R("routes/fileUpload.ts"))
    ln, code = _findline(fu, r"parseXmlString\(data\)")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/fileUpload.ts", ln, code,
                         label="parseXmlString(uploaded XML)", family="xxe",
                         challenge="xxeFileDisclosureChallenge", source_kind="file_upload",
                         source_expr="POST /file-upload .xml body", readiness="high", confidence="high", impact="high",
                         note="uploaded XML parsed with XML_PARSE_NOENT|XML_PARSE_DTDLOAD and FS input providers; "
                              "external entities (file:///...) resolve and the parsed string is echoed in the error."))

    # 7) SSRF: profileImageUrlUpload fetches an attacker-supplied URL server-side.
    pu = _read(R("routes/profileImageUrlUpload.ts"))
    ln, code = _findline(pu, r"await fetch\(url\)")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/profileImageUrlUpload.ts", ln, code,
                         label="fetch(req.body.imageUrl)", family="ssrf",
                         challenge="ssrfChallenge", source_kind="http_body",
                         source_expr="req.body.imageUrl", readiness="high", confidence="high", impact="high",
                         note="server fetches an attacker-chosen URL and saves the response body as the profile "
                              "image; an internal URL's body is exfiltrated to a reader-accessible path."))

    # 8) DoS sinks (resource exhaustion). Detected statically and cataloged; confirming them
    #    requires sending a denial-of-service payload, which is authorized only against an
    #    isolated instance and is gated/withheld by the confirmer (see strategies _hold_dos).
    ln, code = _findline(_read(R("routes/fileUpload.ts")), r"yaml\.load\(data\)")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/fileUpload.ts", ln, code,
                         label="yaml.load(uploaded YAML)", family="dos",
                         challenge="yamlBombChallenge", source_kind="file_upload",
                         source_expr="POST /file-upload .yml body", readiness="medium", confidence="high", impact="high",
                         note="uploaded YAML parsed in a vm with a 2s timeout; a recursively-anchored document "
                              "exhausts memory/CPU (resource-exhaustion DoS). Reachable; confirming is a DoS."))
    ln, code = _findline(_read(R("lib/xml.ts")), r"XML_PARSE_NOENT")
    if ln:
        out.append(_cand("server_injection", "server_injection", "lib/xml.ts", ln, code,
                         label="parseXmlString(entity expansion)", family="dos",
                         challenge="xxeDosChallenge", source_kind="file_upload",
                         source_expr="POST /file-upload .xml body", readiness="medium", confidence="high", impact="high",
                         note="XML parsed with DTD loading + entity substitution enabled; a nested-entity document "
                              "triggers entity-expansion (resource-exhaustion DoS), bounded by a 2s vm timeout. "
                              "Reachable; confirming is a DoS."))

    # 9) server eval that is NOT attacker-controlled: captcha answer. Emitted so the confirmer
    #    can REFUTE it with positive evidence (the eval argument is server-generated).
    cap = _read(R("routes/captcha.ts"))
    ln, code = _findline(cap, r"eval\(expression\)")
    if ln:
        out.append(_cand("server_injection", "server_injection", "routes/captcha.ts", ln, code,
                         label="eval(expression)", family="code_injection",
                         challenge=None, source_kind="server_generated",
                         source_expr="expression (Math.random terms + fixed operators)", readiness="high",
                         confidence="high", impact="none",
                         note="expression is built entirely from server-side Math.random() terms; not attacker-controlled."))
    return out


# ---------------------------------------------------------------------------
# prototype_pollution -- recursive-merge / dynamic-key-assign sinks
# ---------------------------------------------------------------------------
def scan_prototype_pollution(root):
    out = []
    R = lambda p: os.path.join(root, p)
    # dynamic-key assignment sinks: obj[key] = ... where key comes from an iteration/parse.
    # These are the honest candidate surface for PP in this target. The confirmer decides
    # whether the key is attacker-controlled and whether Object.prototype can actually be reached.
    surveyed = []
    for rel, pat, src_kind, src_expr, note in [
        ("routes/languages.ts", r"for \(const key in fileContent\)", "i18n_file_key",
         "key (over a server-read i18n JSON file)",
         "key iterates a server-side i18n file read from disk, not a request body."),
        ("routes/vulnCodeFixes.ts", r"CodeFixes\[key\] =", "server_data_key", "key (over server fix data)",
         "key ranges over server-side fix definitions, not request input."),
        ("routes/recycles.ts", r"JSON\.parse\(req\.params\.id\)", "http_param_json", "JSON.parse(req.params.id)",
         "attacker JSON reaches JSON.parse but is assigned to a scalar id, not merged into an object graph."),
    ]:
        ln, code = _findline(_read(R(rel)), pat)
        if ln:
            surveyed.append(rel)
            out.append(_cand("prototype_pollution", "prototype_pollution", rel, ln, code,
                             label="dynamic-key assignment / JSON.parse", family="prototype_pollution",
                             challenge=None, source_kind=src_kind, source_expr=src_expr,
                             readiness="medium", confidence="medium", impact="high", note=note))
    return out


# ---------------------------------------------------------------------------
# dom_clobbering -- client reads of a clobberable named reference (the needed gadget)
# ---------------------------------------------------------------------------
def scan_dom_clobbering(root):
    """A DOM-clobbering bug needs TWO things: (a) an HTML-injection delivery sink, and (b) app
    code that READS a *named reference* an injected element could shadow (document.<name>,
    window[name], document.forms.x, getElementsByName, .namedItem). (a) exists in this app
    (several [innerHTML] sinks). This scan enumerates (b): if no consumer exists, the class has
    no gadget regardless of delivery -- which the confirmer records as a positive coverage result.
    One survey candidate is emitted carrying the enumerated surface so the outcome is auditable."""
    fe = os.path.join(root, "frontend", "src", "app")
    consumer_rx = re.compile(
        r"document\.(?!getElementById|querySelector|querySelectorAll|location|cookie|body|title|head"
        r"|documentElement|createElement|defaultView|addEventListener|removeEventListener|getElementsByClassName"
        r"|getElementsByTagName|referrer|readyState|activeElement|hidden|visibilityState|write\b)"
        r"[a-zA-Z_]\w*\.[a-zA-Z_]"
        r"|window\[[\"'][a-zA-Z_]"
        r"|document\.forms"
        r"|getElementsByName"
        r"|\.namedItem")
    consumers = []
    innerhtml_sinks = 0
    for dirpath, _dirs, files in os.walk(fe):
        for fn in sorted(files):
            if not (fn.endswith(".ts") or fn.endswith(".html")) or fn.endswith(".spec.ts"):
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root)
            for i, line in enumerate(_read(p), 1):
                if re.search(r"\[innerHTML\]|\[innerHtml\]|\.innerHTML\s*=", line):
                    innerhtml_sinks += 1
                if consumer_rx.search(line):
                    consumers.append(f"{rel}:{i}: {line.strip()[:120]}")
    code = (f"dom_clobbering surface: {innerhtml_sinks} innerHTML delivery sink(s); "
            f"{len(consumers)} clobberable named-reference consumer(s) found")
    cand = _cand("dom_clobbering", "dom_clobbering", "frontend/src/app", 0, code,
                 label="clobberable-named-reference survey", family="dom_clobbering",
                 challenge=None, source_kind="survey",
                 source_expr="document.<name>.<prop> / window[name] / document.forms / getElementsByName / namedItem",
                 readiness="high", confidence="high", impact="high" if consumers else "none",
                 note="survey candidate; the confirmer verdicts the class from the enumerated consumer set.")
    cand["dom_clobbering_survey"] = {"innerhtml_delivery_sinks": innerhtml_sinks,
                                     "clobberable_consumers": consumers}
    return [cand]


def scan_access_control(root):
    """Broken object-level authorization (IDOR): a route that fetches a record by a
    request-supplied id and returns it without checking the caller owns it."""
    out = []
    R = lambda p: os.path.join(root, p)
    bk = _read(R("routes/basket.ts"))
    ln, code = _findline(bk, r"BasketModel\.findOne\(\{ where: \{ id \}")
    if ln:
        out.append(_cand("access_control", "access_control", "routes/basket.ts", ln, code,
                         label="BasketModel.findOne({where:{id:req.params.id}}) (no owner check)",
                         family="idor", challenge="basketAccessChallenge", source_kind="http_param",
                         source_expr="req.params.id (GET /rest/basket/:id)", readiness="high",
                         confidence="high", impact="high",
                         note="basket looked up by req.params.id and returned with only isAuthorized() (authn), "
                              "no ownership (authz) check -- any logged-in user reads any basket by id."))
    return out


def scan_broken_auth(root):
    """Broken authentication: a known-weak seeded credential, and a change-password flow that
    only checks the current password when one happens to be supplied."""
    out = []
    R = lambda p: os.path.join(root, p)
    WEAK = {"admin123", "password", "123456", "admin", "test"}
    users = _read(R("data/static/users.yml"))
    for i, line in enumerate(users, 1):
        m = re.search(r"password:\s*'([^']+)'", line)
        if m and m.group(1) in WEAK:
            out.append(_cand("broken_auth", "broken_auth", "data/static/users.yml", i, line,
                             label=f"seeded weak password '{m.group(1)}'", family="weak_credential",
                             challenge="weakPasswordChallenge", source_kind="seed_credential",
                             source_expr="admin account password", readiness="high", confidence="high",
                             impact="critical",
                             note="an administrative account is seeded with a trivially guessable password."))
            break
    cp = _read(R("routes/changePassword.ts"))
    ln, code = _findline(cp, r"if \(currentPassword && security\.hash\(currentPassword\)")
    if ln:
        out.append(_cand("broken_auth", "broken_auth", "routes/changePassword.ts", ln, code,
                         label="change-password: current checked only `if (currentPassword)`",
                         family="missing_current_password", challenge="changePasswordBenderChallenge",
                         source_kind="http_query", source_expr="GET /rest/user/change-password?new=&repeat=",
                         readiness="high", confidence="high", impact="high",
                         note="the current-password check runs only when a current password is supplied; omitting "
                              "it entirely changes the password with no knowledge of the old one."))
    ins = _read(R("lib/insecurity.ts"))
    ln, code = _findline(ins, r"jws\.verify.*token.*publicKey|expressJwt\(\(\{ secret: publicKey")
    if ln:
        out.append(_cand("broken_auth", "broken_auth", "lib/insecurity.ts", ln, code,
                         label="JWT verified with the RSA public key and no algorithm allowlist",
                         family="forged_jwt", challenge="jwtForgedChallenge", source_kind="http_header",
                         source_expr="Authorization: Bearer <attacker JWT>", readiness="high",
                         confidence="high", impact="critical",
                         note="tokens are verified against the RSA PUBLIC key with no algorithm restriction, so an "
                              "HS256 token HMAC-signed with that public key (RS256->HS256 confusion) is accepted."))
    return out


def scan_open_redirect(root):
    """Unvalidated redirect: an allowlist checked with substring .includes() instead of a
    prefix/exact match, so any URL CONTAINING an allowlisted string redirects off-site."""
    out = []
    R = lambda p: os.path.join(root, p)
    ins = _read(R("lib/insecurity.ts"))
    ln, code = _findline(ins, r"allowed = allowed \|\| url\.includes\(allowedUrl\)")
    if ln:
        out.append(_cand("open_redirect", "open_redirect", "lib/insecurity.ts", ln, code,
                         label="isRedirectAllowed: url.includes(allowedUrl)", family="open_redirect",
                         challenge="redirectChallenge", source_kind="http_query",
                         source_expr="req.query.to (GET /redirect?to=)", readiness="high",
                         confidence="high", impact="medium",
                         note="redirect allowlist uses substring .includes(), so a URL merely CONTAINING an "
                              "allowlisted address as a substring passes and is redirected to -> open redirect."))
    return out


# ---------------------------------------------------------------------------
# SIGNATURE-DRIVEN DISCOVERY (the generalization step).
# Instead of only emitting the hand-curated known sinks, walk the whole server tree and flag
# dangerous sink SHAPES wherever they occur. A match that coincides with a curated candidate is
# dropped (the curated one, with its dedicated confirmer, wins); every OTHER match is emitted as
# a `discovered_sink` candidate that the confirmer holds at STRONG_STATIC "reachable shape, no
# automated prover" -- honest, never CONFIRMED, never 'safe'. This is what lets the generator
# find sinks it was not specifically taught about; a future round promotes a discovered sink to
# a dedicated confirmer by giving it a prover.
#
# Each signature is a precise dangerous SHAPE, not a broad "any req.*", so matches are meaningful.
SIGNATURES = [
    {"name": "sql_string_build", "family": "sqli", "impact": "critical",
     "re": r"sequelize\.query\(\s*`[^`]*\$\{",
     "note": "raw SQL built with a template literal containing an interpolation -> SQL injection shape."},
    {"name": "js_eval", "family": "code_injection", "impact": "critical",
     "re": r"(?<![\w.])eval\s*\(",
     "note": "dynamic code evaluation (eval) -> server-side code execution shape."},
    {"name": "vm_run", "family": "code_injection", "impact": "critical",
     "re": r"vm\.runInContext\s*\(",
     "note": "code run in a vm sandbox -> code-execution / resource-exhaustion shape."},
    {"name": "child_process_exec", "family": "command_injection", "impact": "critical",
     "re": r"child_process|\b(execSync|spawnSync|execFileSync)\s*\(|\bcp\.(exec|spawn)\s*\(",
     "note": "OS command execution API -> command-injection shape (verify the argument is request-derived)."},
    {"name": "mongo_where", "family": "nosqli", "impact": "high",
     "re": r"\.(find|findOne|update|remove)\s*\(\s*\{\s*\$where",
     "note": "a $where clause runs a JS expression server-side -> NoSQL injection / exfiltration shape "
             "(request value reaches it even when assigned to a local first)."},
    {"name": "mongo_query_with_req", "family": "nosqli", "impact": "high",
     "re": r"\.(find|findOne|findByPk|update|remove|destroy)\s*\([^)]*req\.(params|body|query)",
     "note": "a datastore query/update whose selector is request-derived -> NoSQL-injection / IDOR shape."},
    {"name": "server_fetch", "family": "ssrf", "impact": "high",
     "re": r"(?<![\w.])fetch\s*\(\s*(url|req\.body|req\.query|imageUrl|target)",
     "note": "server-side fetch of a request-influenced URL -> SSRF shape."},
    {"name": "redirect_substring_allowlist", "family": "open_redirect", "impact": "medium",
     "re": r"\.includes\(\s*allowedUrl\s*\)|res\.redirect\(\s*(req\.|to\b|url\b)",
     "note": "redirect target taken from input / substring allowlist -> open-redirect shape."},
    {"name": "yaml_load", "family": "dos", "impact": "high",
     "re": r"\byaml\.load\s*\(",
     "note": "YAML deserialization -> resource-exhaustion / unsafe-load shape."},
    {"name": "xml_entity_parse", "family": "xxe", "impact": "high",
     "re": r"XML_PARSE_NOENT|parseXmlString\s*\(",
     "note": "XML parsed with entity substitution -> XXE / entity-expansion shape."},
    {"name": "sendfile_with_req", "family": "path_traversal", "impact": "high",
     "re": r"(res\.sendFile|res\.download|fs\.readFile(Sync)?)\s*\([^)]*req\.(params|body|query)",
     "note": "a file served/read from a request-derived path -> path-traversal shape."},
    {"name": "jwt_verify_publickey", "family": "forged_jwt", "impact": "critical",
     "re": r"jws\.verify.*publicKey|expressJwt\(\(\{\s*secret:\s*publicKey",
     "note": "JWT verified against the RSA public key with no algorithm allowlist -> forgery shape."},
]

# Runtime server code only. Deliberately EXCLUDES training/build material that is not wired
# into the running app: data/static/codefixes + codechallenges (the vulnerable/fixed code
# snippets the coding-challenge feature displays as text) and lib/scripts (build/lint tooling).
# Scanning those would flag "sinks" that no request can ever reach.
_SCAN_DIRS = ["routes", "lib", "models"]
_SCAN_EXCLUDE = ("/codefixes/", "/codechallenges/", "lib/scripts/", "/scripts/")


# Generic mode (non-juice-shop trees): scan the whole source tree, but skip dependencies, VCS,
# build output, minified bundles and tests -- none of which is first-party running request code.
# Generic mode targets server RUNTIME request-handling code, so it also skips: dependencies/VCS/
# build output; tests; CLI & dev tooling (bin/, tools/, scripts/); and browser/frontend trees
# (ui/, admin/, static/, public/, client/) -- frontend code is the Stage-1 analyzer's job and its
# fetch()/exec shapes are not server-side sinks. A request-reachability signal, not a hard claim:
# a project that puts server routes under these names would need --scan-dir (future work).
_GENERIC_EXCLUDE = ("/node_modules/", "/.git/", "/dist/", "/build/", "/coverage/", "/.next/",
                    "/out/", "/vendor/", "/__tests__/", "/test/", "/tests/", "/spec/", "/e2e/",
                    "/docs/", "/doc/", "/examples/", "/example/", "/.yarn/",
                    "/bin/", "/tools/", "/scripts/", "/ui/", "/admin/", "/static/", "/public/",
                    "/client/", "/frontend/")


# Call-site detection for imported child_process / cross-spawn functions. The child_process_exec
# SIGNATURE above catches QUALIFIED calls (child_process.exec(, cp.spawn(, *Sync(); this catches a
# BARE call to a destructured import (e.g. `spawn(cmd, args)`) -- but ONLY in a file that imports
# child_process / cross-spawn, and NEVER a method call like `regex.exec(` (the lookbehind blocks a
# leading '.' or word char). Closes the destructured-spawn false-negative found against Etherpad (r28).
_CP_IMPORT_RE = re.compile(
    r"""(from\s+['"](node:)?child_process['"])|(require\(\s*['"](node:)?child_process['"])"""
    r"""|(from\s+['"]cross-spawn['"])|(require\(\s*['"]cross-spawn['"])""")
_CP_CALLSITE_RE = re.compile(r"(?<![\w.])(execSync|execFileSync|spawnSync|execFile|exec|spawn|fork)\s*\(")


def scan_discovered(root, covered_locs, scan_dirs=None, excludes=None):
    """Walk the server tree, apply every signature, and emit a `discovered_sink` candidate for
    each match that is NOT already a curated candidate (by rel:line). covered_locs is the set of
    'rel:line' strings the curated scanners already emitted. scan_dirs/excludes default to the
    Juice-Shop layout (unchanged); generic mode passes the whole tree + broader excludes."""
    out = []
    seen_ids = set()
    dirs = _SCAN_DIRS if scan_dirs is None else scan_dirs
    excl = _SCAN_EXCLUDE if excludes is None else excludes
    for d in dirs:
        base = os.path.join(root, d)
        if not os.path.isdir(base):
            continue
        for dirpath, _dirs, files in os.walk(base):
            if any(x in (dirpath + "/").replace(os.sep, "/") for x in excl):
                continue
            for fn in sorted(files):
                if not (fn.endswith(".ts") or fn.endswith(".js")) or fn.endswith(
                        (".spec.ts", ".test.ts", ".spec.js", ".test.js", ".d.ts", ".min.js")):
                    continue
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, root)
                lines = _read(p)
                cp_imported = bool(_CP_IMPORT_RE.search("\n".join(lines)))

                def _emit(i, line, sig_name, family, impact, note):
                    cand = _cand("discovered_sink", "discovered_sink", rel, i, line,
                                 label=f"{sig_name}: {line.strip()[:70]}", family=family,
                                 challenge=None, source_kind="static_shape",
                                 source_expr=f"signature:{sig_name}", readiness="medium",
                                 confidence="medium", impact=impact,
                                 note="DISCOVERED by signature scan -- " + note)
                    cand["discovered"] = True
                    cand["signature"] = sig_name
                    # Ownership-scope triage for datastore sinks: a selector that also keys on the
                    # caller's identity (UserId/SessionId/owner) is likely a legitimate owner-scoped
                    # lookup (low signal); one without is a higher-signal lead.
                    if family in ("nosqli", "idor") or sig_name.startswith("mongo"):
                        if re.search(r"\$where", line):
                            cand["triage"] = "where_injection"
                        elif re.search(r"\b(UserId|SessionId|ownerId|owner)\b", line):
                            cand["triage"] = "owner_scoped"
                        else:
                            cand["triage"] = "request_selector"
                    if cand["candidate_id"] not in seen_ids:
                        seen_ids.add(cand["candidate_id"])
                        out.append(cand)

                for i, line in enumerate(lines, 1):
                    s = line.strip()
                    if s.startswith(("//", "*", "/*")):
                        continue
                    # A sink is a call site, not a declaration: an `import`/`export ... from` line
                    # that merely names a dangerous module (e.g. `import {spawn} from 'child_process'`)
                    # is not itself a sink. Skipping these removes a whole class of false shapes.
                    if s.startswith("import ") or s.startswith("import{") \
                            or re.match(r"export\b[^=]*\bfrom\b", s) \
                            or re.match(r"(const|let|var)\s+[\w{}, ]+=\s*require\([^)]*\)\s*;?\s*$", s):
                        continue
                    at = f"{rel}:{i}"
                    if at in covered_locs:
                        continue
                    matched = False
                    for sig in SIGNATURES:
                        if re.search(sig["re"], line):
                            _emit(i, line, sig["name"], sig["family"], sig["impact"], sig["note"])
                            matched = True
                            break  # one signature per line
                    # Bare call site of an imported child_process/cross-spawn function (destructured
                    # `spawn(`/`exec(`/...), only when this file actually imports one. Closes the
                    # round-28 false-negative without matching regex `.exec(` methods.
                    if not matched and cp_imported and _CP_CALLSITE_RE.search(line):
                        _emit(i, line, "child_process_exec", "command_injection", "critical",
                              "a child_process/cross-spawn function (exec/spawn/...) is CALLED here -> "
                              "command-injection shape (verify the argument is request-derived).")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sinkaudit_serverside")
    ap.add_argument("juice_shop", help="path to the app source root (juice-shop root, or any Node "
                                       "tree with --generic)")
    ap.add_argument("-o", "--out", default="out", help="output directory")
    ap.add_argument("--generic", action="store_true",
                    help="generic mode: skip the Juice-Shop-specific curated probes and run only the "
                         "SIGNATURES discovery over the whole source tree. Auto-enabled when no routes/ "
                         "dir is present. Every candidate is a `discovered_sink` (STRONG_STATIC, never "
                         "CONFIRMED without a live prover).")
    args = ap.parse_args(argv)
    root = args.juice_shop
    generic = args.generic or not os.path.isdir(os.path.join(root, "routes"))
    cands = []
    if generic:
        # No curated Juice-Shop probes (their hard-coded file paths don't exist here). Discover
        # dangerous SHAPES across the whole first-party tree; the confirmer holds each at
        # STRONG_STATIC "reachable shape, no automated prover" -- honest, never CONFIRMED, never 'safe'.
        cands += scan_discovered(root, set(), scan_dirs=["."], excludes=_GENERIC_EXCLUDE)
    else:
        cands += scan_server_injection(root)
        cands += scan_access_control(root)
        cands += scan_broken_auth(root)
        cands += scan_open_redirect(root)
        cands += scan_prototype_pollution(root)
        cands += scan_dom_clobbering(root)
        # Generalization step: discover dangerous sink SHAPES anywhere, excluding the curated sinks
        # already emitted above (so the 19 curated candidates/verdicts are untouched).
        covered_locs = {c["sink"]["at"] for c in cands}
        cands += scan_discovered(root, covered_locs)
    os.makedirs(args.out, exist_ok=True)
    outp = os.path.join(args.out, "candidates.jsonl")
    with open(outp, "w") as fh:
        for c in cands:
            fh.write(json.dumps(c) + "\n")
    # empty touchpoints file for parity with the Stage-1 contract
    with open(os.path.join(args.out, "touchpoints.linked.json"), "w") as fh:
        json.dump({"touchpoints": []}, fh)
    by_class = {}
    for c in cands:
        by_class[c["vuln_class"]] = by_class.get(c["vuln_class"], 0) + 1
    print(f"wrote {len(cands)} candidates -> {outp}")
    print("by class:", by_class)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
