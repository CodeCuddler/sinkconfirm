"""Source / sink / guard tables and origin+lane classification.

In the AST engine these are matched against *structural roles*, not raw text:

  - a SOURCE is a member read (location.hash), a call (prompt(), el.val()), or a bare
    identifier (localStorage) - matched by its resolved dotted name / callee name.
  - an ASSIGN SINK is an assignment whose target property is dangerous (.innerHTML = ...).
  - a CALL SINK is a call whose callee is dangerous (eval(...), el.insertAdjacentHTML(...)).
  - a GUARD is a call whose callee sanitizes or validates its argument.

Knowing the syntactic role removes most of the regex-era ambiguity (e.g. `.html` as a
property access vs `.html(` as a call; an assignment `=` vs a comparison `==`). The one
ambiguity the AST still cannot resolve - native Element method vs identically-named jQuery
method - is handled by the `requires_jquery` gate plus a confidence downgrade.

All tables are mutable module state so the CLI can extend them (--add-guard/--add-sink/
--add-source) deterministically before a scan. The scan digest hashes their signature.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

from .model import Guard, SinkDef, SourceDef, mkguard

# ===========================================================================
# Lanes / origins
# ===========================================================================
THIRD_ORIGINS = {"vendor", "analytics", "loader"}

CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
HTML_EXT = {".html", ".htm"}
TEMPLATE_EXT = {".vue", ".svelte"}
DEFAULT_SKIP_DIRS = {"node_modules", "dist", "build", ".git"}

_ANALYTICS_NAME = re.compile(
    r"(?i)(?:^|[/._-])(?:appmeasurement\w*|satellitelib|satellite|launch|adobedtm|omniture|s_code|elq\w*|"
    r"eloqua|td|treasure|gtag|gtm|ga|analytics|fbevents|hotjar|segment|optimizely|newrelic|dynatrace|"
    r"tealium|utag|sentry|datadog|mixpanel|amplitude|fullstory|hubspot|marketo|pardot|munchkin|quantcast)"
    r"(?=[/._\-\d]|$)")
_VENDOR_NAME = re.compile(
    r"(?i)(?:^|/)(?:node_modules|vendors?|third[_-]?party|bower_components|extern(?:al)?)(?:/|$)|"
    r"(?:^|[/._-])(?:jquery|jquery-ui|lodash|underscore|moment|react|react-dom|vue|angular|bootstrap|"
    r"polyfills?|core-js|d3|three|backbone|ember|dojo|svelte|preact|solid-js|zone)(?=[/._\-\d]|$)")
_ANALYTICS_CONTENT = re.compile(
    r"_satellite|dataLayer|\bgtag\s*\(|_gaq|\bs_account\b|AppMeasurement|\butag\b|_paq|\bfbq\s*\(")

# Strong, version-string-based signal that jQuery is genuinely present (survives
# minification and custom/slim builds). Used to gate jQuery-ambiguous sinks.
JQUERY_SIG = re.compile(r"jQuery\.fn\.jquery\s*=|/\*!\s*jQuery\s+v|jQuery\.fn\.init\b|\.fn\s*=\s*\w+\.prototype")

# Framework signatures -> lets us raise confidence on framework-specific sinks only when
# the framework is actually in the bundle (keeps dangerouslySetInnerHTML etc. high-signal).
FRAMEWORK_SIGS = {
    "react": re.compile(r"react\.element|__reactFiber|createElementWithValidation|React\.createElement|jsxDEV?\s*\("),
    "vue": re.compile(r"__vue__|Vue\.component|createElementVNode|_createVNode|resolveComponent"),
    "angular": re.compile(r"ɵɵ|DomSanitizer|bypassSecurityTrust|@angular"),
    "svelte": re.compile(r"svelte/internal|\$\$invalidate|create_fragment"),
}

# Globs / signatures the CLI fills in.
FIRST_PARTY_GLOBS: List[str] = []
THIRD_PARTY_GLOBS: List[str] = []
THIRD_PARTY_SIGS: List[re.Pattern] = []
SPLIT_LIBS = False


def _glob_hit(globs, *names) -> bool:
    import fnmatch
    return any(fnmatch.fnmatchcase(n, g) for g in globs for n in names)


def file_origin(rel: str, by_name: bool = True) -> str:
    if _glob_hit(FIRST_PARTY_GLOBS, rel):
        return "app"
    if _glob_hit(THIRD_PARTY_GLOBS, rel):
        return "vendor"
    if not by_name:                       # a file the user named explicitly is what they want looked at
        return "app"
    # Match framework/vendor NAMES against the path with the file's own extension removed, so
    # an application single-file component (App.vue, Widget.svelte) is not mistaken for the
    # vue/svelte *library* by its extension - while a real bundle (vendor/vue.min.js, a
    # node_modules/ path) still matches on its stem or directory.
    stem = rel[:-(len(_ext(rel)))] if _ext(rel) else rel
    if _ANALYTICS_NAME.search(stem):
        return "analytics"
    if _VENDOR_NAME.search(stem):
        return "vendor"
    return "app"


def _ext(rel: str) -> str:
    base = rel.rsplit("/", 1)[-1]
    return base[base.rfind("."):] if "." in base[1:] else ""


# ===========================================================================
# SOURCES  (user-controllable input)
# ===========================================================================
# Matched by resolved dotted member path (suffix match on the property chain).
SOURCE_MEMBERS: List[Tuple[re.Pattern, SourceDef]] = []
# Matched by callee dotted/last name  e.g.  prompt(), x.val(), s.getItem()
SOURCE_CALLS: List[Tuple[re.Pattern, SourceDef]] = []
# Matched by a bare identifier read
SOURCE_IDENTS: Dict[str, SourceDef] = {}

_LOC_HASH_NOTE = (
    "Chrome/Firefox percent-encode space \" < > ` in URL fragments since 2017 (WHATWG "
    "fragment percent-encode set); .hash returns the still-encoded text, so a plain "
    "innerHTML=location.hash cannot receive a raw '<' there (still live in Safari, and in "
    "Chrome/Firefox if the app itself decodeURIComponent()s the value). URLSearchParams/"
    ".search values are NOT protected by this - they decode back to raw text.")


def _src_member(pat, label, kind, note=""):
    SOURCE_MEMBERS.append((re.compile(pat), SourceDef(label, kind, note)))


def _src_call(pat, label, kind, note=""):
    SOURCE_CALLS.append((re.compile(pat), SourceDef(label, kind, note)))


def _install_default_sources():
    SOURCE_MEMBERS.clear(); SOURCE_CALLS.clear(); SOURCE_IDENTS.clear()
    _src_member(r"(?:^|\.)location\.hash$", "location.hash", "url", _LOC_HASH_NOTE)
    _src_member(r"(?:^|\.)location\.(?:search|href|pathname|host|hostname|origin)$", "location.*", "url")
    _src_member(r"(?:^|\.)document\.(?:cookie|referrer|URL|documentURI|baseURI)$", "document.*", "document")
    _src_member(r"(?:^|\.)window\.name$", "window.name", "url")
    _src_member(r"(?:^|\.)(?:req|request)\.(?:query|body|params|headers|cookies|url|files?)(?:$|\.)",
                "req.*", "http-request")
    _src_member(r"(?:^|\.)process\.argv$", "process.argv", "cli")
    _src_member(r"(?:^|\.)(?:searchParams)$", "URLSearchParams", "url")
    # SPA router abstractions over the same URL-controlled data as location.*/searchParams:
    # these are just as attacker-reachable as the raw DOM APIs above, but go through a
    # framework object instead of `window.location` directly.
    _src_member(r"(?:^|\.)(?:route|activatedRoute)\.snapshot\.(?:queryParams|paramMap|params|fragment)(?:$|\.)",
                "router query/route param", "url")
    _src_member(r"(?:^|\.)(?:route|activatedRoute)\.(?:queryParams|paramMap|params|fragment)(?:$|\.)",
                "router query/route param", "url")
    _src_member(r"(?:^|\.)\$route\.(?:query|params|hash)(?:$|\.)", "router query/route param", "url")
    _src_member(r"(?:^|\.)router\.query(?:$|\.)", "router query/route param", "url")
    _src_call(r"(?:^|\.)(?:useSearchParams|useParams)$", "router query/route param", "url")
    _src_member(r"(?:^|\.)(?:e|ev|evt|event|msg|message|m)\.data$", "postMessage data", "message")
    _src_member(r"\.responseText$|\.responseJSON$", "XHR response", "network")
    _src_member(r"\.(?:target|currentTarget|srcElement)\.value$", "form field value", "form")
    _src_member(r"(?:^|\.)(?:dataTransfer|clipboardData)(?:$|\.)", "drag/drop or clipboard", "clipboard")
    _src_call(r"(?:^|\.)prompt$", "prompt()", "dialog")
    _src_call(r"(?:^|\.)URLSearchParams$", "URLSearchParams", "url")
    _src_call(r"\.val$", "form value (.val())", "form")
    _src_call(r"\.(?:getItem)$", "web storage", "storage")
    _src_call(r"\.(?:get|getAll)$", "URLSearchParams get", "url")   # params.get("x") - gated: receiver must be params-ish
    SOURCE_IDENTS["localStorage"] = SourceDef("web storage", "storage")
    SOURCE_IDENTS["sessionStorage"] = SourceDef("web storage", "storage")


# ===========================================================================
# SINKS
# ===========================================================================
# target property name -> SinkDef   (for  X.<prop> = tainted)
ASSIGN_SINKS: Dict[str, SinkDef] = {}
# callee last-segment (or dotted) -> SinkDef  (for  <callee>(tainted))
CALL_SINKS: List[Tuple[re.Pattern, SinkDef]] = []
# JSX/object-property special sinks handled in the engine, defined here for impact/notes.
SPECIAL_SINKS: Dict[str, SinkDef] = {}

_JQ_INSERT_NOTE = (
    "Native Element/ChildNode.append|prepend|before|after|replaceWith (standard since ~2017) "
    "insert a string argument as TEXT, not HTML - only jQuery's identically-named methods parse "
    "it as HTML. Confidence is downgraded unless a jQuery signature is present in the source.")
_JQ_DOLLAR_NOTE = (
    "Matched as a call to $ / jQuery. After minification an unrelated local named $ is common, "
    "and the jQuery-plugin UMD wrapper aliases $ through a closure parameter. Treated as a sink "
    "only when a jQuery signature is present; still verify the value reaching it is HTML, not a "
    "selector.")
_SQL_NOTE = (
    "'.query()'/'.execute()'/'.raw()' are generic method names shared by rule engines, IndexedDB, "
    "ORMs and tag managers. Confirm the receiver is a real database handle before treating as SQLi.")


def _assign_sink(prop, label, ctx, impact, family, note="", requires_jquery=False):
    ASSIGN_SINKS[prop] = SinkDef(label, frozenset(ctx), impact, note, requires_jquery, family)


def _call_sink(pat, label, ctx, impact, family, note="", requires_jquery=False):
    CALL_SINKS.append((re.compile(pat), SinkDef(label, frozenset(ctx), impact, note, requires_jquery, family)))


def _install_default_sinks():
    ASSIGN_SINKS.clear(); CALL_SINKS.clear(); SPECIAL_SINKS.clear()
    # ---- assignment sinks ----
    _assign_sink("innerHTML", "innerHTML =", {"html"}, "high", "html")
    _assign_sink("outerHTML", "outerHTML =", {"html"}, "high", "html")
    _assign_sink("srcdoc", "iframe.srcdoc =", {"html"}, "high", "html")
    _assign_sink("src", ".src =", {"url"}, "medium", "url")
    _assign_sink("href", ".href =", {"url"}, "medium", "url")
    _assign_sink("action", ".action =", {"url"}, "medium", "url")
    _assign_sink("formAction", ".formAction =", {"url"}, "medium", "url")
    _assign_sink("cssText", "style.cssText =", {"css"}, "low", "css")
    # ---- call sinks (callee name-based) ----
    _call_sink(r"^document\.write(?:ln)?$|(?:^|\.)write(?:ln)?$", "document.write()", {"html"}, "high", "html")
    _call_sink(r"\.insertAdjacentHTML$", "insertAdjacentHTML()", {"html"}, "high", "html")
    _call_sink(r"\.html$", "jQuery .html()", {"html"}, "high", "html", requires_jquery=True)
    _call_sink(r"\.(?:append|prepend|after|before|replaceWith|appendTo|prependTo|wrap|wrapAll|wrapInner)$",
               "chainable insertion (.append/.before/...)", {"html"}, "medium", "html", _JQ_INSERT_NOTE)
    _call_sink(r"^(?:\$|jQuery)$", "jQuery(selector|html)", {"html", "css"}, "medium", "html",
               _JQ_DOLLAR_NOTE, requires_jquery=True)
    _call_sink(r"^eval$", "eval()", {"js"}, "critical", "code")
    _call_sink(r"^Function$|^new Function$", "new Function()", {"js"}, "critical", "code")
    _call_sink(r"(?:^|\.)importScripts$", "importScripts()", {"js", "url"}, "critical", "code")
    _call_sink(r"\.globalEval$", "globalEval()", {"js"}, "critical", "code")
    _call_sink(r"\.(?:setTimeout|setInterval)$|^setTimeout$|^setInterval$",
               "setTimeout/Interval(string)", {"js"}, "high", "code",
               "Only a code sink when the first argument is a STRING; a function argument is safe.")
    _call_sink(r"(?:^|\.)location\.(?:assign|replace)$", "location.assign/replace()", {"url"}, "medium", "url")
    _call_sink(r"(?:^|\.)window\.open$|^open$", "window.open()", {"url"}, "medium", "url")
    _call_sink(r"^fetch$|\.ajax$|\.getJSON$|^XMLHttpRequest$", "network request", {"url"}, "medium", "url")
    _call_sink(r"^fs\.\w+$|(?:^|\.)fs\.\w+$", "fs.*()", {"path"}, "high", "path")
    _call_sink(r"(?:^|\.)path\.(?:join|resolve)$", "path.join/resolve()", {"path"}, "high", "path")
    _call_sink(r"\.(?:sendFile|download)$", "sendFile/download()", {"path"}, "high", "path")
    _call_sink(r"^require$", "require()", {"path"}, "high", "path")
    _call_sink(r"(?:^|\.)child_process\.\w+$|^(?:execSync|execFile|spawnSync|spawn|exec)$",
               "child_process exec", {"cmd"}, "critical", "cmd")
    _call_sink(r"\.(?:query|execute|raw)$", "SQL query", {"sql"}, "critical", "sql", _SQL_NOTE)
    _call_sink(r"\.(?:querySelector|querySelectorAll|closest)$", "CSS selector", {"css"}, "low", "selector")
    _call_sink(r"\.css$", "jQuery .css()", {"css"}, "low", "css", requires_jquery=True)
    # explicit "trust me, this is safe HTML" escape hatches (framework helpers)
    # synthetic sinks emitted by the template-binding compiler (parser.template_binding_js).
    # These let framework template markup (.vue / .svelte / Angular .html), which is not in
    # the JS AST, flow through the ordinary engine. Only framework-UNSAFE-by-default bindings
    # are compiled (Vue v-html, Svelte {@html}, Angular [attr.*] / event bindings); bindings a
    # framework auto-sanitizes (Angular [innerHTML]/[src]/[href]) are deliberately NOT emitted,
    # because their only real risk is a bypassSecurityTrust* on the .ts side, already caught.
    _call_sink(r"^__tpl_html__$", "raw-HTML template binding", {"html"}, "high", "html",
               "Framework directive that writes raw HTML with no auto-sanitization "
               "(Vue v-html / Svelte {@html}). The bound value must already be sanitized.")
    _call_sink(r"^__tpl_url__$", "template URL binding", {"url"}, "medium", "url",
               "URL-valued binding not auto-sanitized by the framework (e.g. Vue :href, "
               "Angular [attr.href]); a javascript: value is script execution.")
    _call_sink(r"^__tpl_js__$", "template event/attr binding", {"js"}, "high", "html",
               "Event- or on*-attribute binding; a bound string is executed as code.")
    _call_sink(r"(?:^|\.)unsafeHTML$", "unsafeHTML()", {"html"}, "high", "html")
    _call_sink(r"(?:^|\.)unsafeSVG$", "unsafeSVG()", {"html"}, "high", "html")
    _call_sink(r"\.bypassSecurityTrustHtml$|\.bypassSecurityTrustScript$",
               "bypassSecurityTrust*()", {"html", "js"}, "high", "html")
    # ---- special sinks (engine wires these structurally) ----
    SPECIAL_SINKS["dangerouslySetInnerHTML"] = SinkDef(
        "dangerouslySetInnerHTML", frozenset({"html"}), "high",
        "React raw-HTML escape hatch: {__html: x}. x must already be sanitized.", False, "html")
    SPECIAL_SINKS["v-html"] = SinkDef(
        "v-html", frozenset({"html"}), "high",
        "Vue raw-HTML directive. Only detectable in render-function/JSX form in JS; .vue template "
        "attributes are not in the JS AST.", False, "html")


# ===========================================================================
# GUARDS: sanitizers (transform) and validators (check)
# ===========================================================================
# callee dotted/last-name pattern -> Guard
GUARD_CALLS: List[Tuple[re.Pattern, Guard]] = []
# validator calls: pattern -> (label, strength)  (checks, not transforms)
VALIDATOR_CALLS: List[Tuple[re.Pattern, str, str]] = []

_STRONG_IS = (r"Int|Float|Numeric|Decimal|Boolean|Email|URL|UUID|Alpha|Alphanumeric|Hex\w*|Length|"
              r"IP|In|JSON|MongoId|Port|Date|ISO\w+|Base64|Slug|Currency")


def _guard(pat, name, kind, ctx, strength, note=""):
    GUARD_CALLS.append((re.compile(pat), mkguard(name, kind, ctx, strength, note)))


def _install_default_guards():
    GUARD_CALLS.clear(); VALIDATOR_CALLS.clear()
    _guard(r"(?:^|\.)encodeURIComponent$", "encodeURIComponent", "sanitizer", {"url"}, "strong",
           "URL-component encoding only; does NOT make data safe for HTML/JS/CSS sinks")
    _guard(r"(?:^|\.)encodeURI$", "encodeURI", "sanitizer", {"url"}, "weak",
           "leaves & = ? # / ; unescaped - not safe for a query value, use encodeURIComponent")
    _guard(r"(?:^|\.)CSS\.escape$|\.escape$", "CSS.escape", "sanitizer", {"css"}, "strong")
    _guard(r"(?:^|\.)path\.(?:posix\.|win32\.)?normalize$", "path.normalize", "sanitizer", {"path"}, "weak",
           "collapses ../ but does not confine to a base dir; leading ../ or absolute paths survive")
    _guard(r"(?:^|\.)path\.(?:posix\.|win32\.)?basename$", "path.basename", "sanitizer", {"path"}, "strong")
    _guard(r"(?:DOMPurify|purify)\.sanitize$", "DOMPurify.sanitize", "sanitizer", {"html"}, "strong")
    _guard(r"(?:^|\.)sanitizeHtml$|(?:^|\.)sanitize$", "sanitizeHtml", "sanitizer", {"html"}, "strong")
    _guard(r"validator\.escape$", "validator.escape", "sanitizer", {"html"}, "strong",
           "HTML-escapes < > & ' \" / `")
    _guard(r"validator\.normalizeEmail$", "validator.normalizeEmail", "sanitizer", {"email"}, "weak")
    _guard(r"validator\.stripLow$", "validator.stripLow", "sanitizer", {"generic"}, "weak")
    _guard(r"validator\.(?:trim|ltrim|rtrim)$", "validator.trim", "sanitizer", set(), "weak",
           "whitespace trim - NOT a sanitizer")
    _guard(r"validator\.blacklist$", "validator.blacklist", "sanitizer", {"generic"}, "weak",
           "deny-list of characters - bypass-prone")
    _guard(r"validator\.whitelist$", "validator.whitelist", "sanitizer", {"*"}, "strong",
           "allow-list of characters - strength depends on the chosen set")
    _guard(r"(?:_|lodash)\.escape$|(?:^|\.)escapeHtml$|(?:^|\.)escapeHTML$|(?:^|\.)encodeHTML$|he\.(?:encode|escape)$|(?:^|\.)xss$",
           "html-escape()", "sanitizer", {"html"}, "strong")
    _guard(r"(?:^|\.)(?:parseInt|parseFloat)$|^Number$", "numeric-coercion", "sanitizer", {"*"}, "strong",
           "value coerced to a number")
    # validators (checks)
    for pat, label, strength in [
        (r"^typeof$", "typeof", "weak"),
        (r"^Number\.is(?:Integer|SafeInteger|Finite|NaN)$", "Number.is*", "strong"),
        (r"^Array\.isArray$", "Array.isArray", "weak"),
        (rf"^(?:validator\.)?is(?:{_STRONG_IS})$", "validator.is*", "strong"),
        (r"\.is[A-Z]\w*$", "is*() type check", "weak"),
        (r"\.test$", "regex.test", "weak"),
        (r"\.match$", "regex.match", "weak"),
        (r"\.includes$", "allow-list includes()", "weak"),
    ]:
        VALIDATOR_CALLS.append((re.compile(pat), label, strength))


# ===========================================================================
# Names to ignore as taint carriers / globals that are not sources themselves
# ===========================================================================
KEYWORDS = set("""break case catch class const continue debugger default delete do else export
extends finally for function if import in instanceof let new of return static super switch this
throw try typeof var void while with yield await async true false null undefined NaN Infinity
arguments get set as from""".split())

# Globals whose bare value is not user-controlled (they may host sources via members).
GLOBAL_ROOTS = {"window", "document", "console", "Math", "JSON", "Object", "Array", "String",
                "Number", "Boolean", "Date", "RegExp", "Error", "Promise", "Symbol", "Map", "Set",
                "navigator", "process", "module", "exports", "globalThis"}


def install_defaults():
    _install_default_sources()
    _install_default_sinks()
    _install_default_guards()


def tables_signature() -> str:
    """Deterministic signature of the active tables, for the scan digest."""
    parts = []
    parts += [d.label for _, d in SOURCE_MEMBERS] + [d.label for _, d in SOURCE_CALLS] + sorted(SOURCE_IDENTS)
    parts += sorted(ASSIGN_SINKS) + [d.label for _, d in CALL_SINKS] + sorted(SPECIAL_SINKS)
    parts += [g.name for _, g in GUARD_CALLS] + [l for _, l, _ in VALIDATOR_CALLS]
    return "|".join(parts)


# -------- extension API (used by CLI --add-*) ------------------------------
def add_guard(spec: str) -> None:
    """--add-guard 'name=ctx1,ctx2[:weak]'  (name matched as a callee suffix)."""
    name, _, rest = spec.partition("=")
    ctx_part, _, strength = rest.partition(":")
    ctxs = {c.strip() for c in ctx_part.split(",") if c.strip()}
    name = name.strip()
    GUARD_CALLS.insert(0, (re.compile(r"(?:^|\.)" + re.escape(name) + r"$"),
                           mkguard(name, "sanitizer", ctxs, strength or "strong", "user-defined")))


def add_sink(spec: str) -> None:
    """--add-sink 'name=ctx[:impact]'  name matched as a call callee suffix."""
    name, _, rest = spec.partition("=")
    ctx_part, _, impact = rest.partition(":")
    ctxs = {c.strip() for c in ctx_part.split(",") if c.strip()}
    name = name.strip()
    CALL_SINKS.insert(0, (re.compile(r"(?:^|\.)" + re.escape(name) + r"$"),
                          SinkDef(name + "()", frozenset(ctxs), impact or "high", "user-defined", False, "generic")))


def add_source(spec: str) -> None:
    """--add-source 'dotted.path=kind'  matched as a member-read suffix."""
    name, _, kind = spec.partition("=")
    name = name.strip()
    SOURCE_MEMBERS.insert(0, (re.compile(re.escape(name) + r"$"),
                              SourceDef(name, (kind.strip() or "other"), "user-defined")))


install_defaults()
