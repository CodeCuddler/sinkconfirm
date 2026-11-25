"""
headers.py -- would CSP / Trusted Types neutralise the sink regardless?

A sound CSP (no 'unsafe-inline' for scripts, no permissive default-src, and crucially
`require-trusted-types-for 'script'`) can neutralise a DOM-XSS sink even when the data
flow is live.  But that is a claim about the CURRENT, ENFORCED state -- not an
assumption from older defaults.  So we read the ACTUAL response headers from the live
target, and only make a REFUTED-grade claim when enforcement is actually present.

Angular's bypassSecurityTrustHtml is the application explicitly turning OFF Angular's
own sanitiser for that value, so framework protection cannot be relied on here either.
"""
from __future__ import annotations

import urllib.request


def fetch_headers(url: str, timeout: int = 10) -> dict[str, str]:
    r = urllib.request.urlopen(url, timeout=timeout)
    return {k.lower(): v for k, v in r.headers.items()}


def classify_sink_mitigation(sink_code: str, sink_label: str, csp: dict) -> dict:
    """
    Per-sink mitigation posture (not one global CSP yes/no). With native Sanitizer API
    (setHTML) and cross-browser Trusted Types now shipping, the SAME write differs:
      - setHTML(...)            -> sanitized-by-default (likely neutralised)
      - setHTMLUnsafe/innerHTML -> raw (only TT/CSP can save it)
      - bypassSecurityTrust*    -> framework sanitizer explicitly DISABLED by the app
    Returns {posture, reason}. posture in {neutralised, raw_guarded_by_tt, raw_unguarded, unknown}.
    """
    code = sink_code or ""
    if "setHTML(" in code and "setHTMLUnsafe" not in code:
        return {"posture": "neutralised",
                "reason": "native Sanitizer API setHTML() sanitizes by default"}
    tt = csp.get("trusted_types_enforced")
    raw_html_sink = ("innerHTML" in code or "outerHTML" in code or "document.write" in code
                     or "insertAdjacentHTML" in code or "setHTMLUnsafe" in code
                     or "bypassSecurityTrust" in code)
    if raw_html_sink and tt:
        return {"posture": "raw_guarded_by_tt",
                "reason": "raw HTML sink, but require-trusted-types-for 'script' is enforced"}
    if raw_html_sink:
        note = "framework sanitizer explicitly bypassed; " if "bypassSecurityTrust" in code else ""
        return {"posture": "raw_unguarded",
                "reason": note + "raw HTML sink with no Trusted Types / CSP script mitigation"}
    return {"posture": "unknown", "reason": "sink not classified for HTML mitigation"}


def evaluate_csp(headers: dict[str, str]) -> dict:
    """
    Return {present, trusted_types_enforced, blocks_inline_script, verdict_hint, raw}.
    verdict_hint in {"no_mitigation", "partial", "would_block"} -- a conservative read.
    """
    csp = headers.get("content-security-policy")
    out = {
        "present": bool(csp),
        "raw": csp,
        "trusted_types_enforced": False,
        "blocks_inline_script": False,
        "verdict_hint": "no_mitigation",
    }
    if not csp:
        return out
    low = csp.lower()
    out["trusted_types_enforced"] = "require-trusted-types-for" in low and "'script'" in low
    # crude: script-src present without 'unsafe-inline'
    if "script-src" in low and "'unsafe-inline'" not in low:
        out["blocks_inline_script"] = True
    if out["trusted_types_enforced"]:
        out["verdict_hint"] = "would_block"
    elif out["blocks_inline_script"]:
        out["verdict_hint"] = "partial"
    return out
