"""
sanitizers.py -- is a "guard" actually sound?

Stage 1 emits `framework_context.sanitizers_seen`, and its own HANDOFF.md says that
field is UNVERIFIED.  A guard the generator recognised is an ASSUMPTION, not a proof.
This module turns the assumption into one of:

  * proven BYPASSABLE  (STRONG_STATIC positive evidence that a guarded path is live), or
  * proven SOUND       (STRONG_STATIC positive evidence a guard neutralises the payload), or
  * still ASSUMED      (we recognised a name but could not pin a version / behaviour).

The soundness question has two layers that must not be conflated:
  (1) which VERSION is actually installed (pin it from node_modules, not package.json ranges), and
  (2) how the guard is actually CALLED (single-pass vs recursive, default vs custom options).

The strongest evidence is not a CVE lookup -- it is running the pinned guard on the
payload and watching the output.  `probe_installed()` does exactly that.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile

# Known-bad behaviours, keyed by (package, version-predicate).  This is the
# "assumed / version-guess" layer -- weaker than an empirical probe, used only
# when we cannot execute the dependency.
KNOWN_BYPASS_NOTES = {
    "sanitize-html": {
        "<2.0.0": (
            "sanitize-html 1.x applies a SINGLE pass and strips disallowed tags "
            "without re-parsing. A nested payload such as "
            "'<<script>x</script>iframe src=\"javascript:...\">' collapses, after one "
            "pass, to a surviving '<iframe ...>'. The recursive sanitizeSecure() wrapper "
            "fixes this; the single-pass sanitizeHtml() does not."
        ),
    },
    "dompurify": {
        "<3.1.3": (
            "DOMPurify < 3.1.3 has known mutation-XSS / nesting bypasses (e.g. "
            "CVE-2024-45801, CVE-2024-47875 template-nesting). Treat guarded paths as "
            "possibly live until the pinned version is checked."
        ),
    },
}


def pin_version(node_modules_root: str, pkg: str) -> str | None:
    """Pin the ACTUALLY installed version from node_modules/<pkg>/package.json."""
    pj = os.path.join(node_modules_root, pkg, "package.json")
    try:
        return json.load(open(pj)).get("version")
    except Exception:
        return None


def probe_installed(package_dir: str, pkg: str, calls: list[dict]) -> list[dict] | None:
    """
    Run the installed sanitizer on real payloads, in-package so node resolves it.

    `calls` is a list of {name, mode, payload}:  mode in {"single","recursive"}.
    Returns [{name, mode, payload, output, survives}] or None if it could not run.
    """
    runner = r"""
const sh = require(%(pkg)s);
const single = (h) => sh(h);
const recursive = (h) => { let s = sh(h); return s === h ? h : recursive(s); };
const DEFAULT_TARGET = %(target)s;
const calls = %(calls)s;
const out = calls.map(c => {
  const o = (c.mode === "recursive" ? recursive : single)(c.payload);
  const target = c.target || DEFAULT_TARGET;
  return { name: c.name, mode: c.mode, payload: c.payload, output: o,
           survives: o.includes(target) };
});
process.stdout.write(JSON.stringify(out));
"""
    target = '<iframe src="javascript:alert(`xss`)">'
    src = runner % {
        "pkg": json.dumps(pkg),
        "target": json.dumps(target),
        "calls": json.dumps(calls),
    }
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".js", dir=package_dir, delete=False) as fh:
            fh.write(src)
            path = fh.name
        res = subprocess.run(["node", path], capture_output=True, text=True, timeout=30)
        os.unlink(path)
        if res.returncode != 0:
            return None
        return json.loads(res.stdout)
    except Exception:
        return None
