"""
transforms.py -- resolve the NAMED opaque transform on a static_opaque path.

Stage 1 says: "known source reaches the sink through a transform the engine could
not inspect, and that transform is NAMED in opacity_detail.transforms".  Our job is
NOT to rediscover that a transform exists -- it is to answer one question about the
named transform: does it SANITIZE, or does it merely TRANSPORT the value?

A transform that only decodes/re-encodes (jwtDecode, atob, JSON.parse, decodeURIComponent)
preserves attacker bytes and therefore does NOT break a taint path -- the opaque step is
benign w.r.t. sanitisation, so the path remains as live as its source control allows.
A transform that escapes/strips (DOMPurify, an HTML-entity encoder) may neutralise it.

We resolve by two means, strongest first:
  1. EXECUTE the pinned dependency on a marker payload and check it comes back verbatim.
  2. Fall back to a curated classification of well-known transforms.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile

# Curated classification (the "assumed" layer, used only if we cannot execute).
#   "transport": preserves bytes -> does NOT sanitize -> opaque step is benign
#   "sanitizer": may neutralise  -> must be checked as a guard (see sanitizers.py)
TRANSFORM_CLASS = {
    "jwtDecode": "transport",      # base64url-decode of the JWT payload; no escaping
    "jwt_decode": "transport",
    "atob": "transport",
    "JSON.parse": "transport",
    "decodeURIComponent": "transport",
    "decodeURI": "transport",
    "parse": "transport",          # generic; weak signal
    "DOMPurify.sanitize": "sanitizer",
    "sanitizeHtml": "sanitizer",
    "escape": "sanitizer",
}


def classify_named(name: str) -> str:
    return TRANSFORM_CLASS.get(name, "unknown")


def probe_jwt_decode(frontend_dir: str) -> dict | None:
    """
    EXECUTE the pinned jwt-decode on a forged token whose data.lastLoginIp carries an
    HTML marker, and check the marker returns verbatim (=> pure transport, no sanitising).
    Returns {version, preserved_verbatim, decoded} or None.
    """
    runner = r"""
import { jwtDecode } from 'jwt-decode';
function b64url(o){return Buffer.from(JSON.stringify(o)).toString('base64')
  .replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
const marker='<iframe src="javascript:alert(`xss`)">';
const payload={data:{lastLoginIp:marker}};
const tok=`${b64url({alg:'none',typ:'JWT'})}.${b64url(payload)}.`;
const dec=jwtDecode(tok);
process.stdout.write(JSON.stringify({preserved_verbatim: dec.data.lastLoginIp===marker,
  decoded: dec.data.lastLoginIp}));
"""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".mjs", dir=frontend_dir, delete=False) as fh:
            fh.write(runner)
            path = fh.name
        res = subprocess.run(["node", path], capture_output=True, text=True, timeout=30)
        os.unlink(path)
        if res.returncode != 0:
            return None
        out = json.loads(res.stdout)
        ver = None
        pj = os.path.join(frontend_dir, "node_modules", "jwt-decode", "package.json")
        if os.path.exists(pj):
            ver = json.load(open(pj)).get("version")
        out["version"] = ver
        return out
    except Exception:
        return None
