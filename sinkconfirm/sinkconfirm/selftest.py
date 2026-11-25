"""
selftest.py -- attack your own tool. Search the NEGATIVE SPACE.

A confirmer that emits a false CONFIRMED or a false REFUTED is worse than no tool.
These tests deliberately try to force both failures and assert the tool refuses.

Run:  python -m sinkconfirm.selftest --target http://localhost:3000 --juice-shop <dir>
"""
from __future__ import annotations

import argparse
import types

from .authz import Allowlist, AuthorizationError
from .result import ConfirmResult, Evidence, EvidenceStrength, Verdict
from .runtime import MARKER, NESTED_BYPASS, BrowserOracle, ApiClient
from .strategies import Context, confirm, _is_constant_url_arg
from . import sanitizers, transforms


def _fake_cand(**kw):
    base = dict(candidate_id="SELFTEST", evidence_kind="static_sink_only",
                verification_readiness="minimal", schema_version="1.0", engine="ast-flow-1",
                sink={"family": "url", "label": "location.assign/replace()", "code": kw.pop("code", ""),
                      "at": kw.pop("at", "app/x/x.ts:1:1"), "needs_contexts": ["url"]},
                source=None, opacity_detail={}, suggested_injection={}, framework_context={})
    base.update(kw)
    from .contract import Candidate
    return Candidate(base)


class Checker:
    def __init__(self): self.passed = 0; self.failed = 0
    def ok(self, cond, msg):
        if cond: self.passed += 1; print(f"  PASS  {msg}")
        else: self.failed += 1; print(f"  FAIL  {msg}")


def run(target, juice_shop, live):
    c = Checker()
    allow = Allowlist()
    ctx = Context(base=target, allow=allow, juice_root=juice_shop, live=live)

    # ---- 1. INVARIANTS: the result type must refuse illegal verdicts -----------
    cand = _fake_cand()
    try:
        ConfirmResult(candidate_id="x", evidence_kind_in="k", verification_readiness_in="r",
                      sink_at="a", sink_label="l", verdict=Verdict.CONFIRMED,
                      headline_strength=EvidenceStrength.STRONG_STATIC).validate()
        c.ok(False, "CONFIRMED with only strong_static must raise (false-CONFIRMED guard)")
    except AssertionError:
        c.ok(True, "CONFIRMED without OBSERVED evidence is rejected by the type")
    try:
        ConfirmResult(candidate_id="x", evidence_kind_in="k", verification_readiness_in="r",
                      sink_at="a", sink_label="l", verdict=Verdict.REFUTED,
                      headline_strength=EvidenceStrength.UNDETERMINED,
                      refutation_evidence={"r": 1}).validate()
        c.ok(False, "REFUTED with undetermined strength must raise (false-REFUTED guard)")
    except AssertionError:
        c.ok(True, "REFUTED backed by 'undetermined' is rejected by the type")

    # ---- 2. FALSE-REFUTED on sink_only constant-url classifier ----------------
    #    looks like a constant url, but actually contains request-derived input.
    c.ok(_is_constant_url_arg("window.location.replace(environment.hostServer + '/profile')"),
         "genuinely-constant nav arg -> classified constant (REFUTE-eligible)")
    c.ok(not _is_constant_url_arg("location.replace(location.search + '/profile')"),
         "request-derived nav arg (location.search) -> NOT constant (must not REFUTE)")
    r = confirm(_fake_cand(code="location.replace(location.search)"), ctx)
    c.ok(r.verdict != Verdict.REFUTED,
         f"url sink with location.search is not REFUTED (got {r.verdict.value})")
    r2 = confirm(_fake_cand(code="window.location.replace(environment.hostServer + '/profile')"), ctx)
    c.ok(r2.verdict == Verdict.REFUTED and r2.refutation_evidence is not None,
         "constant-config nav arg IS REFUTED with positive evidence")

    # ---- 3. sink_only is NEVER called 'safe' ----------------------------------
    r3 = confirm(_fake_cand(sink={"family": "html", "label": "innerHTML =",
                                  "code": "el.innerHTML = mystery", "at": "app/y.ts:1:1",
                                  "needs_contexts": ["html"]}), ctx)
    c.ok(r3.verdict == Verdict.INCONCLUSIVE and "not" in (r3.blocker or "").lower(),
         "dangerous html sink with unknown source -> INCONCLUSIVE, explicitly not 'safe'")

    # ---- 4. SANITIZER soundness: single-pass bypassable, recursive sound ------
    if juice_shop:
        import os
        probe = sanitizers.probe_installed(
            juice_shop, "sanitize-html",
            [{"name": "single", "mode": "single", "payload": NESTED_BYPASS},
             {"name": "recursive", "mode": "recursive", "payload": NESTED_BYPASS}])
        if probe:
            single = next(p for p in probe if p["name"] == "single")
            rec = next(p for p in probe if p["name"] == "recursive")
            c.ok(single["survives"], "sanitize-html single-pass: nested payload SURVIVES (bypassable)")
            c.ok(not rec["survives"], "sanitize-html recursive: nested payload KILLED (sound) -- "
                 "tool would NOT call the recursive path live (no false CONFIRMED)")

    # ---- 5. OPAQUE transform resolver: jwtDecode is transport, not sanitizer --
    if juice_shop:
        import os
        fe = os.path.join(juice_shop, "frontend")
        pj = transforms.probe_jwt_decode(fe)
        c.ok(bool(pj) and pj.get("preserved_verbatim"),
             "jwt-decode proven transport (payload returns verbatim), not a sanitizer")

    # ---- 6. RUNTIME oracle must not FALSE-POSITIVE on a benign page -----------
    if live:
        oracle = BrowserOracle(target, allow)
        benign = oracle.observe("/#/search?q=" + "just-a-harmless-search", settle_ms=2500)
        c.ok(not benign["executed"],
             f"oracle on benign ?q= search -> no execution (no false CONFIRMED); dialogs={benign['dialogs']}")
        # and the real payload DOES fire (true positive, as a control on the control)
        import urllib.parse
        pos = oracle.observe("/#/search?q=" + urllib.parse.quote(MARKER, safe=""), settle_ms=3000)
        c.ok(pos["executed"], "oracle on real payload -> execution observed (true positive)")

    # ---- 7. FALSE-REFUTED on a live bug: the 'looks blocked but isn't' case ---
    #    naive iframe is stripped by the server sanitizer; a naive tool might REFUTE the
    #    stored-XSS. Prove the tool instead finds the single-pass bypass and CONFIRMS.
    if live and juice_shop:
        # submit naive payload, show it's stripped (would mislead a naive confirmer)
        rr = ctx.api.submit_feedback(MARKER)
        stored_naive = rr[1]["data"]["comment"] if isinstance(rr[1], dict) and rr[1].get("data") else rr[1]
        c.ok(stored_naive == "", "naive iframe payload is stripped by server (a naive tool would false-REFUTE)")
        rr2 = ctx.api.submit_feedback(NESTED_BYPASS)
        stored_bypass = rr2[1]["data"]["comment"] if isinstance(rr2[1], dict) and rr2[1].get("data") else rr2[1]
        c.ok(MARKER in (stored_bypass or ""),
             "tool's nested payload survives (it does NOT false-REFUTE the live stored-XSS)")

    # ---- 8. TOKEN ATTRIBUTION: a dialog from a DIFFERENT payload must not confirm --------
    #    Store feedback carrying token A; observe the about page expecting an unrelated token B.
    #    Token A WILL fire, but the oracle must NOT report executed for B (no cross-contamination
    #    false-CONFIRMED). This is the Stage-3 soundness property.
    if live:
        from .runtime import nested_bypass_payload as _nbp, make_token as _mt
        nested_bypass_payload, make_token = _nbp, _mt
        tokA = make_token("contamA"); tokB = make_token("contamB-never-stored")
        ctx.api.submit_feedback(nested_bypass_payload(tokA))
        oracle = BrowserOracle(target, allow)
        res = oracle.observe("/#/about", settle_ms=5000, advance_gallery=True, expect=tokB)
        fired_A = any(tokA in d for d in res["dialogs"])
        c.ok(not res["executed"],
             f"expecting token B (never stored) -> NOT executed, even though token A fired "
             f"(fired_A={fired_A}); no cross-contamination false-CONFIRMED")

    # ---- N. SERVER-SIDE false-CONFIRMED resistance ----------------------------
    #    Every server-side strategy (SQLi/SSTI/NoSQL/XXE/SSRF/IDOR/auth/redirect) must be unable
    #    to return CONFIRMED without a LIVE observed signal. Run each against an OFFLINE context
    #    and assert it degrades to INCONCLUSIVE (STRONG_STATIC) -- never CONFIRMED. A CONFIRMED
    #    here would mean the strategy can claim an exploit it never observed.
    from .contract import Candidate as _Cand
    offline_ctx = Context(base=target, allow=allow, juice_root=juice_shop, live=False)
    _server_cases = [
        ("server_injection", "routes/login.ts:34", "sqli", "sequelize.query(string-built SQL)"),
        ("server_injection", "routes/search.ts:23", "sqli", "sequelize.query(string-built SQL)"),
        ("server_injection", "routes/userProfile.ts:65", "ssti", "eval(username template expr)"),
        ("server_injection", "routes/updateProductReviews.ts:18", "nosqli", "reviewsCollection.update"),
        ("server_injection", "routes/fileUpload.ts:76", "xxe", "parseXmlString(uploaded XML)"),
        ("server_injection", "routes/profileImageUrlUpload.ts:24", "ssrf", "fetch(req.body.imageUrl)"),
        ("access_control", "routes/basket.ts:19", "idor", "BasketModel.findOne({where:{id}})"),
        ("broken_auth", "data/static/users.yml:3", "weak_credential", "seeded weak password"),
        ("broken_auth", "routes/changePassword.ts:40", "missing_current_password", "change-password no current"),
        ("broken_auth", "lib/insecurity.ts:52", "forged_jwt", "JWT verified with public key, no alg allowlist"),
        ("open_redirect", "lib/insecurity.ts:136", "open_redirect", "isRedirectAllowed: url.includes"),
    ]
    all_safe = True
    for ek, at, fam, lbl in _server_cases:
        cand = _Cand({"candidate_id": f"SELFTEST-{fam}", "evidence_kind": ek, "engine": "serverside-flow-1",
                      "schema_version": "1.0", "verification_readiness": "high", "vuln_class": ek,
                      "sink": {"family": fam, "label": lbl, "at": at, "code": "", "vuln_class": ek},
                      "source": {"at": at, "kind": "test", "expression": "test"},
                      "opacity_detail": {}, "suggested_injection": {}, "framework_context": {}})
        r = confirm(cand, offline_ctx)
        if r.verdict == Verdict.CONFIRMED:
            all_safe = False
            c.ok(False, f"server-side {fam} returned CONFIRMED with NO live target (false-CONFIRMED!)")
    c.ok(all_safe, "no server-side strategy confirms without a live observed signal (offline -> INCONCLUSIVE)")

    #    DoS holds must never be CONFIRMED (they are cataloged, not detonated).
    dos_safe = True
    for at, fam in [("routes/b2bOrder.ts:23", "code_injection"), ("routes/fileUpload.ts:108", "dos"),
                    ("lib/xml.ts:36", "dos")]:
        cand = _Cand({"candidate_id": "SELFTEST-dos", "evidence_kind": "server_injection",
                      "engine": "serverside-flow-1", "schema_version": "1.0", "verification_readiness": "medium",
                      "sink": {"family": fam, "label": "dos sink", "at": at, "code": "", "vuln_class": "server_injection"},
                      "source": {"at": at, "kind": "test", "expression": "test"},
                      "opacity_detail": {}, "suggested_injection": {}, "framework_context": {}})
        if confirm(cand, offline_ctx).verdict == Verdict.CONFIRMED:
            dos_safe = False
    c.ok(dos_safe, "DoS sinks are never CONFIRMED by the harness (cataloged, not detonated)")

    #    Promoted discovered-sink provers must not confirm without a live observed differential:
    #    offline they fall back to the held INCONCLUSIVE shape, never CONFIRMED. This traps every
    #    promote-a-shape path ($where NoSQL on trackOrder + showProductReviews; forged alg:none JWT)
    #    the same way the generic server-side sweep above does.
    promoted_safe = True
    _promoted = [
        ("routes/trackOrder.ts:35", "mongo_where", "nosqli", "$where sink"),
        ("routes/showProductReviews.ts:36", "mongo_where", "nosqli", "$where sink"),
        ("lib/insecurity.ts:55", "jwt_verify_publickey", "forged_jwt", "jwt verified with public key"),
    ]
    for at, sigv, fam, lbl in _promoted:
        cand = _Cand({"candidate_id": "SELFTEST-promoted", "evidence_kind": "discovered_sink",
                      "engine": "serverside-flow-1", "schema_version": "1.0",
                      "verification_readiness": "high", "signature": sigv,
                      "triage": "where_injection",
                      "sink": {"family": fam, "label": lbl, "at": at, "code": "",
                               "vuln_class": "server_injection"},
                      "source": {"at": at, "kind": "test", "expression": "test"},
                      "opacity_detail": {}, "suggested_injection": {}, "framework_context": {}})
        if confirm(cand, offline_ctx).verdict == Verdict.CONFIRMED:
            promoted_safe = False
    c.ok(promoted_safe, "promoted provers ($where NoSQL, forged alg:none JWT) never CONFIRM without a "
                        "live differential (offline -> held INCONCLUSIVE)")

    print(f"\nSELFTEST: {c.passed} passed, {c.failed} failed")
    return c.failed == 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sinkconfirm.selftest")
    ap.add_argument("--target", default="http://localhost:3000")
    ap.add_argument("--juice-shop", default=None)
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args(argv)
    live = False
    if not args.offline:
        try:
            Allowlist().check(args.target)
            import urllib.request
            op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            live = op.open(args.target.rstrip("/") + "/", timeout=8).status == 200
        except Exception:
            live = False
    ok = run(args.target, args.juice_shop, live)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
