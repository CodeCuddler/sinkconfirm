"""
cli.py -- orchestrate Stage-2 confirmation.

    python -m sinkconfirm --candidates <candidates.jsonl> --juice-shop <dir> \
        --target http://localhost:3000 -o results.jsonl

Order of work is driven by the ENRICHED distribution: readiness high -> medium -> low ->
minimal (which, for this corpus, is exactly fully_modeled -> opaque -> source_lost ->
sink_only).  Offline runs still produce honest INCONCLUSIVE/REFUTED with the static layer.
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
import urllib.request

from . import __version__
from .authz import Allowlist, AuthorizationError
from .contract import load_candidates, load_touchpoints, bucket, ContractError
from .result import dump_jsonl, Verdict
from .strategies import Context, confirm
from . import reporter
from . import sanitizers, transforms
from . import target as targetmod

READINESS_ORDER = {"high": 0, "medium": 1, "low": 2, "minimal": 3}


def _dict_to_result(d):
    from .result import ConfirmResult, Verdict, EvidenceStrength, Evidence
    return ConfirmResult(
        candidate_id=d["candidate_id"], evidence_kind_in=d["evidence_kind_in"],
        verification_readiness_in=d["verification_readiness_in"], sink_at=d["sink_at"],
        sink_label=d["sink_label"], verdict=Verdict(d["verdict"]),
        headline_strength=EvidenceStrength(d["headline_strength"]),
        evidence=[Evidence(EvidenceStrength(e["strength"]), e["kind"], e["detail"], e.get("data", {}))
                  for e in d.get("evidence", [])],
        poc=d.get("poc"), refutation_evidence=d.get("refutation_evidence"),
        blocker=d.get("blocker"), strategy=d.get("strategy", ""), notes=d.get("notes", ""))


def _isolated_worker(cand_raw, cfg, q):
    """Run one candidate's confirmation in a child process and return its result dict.
    Isolation means a hung browser step is killed by the parent without stalling the pass."""
    try:
        from .contract import Candidate
        from .authz import Allowlist
        from .strategies import Context, confirm
        allow = Allowlist(hosts=set(cfg["hosts"]))
        ctx = Context(base=cfg["base"], allow=allow, juice_root=cfg["juice_root"],
                      live=cfg["live"], engines=cfg["engines"])
        r = confirm(Candidate(cand_raw), ctx)
        q.put(r.to_dict())
    except Exception as e:  # pragma: no cover
        q.put({"__error__": f"{type(e).__name__}: {e}"})

# Non-default build tweaks required to run the target in a network-restricted sandbox.
# Surfaced in every verdict's provenance so later reproduction cannot silently diverge.
BUILD_CAVEATS = [
    "Angular CLI Node-version gate lowered 22.22.3 -> 22.22.0 (patch-level only)",
    "VT323 font self-hosted (frontend/src/assets/public/fonts/VT323-Regular.ttf + local "
    "@font-face in styles.scss) instead of Google Fonts -- app needs zero network access "
    "to fonts.googleapis.com/fonts.gstatic.com; default Angular optimization restored",
    "Cypress binary download skipped (CYPRESS_INSTALL_BINARY=0; test-only dep)",
]


def build_provenance(args, ctx, live) -> dict:
    prov = {
        "tool": "sinkconfirm",
        "tool_version": __version__,
        "target": args.target if live else None,
        "live_runtime": live,
        "offline": args.offline,
        "browser_engines": ctx.engines if live else [],
        "engine_note": ("CONFIRMED verdicts are scoped to the engine(s) that observed them; "
                        "engines absent here are NOT tested, not refuted"),
        "oracle": "Playwright headless, dialog+sentinel execution detection" if live else None,
        "identities": ["anonymous", "user", "admin(authorized seed)"] if live else [],
        "build_caveats": BUILD_CAVEATS if args.juice_shop else [],
        "reset_between_candidates": bool(live and args.reset_between and args.juice_shop),
        "pinned_versions": {},
    }
    if ctx.node_modules:
        prov["pinned_versions"]["sanitize-html"] = sanitizers.pin_version(ctx.node_modules, "sanitize-html")
    if ctx.frontend_dir:
        import os as _os
        fj = _os.path.join(ctx.frontend_dir, "node_modules", "jwt-decode", "package.json")
        try:
            prov["pinned_versions"]["jwt-decode"] = json.load(open(fj)).get("version")
        except Exception:
            pass
    return prov


def target_is_live(base: str) -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        r = opener.open(base.rstrip("/") + "/", timeout=8)
        return r.status == 200
    except Exception:
        return False


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sinkconfirm")
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--touchpoints", default=None)
    ap.add_argument("--juice-shop", default=None, help="path to juice-shop/ (for dep pinning + builds)")
    ap.add_argument("--target", default="http://localhost:3000")
    ap.add_argument("--allow-host", action="append", default=[], help="extra authorized host(s)")
    ap.add_argument("--offline", action="store_true", help="skip all runtime, static layer only")
    ap.add_argument("--engines", default="auto",
                    help="comma-sep browser engines (chromium,firefox,webkit) or 'auto' to detect")
    ap.add_argument("--per-candidate-timeout", type=int, default=120,
                    help="hard seconds per candidate; a hang is recorded INCONCLUSIVE(timeout) and the "
                         "run continues (0 disables). Guarantees the pass terminates.")
    ap.add_argument("--isolate", action="store_true",
                    help="run each candidate in its own killable child process so a hung browser step "
                         "is terminated (reliable timeout even inside Playwright). Recommended for full runs.")
    ap.add_argument("--reset-between", dest="reset_between", action="store_true", default=True,
                    help="reset Juice Shop (kill, delete sqlite, relaunch, wait for health) before EACH "
                         "candidate, not just once at the start of the run (default: on for live runs). "
                         "This is what stops one candidate's feedback/users/sessions from contaminating or "
                         "burying the next one's observation.")
    ap.add_argument("--no-reset-between", dest="reset_between", action="store_false",
                    help="disable per-candidate reset; reset once at process start only (old behavior, "
                         "faster but reintroduces cross-candidate state accumulation).")
    ap.add_argument("--reset-timeout", type=int, default=90,
                    help="max seconds to wait for Juice Shop to come back up after a reset.")
    ap.add_argument("-o", "--out", default="results.jsonl")
    ap.add_argument("--only", default=None, help="comma-sep candidate_ids to run")
    args = ap.parse_args(argv)

    try:
        cands = load_candidates(args.candidates)
    except ContractError as e:
        print(f"CONTRACT ERROR (failing closed): {e}", file=sys.stderr)
        return 2

    if args.only:
        wanted = set(args.only.split(","))
        cands = [c for c in cands if c.id in wanted]

    # authorization scoping
    allow = Allowlist(hosts={"localhost", "127.0.0.1", "::1", *args.allow_host})
    live = False
    if not args.offline:
        try:
            allow.check(args.target)
        except AuthorizationError as e:
            print(f"AUTHORIZATION: {e}\n -> continuing OFFLINE (static layer only).", file=sys.stderr)
            args.offline = True
        if not args.offline:
            live = target_is_live(args.target)
            if not live:
                print(f"NOTE: target {args.target} not reachable; running static layer only.", file=sys.stderr)

    engines = []
    if live:
        from .runtime import BrowserOracle
        if args.engines == "auto":
            engines = BrowserOracle.available_engines()
        else:
            want = [e.strip() for e in args.engines.split(",") if e.strip()]
            avail = set(BrowserOracle.available_engines())
            engines = [e for e in want if e in avail]
        print(f"NOTE: browser engines available for confirmation: {engines or '(none)'}", file=sys.stderr)

    ctx = Context(base=args.target, allow=allow, juice_root=args.juice_shop, live=live, engines=engines)

    prov = build_provenance(args, ctx, live)
    cands.sort(key=lambda c: READINESS_ORDER.get(c.readiness, 9))

    import signal
    from .result import ConfirmResult, EvidenceStrength

    class _Timeout(Exception):
        pass

    cfg = {"base": args.target, "hosts": list(allow.hosts), "juice_root": args.juice_shop,
           "live": live, "engines": engines}

    def _timeout_result(c, t, how):
        return ConfirmResult.inconclusive(
            c, blocker=f"runtime confirmation exceeded the {t}s per-candidate cap ({how}); recorded as a "
            "timeout so the pass completes. Re-run in isolation (--only) to confirm. NOT a safety conclusion.",
            strength=EvidenceStrength.UNDETERMINED, strategy="timeout")

    def _confirm_isolated(c):
        import multiprocessing as mp
        ctxmp = mp.get_context("spawn")
        q = ctxmp.Queue()
        p = ctxmp.Process(target=_isolated_worker, args=(c.raw, cfg, q))
        p.start()
        p.join(args.per_candidate_timeout or None)
        if p.is_alive():
            p.terminate(); p.join(5)
            if p.is_alive():
                p.kill()
            return _timeout_result(c, args.per_candidate_timeout, "child process killed")
        try:
            d = q.get_nowait()
        except Exception:
            return _timeout_result(c, args.per_candidate_timeout, "no result from child")
        if "__error__" in d:
            return ConfirmResult.inconclusive(c, blocker=f"isolated worker error: {d['__error__']}",
                                              strategy="error")
        return _dict_to_result(d)

    def _confirm_bounded(c):
        """Hard wall-clock cap per candidate. --isolate uses a killable child process (reliable even
        for Playwright-internal hangs); otherwise a SIGALRM cap (works for API/network hangs)."""
        t = args.per_candidate_timeout
        if not live or not t:
            return confirm(c, ctx)
        if args.isolate:
            return _confirm_isolated(c)
        def _alarm(signum, frame):
            raise _Timeout()
        old = signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(t)
        try:
            return confirm(c, ctx)
        except _Timeout:
            return _timeout_result(c, t, "SIGALRM")
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)

    def _reset_before(c):
        """Stop/wipe/relaunch Juice Shop before this candidate. On failure to come back up,
        don't silently fall through to a stale server -- return an INCONCLUSIVE with a named
        blocker and let the caller skip confirm() for this candidate."""
        info = targetmod.reset_target(args.juice_shop, args.target, timeout=args.reset_timeout)
        print(f"  [reset] candidate={c.id} ok={info['ok']} elapsed={info['elapsed_s']}s "
              f"db_removed={info.get('db_removed')}", file=sys.stderr)
        return info

    results = []
    do_reset = live and args.reset_between and bool(args.juice_shop)
    if live and args.reset_between and not args.juice_shop:
        print("NOTE: --reset-between requested but --juice-shop not given; cannot reset "
              "(no path to the server to stop/relaunch). Continuing WITHOUT per-candidate reset.",
              file=sys.stderr)
    for c in cands:
        if do_reset:
            info = _reset_before(c)
            if not info["ok"]:
                r = ConfirmResult.inconclusive(
                    c, blocker=f"Juice Shop did not come back up after per-candidate reset "
                    f"(waited {info['elapsed_s']}s, cap {args.reset_timeout}s); this candidate was "
                    "NOT tested against live state and this is NOT a safety conclusion. Re-run with "
                    "--only once the target is healthy, or raise --reset-timeout.",
                    strength=EvidenceStrength.UNDETERMINED, strategy="reset_failed")
                r.provenance = dict(prov, reset=info)
                results.append(r)
                print(f"  [{r.verdict.value:12}] {r.headline_strength.value:13} {c.id:16} "
                      f"{c.evidence_kind:22} {c.sink_label}  <- {r.strategy}")
                continue
        else:
            info = None
        r = _confirm_bounded(c)
        # strategy=="error" is NEVER a verdict -- confirm()'s own try/except (strategies.py)
        # only produces it when a strategy function raised, not when it concluded anything
        # about the sink. In this harness every single occurrence traced back to the same
        # root cause: a route that needs the DB layer (captcha generation, which inserts a
        # row) got hit in a narrow window after reset_target() declared the target healthy
        # but before that specific subsystem had settled -- e.g. "TypeError: string indices
        # must be integers, not 'str'" from a captcha endpoint that returned a non-JSON body
        # once, then a dict on the very next call. Retrying unconditionally on strategy=="error"
        # is safe precisely because it can never turn a REAL verdict into a retry -- only an
        # exception. If it fails twice, that's reported honestly, not papered over.
        if do_reset and r.strategy == "error":
            print(f"  [retry] candidate={c.id} strategy raised ({(r.blocker or '')[:70]}...); "
                  "resetting and retrying once", file=sys.stderr)
            info = _reset_before(c)
            if info["ok"]:
                r = _confirm_bounded(c)
            else:
                r.notes = (r.notes or "") + " | retry's own reset also failed to come back up"
        r.provenance = dict(prov)  # stamp per-verdict provenance (auditable, reproducible)
        if info is not None:
            r.provenance["reset"] = info
        results.append(r)
        print(f"  [{r.verdict.value:12}] {r.headline_strength.value:13} {c.id:16} "
              f"{c.evidence_kind:22} {c.sink_label}  <- {r.strategy}")

    dump_jsonl(results, args.out)
    # auditable, human-inspectable companion artifact
    md_path = args.out.rsplit(".", 1)[0] + ".md"
    with open(md_path, "w") as fh:
        fh.write(reporter.to_markdown(results, prov))
    print(f"wrote auditable view -> {md_path}")

    # summary
    by_v = collections.Counter(r.verdict.value for r in results)
    by_vs = collections.Counter((r.verdict.value, r.headline_strength.value) for r in results)
    print("\n=== SUMMARY ===")
    print("verdicts:", dict(by_v))
    print("verdict x strength:")
    for k in sorted(by_vs):
        print(f"   {k[0]:12} {k[1]:13} {by_vs[k]}")
    print(f"\nwrote {len(results)} results -> {args.out}")
    print("live runtime:", live, "| offline:", args.offline)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
