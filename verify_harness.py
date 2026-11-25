#!/usr/bin/env python3
"""
verify_harness.py -- attack your own HANDOFF. Prove the tarball is internally consistent.

`sinkconfirm/selftest.py` attacks the *tool* (can it be forced into a false CONFIRMED /
false REFUTED?). This script attacks the *handoff*: given nothing but the extracted tarball,
is every frozen artifact still mutually consistent and contract-valid -- BEFORE a new session
trusts any number in it or builds on top of it?

Every cross-session reader (including an AI with zero memory of the sessions that produced the
tarball) otherwise has to re-derive these facts by hand to know the handoff holds together.
This mechanizes that into one offline command with a hard PASS/FAIL:

  CHECK 1  CONTRACT      every frozen result re-validates through ConfirmResult.validate()
                         -- the no-false-CONFIRMED / no-false-REFUTED invariants still hold.
  CHECK 2  TALLY         the summed verdict tally equals MANIFEST.json's declared tally, and
                         each per-lab `confirmed` count equals that lab's frozen CONFIRMEDs.
  CHECK 3  SCOREBOARD    scoreboard.py regenerates CONSOLIDATED_SCOREBOARD.md byte-identical to
                         the committed copy -- the human-readable ledger is the honest render.
  CHECK 4  BIJECTION     for every corpus that ships a candidates.jsonl, the result set and the
                         candidate set are the SAME ids (no orphan verdict, no dropped candidate).
  CHECK 5  SELFTEST      the dependency-free offline self-attack checks still pass.
  CHECK 6  DETERMINISM   (opt-in, `--deep`) re-run each Stage-1 generator against the source tree
                         and assert the regenerated candidates are IDENTICAL (ids + full records)
                         to the frozen candidates.jsonl -- the content-hash IDs really are stable,
                         so the frozen input is reproducible and not a black box.

Checks 1-5 are OFFLINE and need no node_modules, no running target, no network: they read only
files already in the tarball plus the project's own Python. CHECK 6 is opt-in because it needs
the Stage-1 generator deps (tree-sitter) installed and the juice-shop source present; when those
are absent it reports SKIPPED (not a failure), since it is an optional deep check. Exit code is 0
iff every check that ran passed, so this is safe to wire into a handoff gate or a pre-tarball step.

    python3 verify_harness.py            # checks 1-5 (fast, zero-dependency)
    python3 verify_harness.py --deep     # + CHECK 6 candidate-regeneration determinism
    python3 verify_harness.py --verbose  # + per-corpus detail
"""
from __future__ import annotations

import argparse
import collections
import difflib
import importlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
SINKCONFIRM = os.path.join(ROOT, "sinkconfirm")
MANIFEST = os.path.join(ROOT, "MANIFEST.json")

# The canonical corpora and the KNOWN_VULNS table are owned by scoreboard.py; import them so
# this verifier can never drift from the real corpus list (add a corpus there, it is checked here).
sys.path.insert(0, SINKCONFIRM)
scoreboard = importlib.import_module("scoreboard")
_result = importlib.import_module("sinkconfirm.result")
ConfirmResult = _result.ConfirmResult
Evidence = _result.Evidence
Verdict = _result.Verdict
EvidenceStrength = _result.EvidenceStrength

# Corpora that ship a Stage-1/1b candidates.jsonl (so a results<->candidates bijection is checkable).
# The vlab targets are confirmed via vlab-integration/*_confirm.py, not the candidate pipeline, so
# they ship a results file but no candidates.jsonl -- bijection does not apply to them.
CANDIDATE_FILES = {
    "sample_results/results.jsonl": "candidates/juice-shop-frontend/candidates.jsonl",
    "sample_results/results.serverside.jsonl": "candidates/juice-shop-serverside/candidates.jsonl",
}

# For CHECK 6 (--deep): each Stage-1 generator, how to invoke it, and the frozen candidates it must
# reproduce byte-for-byte. argv is relative to ROOT; the generator writes candidates.jsonl into the
# -o output dir. (label, [argv...], output-dir flag + value appended at run time, frozen path)
GENERATORS = [
    {"label": "frontend (ast-flow-1)",
     "argv": ["sinkaudit-stage1/sinkaudit.py", "juice-shop/frontend/src"],
     "frozen": "candidates/juice-shop-frontend/candidates.jsonl"},
    {"label": "server-side (serverside-flow-1)",
     "argv": ["sinkaudit-stage1b/sinkaudit_serverside.py", "juice-shop"],
     "frozen": "candidates/juice-shop-serverside/candidates.jsonl"},
]


class Report:
    def __init__(self, verbose: bool):
        self.verbose = verbose
        self.failed = 0
        self.checks = 0
        self.skipped = 0

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks += 1
        mark = "PASS" if ok else "FAIL"
        if not ok:
            self.failed += 1
        line = f"  [{mark}] {name}"
        if detail and (self.verbose or not ok):
            line += f"\n         {detail}"
        print(line)
        return ok

    def skip(self, name: str, reason: str) -> None:
        """A check that could not run (missing optional dep / source). Not a failure."""
        self.skipped += 1
        print(f"  [SKIP] {name}\n         {reason}")

    def info(self, msg: str) -> None:
        if self.verbose:
            print(f"         {msg}")


def _rebuild(d: dict) -> ConfirmResult:
    """Reconstruct a ConfirmResult from its serialized dict (same shape to_dict() emits)."""
    ev = [Evidence(strength=EvidenceStrength(e["strength"]), kind=e["kind"],
                   detail=e["detail"], data=e.get("data", {})) for e in d.get("evidence", [])]
    return ConfirmResult(
        candidate_id=d["candidate_id"], evidence_kind_in=d.get("evidence_kind_in", ""),
        verification_readiness_in=d.get("verification_readiness_in", ""),
        sink_at=d.get("sink_at", ""), sink_label=d.get("sink_label", ""),
        verdict=Verdict(d["verdict"]), headline_strength=EvidenceStrength(d["headline_strength"]),
        evidence=ev, poc=d.get("poc"), refutation_evidence=d.get("refutation_evidence"),
        blocker=d.get("blocker"), notes=d.get("notes", ""), strategy=d.get("strategy", ""),
        provenance=d.get("provenance", {}))


def _load_jsonl(path: str) -> list[dict] | None:
    if not os.path.exists(path):
        return None
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


# ---- CHECK 1: contract validity + per-corpus tally ------------------------------------------
def check_contract(rep: Report):
    """Re-run ConfirmResult.validate() on every frozen record. Returns (grand, per_app, per_corpus)."""
    print("CHECK 1 -- CONTRACT: every frozen verdict re-validates under the honesty invariants")
    grand = collections.Counter()
    per_app = collections.Counter()
    per_corpus = {}
    for corp in scoreboard.CORPORA:
        rel = corp["default"]
        path = os.path.join(SINKCONFIRM, rel)
        rows = _load_jsonl(path)
        if rows is None:
            rep.check(f"{rel}: present", False, f"results file not found at {path}")
            per_corpus[rel] = None
            continue
        tally = collections.Counter()
        bad = []
        for i, d in enumerate(rows, 1):
            try:
                r = _rebuild(d)
                r.validate()
                tally[d["verdict"]] += 1
            except Exception as e:  # noqa: BLE001 -- any failure is a contract violation to report
                bad.append(f"line {i} ({d.get('candidate_id', '?')}): {e}")
        ok = not bad
        detail = (f"{len(rows)} records  C={tally['CONFIRMED']} R={tally['REFUTED']} "
                  f"I={tally['INCONCLUSIVE']}")
        if bad:
            detail += "  VIOLATIONS: " + " | ".join(bad[:5])
        rep.check(f"{corp['app']:10s} {rel}", ok, detail)
        if ok:
            grand.update(tally)
            per_app[corp["app"]] += tally["CONFIRMED"]
            per_corpus[rel] = tally
    print(f"         => grand tally C={grand['CONFIRMED']} R={grand['REFUTED']} "
          f"I={grand['INCONCLUSIVE']} (n={sum(grand.values())})")
    return grand, per_app, per_corpus


# ---- CHECK 2: MANIFEST agreement ------------------------------------------------------------
def check_manifest(rep: Report, grand: collections.Counter, per_app: collections.Counter):
    print("CHECK 2 -- TALLY: the frozen results agree with MANIFEST.json's declared numbers")
    try:
        man = json.load(open(MANIFEST))
    except Exception as e:  # noqa: BLE001
        rep.check("MANIFEST.json loads", False, str(e))
        return
    declared = man.get("verdict_tally_after_this_round", {})
    for k in ("CONFIRMED", "REFUTED", "INCONCLUSIVE"):
        rep.check(f"grand {k}: results={grand[k]} == MANIFEST={declared.get(k)}",
                  grand[k] == declared.get(k),
                  f"results say {grand[k]}, MANIFEST says {declared.get(k)}")
    rep.check(f"grand total: results={sum(grand.values())} == MANIFEST={declared.get('total')}",
              sum(grand.values()) == declared.get("total"))
    # per-lab coverage: each lab's declared `confirmed` must equal its frozen CONFIRMEDs
    cov = declared.get("per_lab_coverage", {})
    for app, cnt in sorted(per_app.items()):
        dec = cov.get(app, {}).get("confirmed")
        rep.check(f"per-lab {app}: confirmed results={cnt} == MANIFEST={dec}",
                  cnt == dec, f"results say {cnt}, MANIFEST per_lab_coverage says {dec}")
    # and the all_labs rollup, if present
    if "all_labs" in cov:
        rep.check(f"all_labs confirmed == sum(per-lab) ({sum(per_app.values())})",
                  cov["all_labs"].get("confirmed") == sum(per_app.values()))


# ---- CHECK 3: scoreboard reproduces byte-identical ------------------------------------------
def check_scoreboard(rep: Report):
    print("CHECK 3 -- SCOREBOARD: CONSOLIDATED_SCOREBOARD.md is the honest render of the results")
    committed = os.path.join(SINKCONFIRM, "CONSOLIDATED_SCOREBOARD.md")
    tmp = os.path.join(SINKCONFIRM, ".scoreboard.verify.md")
    if not os.path.exists(committed):
        rep.check("committed scoreboard present", False, committed)
        return
    try:
        # run scoreboard.py in its own dir so its default relative paths resolve
        proc = subprocess.run([sys.executable, "scoreboard.py", "-o", os.path.basename(tmp)],
                              cwd=SINKCONFIRM, capture_output=True, text=True, timeout=120)
    except Exception as e:  # noqa: BLE001
        rep.check("scoreboard.py runs", False, str(e))
        return
    if proc.returncode != 0:
        rep.check("scoreboard.py runs", False, proc.stderr.strip()[:300])
        return
    try:
        regen = open(tmp).read()
        gold = open(committed).read()
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    ok = regen == gold
    detail = "byte-identical"
    if not ok:
        diff = list(difflib.unified_diff(gold.splitlines(), regen.splitlines(),
                                         "committed", "regenerated", lineterm=""))
        detail = f"{len([d for d in diff if d and d[0] in '+-' and d[:2] not in ('++','--')])} differing lines; " \
                 + " / ".join(diff[3:9])
    rep.check("CONSOLIDATED_SCOREBOARD.md == scoreboard.py output", ok, detail)


# ---- CHECK 4: results <-> candidates bijection ----------------------------------------------
def check_bijection(rep: Report):
    print("CHECK 4 -- BIJECTION: every verdict maps to a real candidate, and vice versa")
    for rel_results, rel_cands in CANDIDATE_FILES.items():
        rows = _load_jsonl(os.path.join(SINKCONFIRM, rel_results))
        cands = _load_jsonl(os.path.join(ROOT, rel_cands))
        if rows is None or cands is None:
            rep.check(f"{rel_results} <-> {rel_cands}", False, "a file is missing")
            continue
        rset = collections.Counter(r["candidate_id"] for r in rows)
        cset = collections.Counter(c["candidate_id"] for c in cands)
        dup_r = [k for k, n in rset.items() if n > 1]
        dup_c = [k for k, n in cset.items() if n > 1]
        orphan_results = set(rset) - set(cset)   # a verdict with no candidate
        missing_results = set(cset) - set(rset)  # a candidate with no verdict
        ok = not (orphan_results or missing_results or dup_r or dup_c)
        parts = [f"{len(cset)} candidates / {len(rset)} verdicts"]
        if orphan_results:
            parts.append(f"VERDICTS WITHOUT A CANDIDATE: {sorted(orphan_results)[:5]}")
        if missing_results:
            parts.append(f"CANDIDATES WITHOUT A VERDICT: {sorted(missing_results)[:5]}")
        if dup_r:
            parts.append(f"DUPLICATE VERDICT ids: {dup_r[:5]}")
        if dup_c:
            parts.append(f"DUPLICATE CANDIDATE ids: {dup_c[:5]}")
        rep.check(f"{os.path.basename(rel_results)} <-> {os.path.basename(rel_cands)}",
                  ok, "; ".join(parts))


# ---- CHECK 6: candidate-regeneration determinism (--deep) -----------------------------------
def check_determinism(rep: Report):
    """Re-run each Stage-1 generator and assert it reproduces the frozen candidates exactly."""
    print("CHECK 6 -- DETERMINISM: each Stage-1 generator reproduces the frozen candidates (ids + records)")
    # needs the generator deps (tree-sitter) + the juice-shop source tree
    import importlib.util as _ilu
    missing = [m for m in ("tree_sitter", "tree_sitter_typescript") if _ilu.find_spec(m) is None]
    if missing:
        rep.skip("candidate regeneration",
                 f"Stage-1 deps not installed ({', '.join(missing)}); "
                 f"`pip install -r sinkaudit-stage1/requirements.txt` to enable. "
                 f"(The frozen candidates are still the canonical input; this only re-derives them.)")
        return
    if not os.path.isdir(os.path.join(ROOT, "juice-shop", "frontend", "src")):
        rep.skip("candidate regeneration", "juice-shop source tree not present in this tarball.")
        return

    import tempfile
    for gen in GENERATORS:
        frozen_path = os.path.join(ROOT, gen["frozen"])
        if not os.path.exists(frozen_path):
            rep.check(f"{gen['label']}: frozen candidates present", False, gen["frozen"])
            continue
        tmp = tempfile.mkdtemp(prefix="verify_regen_")
        try:
            argv = [sys.executable] + gen["argv"] + ["-o", tmp]
            proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=300)
            regen_path = os.path.join(tmp, "candidates.jsonl")
            if proc.returncode != 0 or not os.path.exists(regen_path):
                rep.check(f"{gen['label']}: generator runs", False,
                          (proc.stderr or proc.stdout).strip()[:300])
                continue
            frozen = {json.loads(l)["candidate_id"]: json.loads(l)
                      for l in open(frozen_path) if l.strip()}
            regen = {json.loads(l)["candidate_id"]: json.loads(l)
                     for l in open(regen_path) if l.strip()}
            fset, rset = set(frozen), set(regen)
            only_f, only_r = fset - rset, rset - fset
            rec_diffs = [i for i in (fset & rset) if frozen[i] != regen[i]]
            ok = not (only_f or only_r or rec_diffs)
            parts = [f"{len(frozen)} frozen / {len(regen)} regenerated; id-set equal={fset == rset}"]
            if only_f:
                parts.append(f"IN FROZEN ONLY: {sorted(only_f)[:5]}")
            if only_r:
                parts.append(f"IN REGEN ONLY: {sorted(only_r)[:5]}")
            if rec_diffs:
                parts.append(f"RECORD DIFFERS for {len(rec_diffs)}: {rec_diffs[:5]}")
            elif ok:
                parts.append("full-record equality on all ids")
            rep.check(f"{gen['label']} reproduces {os.path.basename(gen['frozen'])}",
                      ok, "; ".join(parts))
        finally:
            # best-effort cleanup of the throwaway regen dir
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


# ---- CHECK 5: offline self-attack suite -----------------------------------------------------
def check_selftest(rep: Report):
    print("CHECK 5 -- SELFTEST: the dependency-free offline self-attack checks still pass")
    try:
        proc = subprocess.run([sys.executable, "-m", "sinkconfirm.selftest", "--offline"],
                              cwd=SINKCONFIRM, capture_output=True, text=True, timeout=120)
    except Exception as e:  # noqa: BLE001
        rep.check("selftest --offline runs", False, str(e))
        return
    tail = (proc.stdout.strip().splitlines() or ["(no output)"])[-1]
    ok = proc.returncode == 0 and "0 failed" in proc.stdout
    rep.check("sinkconfirm.selftest --offline", ok, tail)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="verify_harness.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verbose", "-v", action="store_true", help="print per-corpus detail")
    ap.add_argument("--deep", action="store_true",
                    help="also run CHECK 6: regenerate the Stage-1 candidates and assert "
                         "they match the frozen set (needs tree-sitter + juice-shop source)")
    args = ap.parse_args(argv)

    print("== verify_harness: attack your own handoff (offline, from the tarball alone) ==")
    print(f"root: {ROOT}\n")
    rep = Report(args.verbose)

    grand, per_app, _ = check_contract(rep)
    print()
    check_manifest(rep, grand, per_app)
    print()
    check_scoreboard(rep)
    print()
    check_bijection(rep)
    print()
    check_selftest(rep)
    if args.deep:
        print()
        check_determinism(rep)

    print("\n" + "=" * 70)
    passed = rep.checks - rep.failed
    skip_note = f", {rep.skipped} skipped" if rep.skipped else ""
    print(f"VERIFY_HARNESS: {passed}/{rep.checks} checks passed, {rep.failed} failed{skip_note}")
    if not args.deep:
        print("(run with --deep to also verify Stage-1 candidate-regeneration determinism)")
    if rep.failed:
        print("HANDOFF IS NOT INTERNALLY CONSISTENT -- do not trust the frozen numbers until fixed.")
    else:
        print("Handoff is internally consistent: contract-valid, tally agrees, scoreboard reproduces,")
        print("verdicts and candidates are in bijection, and the self-attack suite holds.")
        if args.deep and not rep.skipped:
            print("Deep check: the frozen candidates regenerate identically from source.")
    return 1 if rep.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
