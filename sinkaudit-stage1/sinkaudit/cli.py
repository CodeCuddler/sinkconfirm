"""CLI + orchestration: PROBE -> OBSERVE -> RETURN, plus query mode on a finished report.

Preserves the v4.5 command surface and adds: --sarif, --ci-summary, --jobs (parallel),
--engine-info, and richer --query filters (--confidence/--min-confidence, --max-hops,
--guard-strength). Output stays deterministic and the touchpoints files stay byte-compatible
with liveprobe.py's --manifest reader.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple

from . import ENGINE, VERSION
from . import tables as T
from .analysis import Analysis, scan_path
from .model import CONFIDENCE_RANK
from .report import (build_records, index_line, public, render_candidates, render_ci,
                     render_detail, render_engine_info, render_index, render_probe, render_sarif,
                     render_summary, render_touchpoints_linked_json)
from .touchpoints import build_touchpoints, render_touchpoints_json, render_touchpoints_txt


# ===========================================================================
# setup
# ===========================================================================
def setup(args) -> Tuple[List[Path], Set[str], dict]:
    T.install_defaults()
    ext = {"add": [], "fp": args.first_party, "tp": args.third_party, "split": args.split_libs,
           "tpsig": args.third_party_sig, "skip_sink": args.skip_sink}
    for spec in args.add_guard:
        T.add_guard(spec); ext["add"].append(("guard", spec))
    for spec in args.add_sink:
        T.add_sink(spec); ext["add"].append(("sink", spec))
    for spec in args.add_source:
        T.add_source(spec); ext["add"].append(("source", spec))
    if args.skip_sink:
        from .analysis import _apply_skip_sink
        _apply_skip_sink(args.skip_sink)
    T.FIRST_PARTY_GLOBS[:] = args.first_party
    T.THIRD_PARTY_GLOBS[:] = args.third_party
    T.SPLIT_LIBS = args.split_libs
    import re
    T.THIRD_PARTY_SIGS[:] = [re.compile(x) for x in args.third_party_sig]
    paths = [Path(args.path_a).resolve()] + ([Path(args.path_b).resolve()] if args.path_b else [])
    for p in paths:
        if not p.exists():
            sys.exit(f"error: {p} does not exist")
    skip = (set(T.DEFAULT_SKIP_DIRS) - set(args.include_dir)) | set(args.skip_dir)
    return paths, skip, ext


def scan_digest(sides: List[Analysis], args, skip_dirs: Set[str]) -> str:
    tree = "\n".join(f"{a.label} {s.name} {s.sha}" for a in sides for s in sorted(a.sources, key=lambda s: s.name))
    skipped = "\n".join(f"{a.label} {k}={v}" for a in sides for k, v in sorted(a.skipped.items()))
    sig = T.tables_signature()
    opts = (f"{args.max_depth}|{not args.keep_noise}|{sorted(skip_dirs)}|{args.only}|{args.first_party}|"
            f"{args.third_party}|{args.split_libs}|{args.third_party_sig}|{args.add_guard}|{args.add_sink}|"
            f"{args.add_source}|{args.skip_sink}")
    return hashlib.sha1(f"{VERSION}\n{ENGINE}\n{tree}\n{skipped}\n{sig}\n{opts}".encode("utf-8")).hexdigest()[:12]


def _other_orphans(sides: List[Analysis]) -> Dict[str, set]:
    if len(sides) != 2:
        return {}
    def names(a):
        out = set()
        for o in a.obs:
            if o.root is not None:
                for c in o.chain[1:-1]:
                    out.add(c.node)
        return out
    return {sides[0].label: names(sides[1]), sides[1].label: names(sides[0])}


# ===========================================================================
# scan
# ===========================================================================
def run_scan(args) -> int:
    paths, skip_dirs, ext = setup(args)
    sides = [scan_path(p, "AB"[i], skip_dirs, args.only, probe_only=args.probe, jobs=args.jobs, ext=ext)
             for i, p in enumerate(paths)]
    ctx: dict = {"sides": sides, "max_sets": args.max_sets, "members": args.members}
    ctx["scan_digest"] = scan_digest(sides, args, skip_dirs)
    ctx["touchpoints"] = build_touchpoints(sides)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write = lambda name, text: (out / name).write_bytes(text.encode("utf-8"))

    if args.probe:
        write("probe.txt", render_probe(ctx))
        write("touchpoints.txt", render_touchpoints_txt(ctx["touchpoints"]))
        write("touchpoints.json", render_touchpoints_json(ctx["touchpoints"]))
        n_same = sum(1 for t in ctx["touchpoints"] if t["same_origin"])
        print(f"wrote {out}/probe.txt  sources={sum(len(a.sources) for a in sides)}  "
              f"units={sum(len(s.units or [s.default]) for a in sides for s in a.sources)}  "
              f"touchpoints={n_same} same-origin ({len(ctx['touchpoints']) - n_same} cross-origin)")
        return 0

    others = _other_orphans(sides)
    findings: List[dict] = []
    inputs: List[dict] = []
    for a in sides:
        fr, ir = build_records(a, others.get(a.label, set()))
        findings += fr
        inputs += ir
    from .model import IMPACT_RANK
    findings.sort(key=lambda r: (r["prio"], r["lane"] != "app", IMPACT_RANK.get(r["impact"], 9),
                                 CONFIDENCE_RANK.get(r["confidence"], 9), r["hops"], r["side"],
                                 r["file"], r["line"], r["col"], r["sink"], r["id"]))
    inputs.sort(key=lambda r: (r["prio"] if r["prio"] else 9, r["lane"] != "app", r["side"], r["file"],
                               r["line"], r["col"], r["label"], r["id"]))
    ctx["findings"], ctx["inputs"] = findings, inputs
    all_recs = [public(r) for r in findings] + [public(r) for r in inputs]
    jsonl = "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in all_recs)
    ctx["report_digest"] = hashlib.sha1(jsonl.encode("utf-8")).hexdigest()[:12]

    # view selection
    lane = args.lane
    lane_note = ""
    if lane == "app" and not any(u.lane == "app" for a in sides for s in a.sources for u in (s.units or [s.default])):
        lane = "all"
        lane_note = ("Every unit was classified third-party; all lanes are shown. "
                     "Use --first-party GLOB to mark your own code.\n")
    in_lane = lambda r: lane == "all" or r["lane"] == lane
    tiers = list(range(1, max(1, min(args.tier, 5)) + 1))
    note = ""
    if not any(r["prio"] in tiers and in_lane(r) for r in findings):
        nxt = next((p for p in range(1, 5) if any(r["prio"] == p and in_lane(r) for r in findings)), None)
        note = f"No {lane} findings in " + ("P1" if tiers == [1] else f"P1..P{tiers[-1]}") + \
               (f"; showing the highest non-empty tier instead (P{nxt})." if nxt else ".")
        if nxt:
            tiers = [nxt]
    view = {"tiers": tiers, "lane": lane, "note": (lane_note + note).rstrip("\n")}

    write("probe.txt", render_probe(ctx))
    write("summary.txt", render_summary(ctx, view))
    write("index.txt", render_index(all_recs))
    write("findings.jsonl", jsonl)
    # Stage-1 hand-off package for a downstream confirmation tool (additional artifact; the
    # existing findings.jsonl/SARIF are unchanged). candidates.jsonl is the machine contract;
    # touchpoints.linked.json links server-reaching strings to the candidates they may feed.
    write("candidates.jsonl", render_candidates(ctx))
    write("touchpoints.linked.json", render_touchpoints_linked_json(ctx))
    write("touchpoints.txt", render_touchpoints_txt(ctx["touchpoints"]))
    write("touchpoints.json", render_touchpoints_json(ctx["touchpoints"]))
    if args.sarif:
        write("findings.sarif", render_sarif(ctx))
    if args.ci_summary:
        write("ci.json", render_ci(ctx))

    def cnt(ln, p):
        return sum(1 for r in findings if r["lane"] == ln and r["prio"] == p)
    n_same = sum(1 for t in ctx["touchpoints"] if t["same_origin"])
    extra = (" +sarif" if args.sarif else "") + (" +ci.json" if args.ci_summary else "")
    print(f"wrote {out}/  app: P1={cnt('app', 1)} P2={cnt('app', 2)} P3={cnt('app', 3)} P4={cnt('app', 4)} | "
          f"third-party: P1={cnt('third-party', 1)} P2={cnt('third-party', 2)} | inputs={len(inputs)} | "
          f"touchpoints={n_same} same-origin | report={ctx['report_digest']}{extra} -> {out}/summary.txt")

    bad = [r for r in findings if (args.lane == "all" or r["lane"] == args.lane or lane == "all")]
    if args.fail_on_priority and any(r["prio"] <= args.fail_on_priority for r in bad):
        return 1
    if args.fail_on_unsanitized and any(r["verdict"] in ("UNSANITIZED", "MISMATCH") for r in bad):
        return 1
    if args.fail_on_confidence:
        order = CONFIDENCE_RANK
        thresh = order.get(args.fail_on_confidence, 0)
        if any(order.get(r["confidence"], 9) <= thresh and r["prio"] <= 2 for r in bad):
            return 1
    return 0


# ===========================================================================
# query
# ===========================================================================
def load_report(d: Path) -> List[dict]:
    fp = d / "findings.jsonl"
    if not fp.exists():
        sys.exit(f"error: {fp} not found - run a scan first")
    return [json.loads(l) for l in fp.read_text(encoding="utf-8").splitlines() if l.strip()]


def run_query(args) -> int:
    recs = load_report(Path(args.query))
    size: Dict[str, int] = {}
    for r in recs:
        if r["type"] == "finding":
            size[r["set"]] = size.get(r["set"], 0) + 1
    low = lambda x: str(x).lower()

    def guard_strength_of(r):
        eff = [g for g in r.get("guards", []) if g.get("effective")]
        if not eff:
            return "none"
        return "strong" if any(g["strength"] == "strong" for g in eff) else "weak"

    def ok(r) -> bool:
        if args.id and args.id not in (r["id"], r.get("set", "")):
            return False
        if args.type and r["type"] != args.type:
            return False
        if args.side and r["side"] != args.side.upper():
            return False
        if args.lane and args.lane != "all" and r["lane"] != args.lane:
            return False
        if args.prio is not None and not (r["prio"] is not None and r["prio"] <= args.prio):
            return False
        if args.verdict and low(r.get("verdict", "")) != low(args.verdict):
            return False
        if args.confidence and r["type"] == "finding" and low(r.get("confidence", "")) != low(args.confidence):
            return False
        if args.min_confidence and r["type"] == "finding":
            if CONFIDENCE_RANK.get(r.get("confidence"), 9) > CONFIDENCE_RANK.get(args.min_confidence, 0):
                return False
        if args.max_hops is not None and r["type"] == "finding" and r.get("hops", 0) > args.max_hops:
            return False
        if args.guard_strength and r["type"] == "finding" and guard_strength_of(r) != args.guard_strength:
            return False
        if args.sink and low(args.sink) not in low(r.get("sink", r.get("label", ""))):
            return False
        if args.input:
            inp = (r["input"]["text"] + " " + r["input"]["label"]) if r.get("input") else \
                (r.get("text", "") + " " + r.get("label", "") if r["type"] == "input" else "")
            if low(args.input) not in low(inp):
                return False
        if args.file and low(args.file) not in low(r["file"]):
            return False
        if args.unit and low(args.unit) not in low(r.get("unit", "")):
            return False
        if args.text and low(args.text) not in low(json.dumps(r, sort_keys=True)):
            return False
        return True

    hits = [r for r in recs if ok(r)]
    lim = args.limit
    out: List[str] = [f"# {len(hits)} match(es)" + (f", showing first {lim}" if len(hits) > lim else "")]
    exact = [r for r in hits if args.id and r["id"] == args.id]
    if exact:
        out.append(render_detail(exact[0], size.get(exact[0].get("set", ""), 0)).rstrip("\n"))
    else:
        for r in hits[:lim]:
            out.append(render_detail(r, size.get(r.get("set", ""), 0)).rstrip("\n") if args.full else index_line(r))
    text = "\n".join(out) + "\n"
    if args.to:
        Path(args.to).write_bytes(text.encode("utf-8"))
        print(f"wrote {args.to} ({len(hits)} matches)")
    else:
        sys.stdout.write(text)
    return 0


# ===========================================================================
# argparse
# ===========================================================================
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sinkaudit",
        description=f"sinkaudit {VERSION} (engine {ENGINE}) - offline AST-based, flow-sensitive "
                    "source-to-sink taint auditor for JS/TS/HTML. A scan writes probe.txt, summary.txt, "
                    "index.txt, findings.jsonl (+optional SARIF/CI); --query looks things up in a report.")
    ap.add_argument("path_a", nargs="?", help="directory or single JS/TS/HTML file")
    ap.add_argument("path_b", nargs="?", help="optional second directory/file to cross-reference")
    ap.add_argument("--engine-info", action="store_true", help="print the analysis engine's capabilities and exit")
    ap.add_argument("--version", action="version", version=f"sinkaudit {VERSION} (engine {ENGINE})")

    g = ap.add_argument_group("output / what is returned")
    g.add_argument("-o", "--out", default="crossref_report", metavar="DIR", help="report directory")
    g.add_argument("--probe", action="store_true", help="recon only: write probe.txt + touchpoints and stop")
    g.add_argument("--lane", choices=["app", "third-party", "all"], default="app",
                   help="lane expanded in summary.txt (default app)")
    g.add_argument("--tier", type=int, default=1, metavar="N", help="expand P1..PN in summary.txt (default 1)")
    g.add_argument("--max-sets", type=int, default=10, help="max sets expanded in summary.txt")
    g.add_argument("--members", type=int, default=2, help="findings listed per set in summary.txt")
    g.add_argument("--sarif", action="store_true", help="also write findings.sarif (SARIF 2.1.0)")
    g.add_argument("--ci-summary", action="store_true", help="also write ci.json (compact machine summary)")

    s = ap.add_argument_group("probe / scope")
    s.add_argument("--only", action="append", default=[], metavar="GLOB",
                   help="analyse only files whose relative path matches/contains GLOB (repeatable)")
    s.add_argument("--skip-dir", action="append", default=[], metavar="NAME", help="also skip directories named NAME")
    s.add_argument("--include-dir", action="append", default=[], metavar="NAME",
                   help="un-skip a default-skipped dir (node_modules, dist, build, .git)")
    s.add_argument("--first-party", action="append", default=[], metavar="GLOB",
                   help="force origin=app for 'path' or 'path#unit' matching GLOB")
    s.add_argument("--third-party", action="append", default=[], metavar="GLOB",
                   help="force origin=vendor for 'path' or 'path#unit' matching GLOB")
    s.add_argument("--split-libs", action="store_true",
                   help="webpack modules importing only relative siblings -> third-party lane")
    s.add_argument("--third-party-sig", action="append", default=[], metavar="REGEX",
                   help="units/files whose code matches REGEX are third-party")

    a = ap.add_argument_group("analysis")
    a.add_argument("--jobs", "-j", type=int, default=1, metavar="N",
                   help="parallel worker processes for parsing+analysis (default 1)")
    a.add_argument("--max-depth", type=int, default=12, help="(reserved) max provenance hops surfaced")
    a.add_argument("--keep-noise", action="store_true", help="(reserved) keep i/j/k/... names")
    a.add_argument("--add-guard", action="append", default=[], metavar="NAME=CTX[,CTX][:weak]",
                   help="register a custom sanitizer, e.g. 'myEscape=html' or 'cleanPath=path:weak'")
    a.add_argument("--add-sink", action="append", default=[], metavar="NAME=CTX[:impact]",
                   help="register a custom call sink, e.g. 'renderRaw=html:high'")
    a.add_argument("--add-source", action="append", default=[], metavar="DOTTED=KIND",
                   help="register a custom source member, e.g. 'config.userInput=storage'")
    a.add_argument("--skip-sink", action="append", default=[], metavar="TEXT",
                   help="drop sinks whose label contains TEXT")

    c = ap.add_argument_group("CI (respect --lane)")
    c.add_argument("--fail-on-priority", type=int, default=0, metavar="N", help="exit 1 if any finding is P1..PN")
    c.add_argument("--fail-on-unsanitized", action="store_true", help="exit 1 if any UNSANITIZED/MISMATCH finding")
    c.add_argument("--fail-on-confidence", choices=["high", "medium", "low"],
                   help="exit 1 only if a P1/P2 finding has at least this confidence")

    q = ap.add_argument_group("query an existing report (no scan)")
    q.add_argument("--query", metavar="DIR", help="report directory to search")
    q.add_argument("--id", help="finding/input id -> full detail; set id -> its members")
    q.add_argument("--prio", type=int, help="priority <= N")
    q.add_argument("--type", choices=["finding", "input"])
    q.add_argument("--side", help="A or B")
    q.add_argument("--verdict", help="UNSANITIZED | MISMATCH | PARTIAL | SANITIZED")
    q.add_argument("--confidence", choices=["high", "medium", "low"], help="exact confidence")
    q.add_argument("--min-confidence", choices=["high", "medium", "low"], help="at least this confidence")
    q.add_argument("--max-hops", type=int, help="at most N provenance hops")
    q.add_argument("--guard-strength", choices=["none", "weak", "strong"], help="effective-guard strength")
    q.add_argument("--sink", help="substring of the sink label")
    q.add_argument("--input", help="substring of the user input")
    q.add_argument("--file", help="substring of the file path")
    q.add_argument("--unit", help="substring of the unit id")
    q.add_argument("--text", help="substring anywhere in the record")
    q.add_argument("--full", action="store_true", help="expand every match instead of one line each")
    q.add_argument("--limit", type=int, default=50, help="max matches printed")
    q.add_argument("--to", metavar="FILE", help="write query results to FILE")
    return ap


def main(argv=None) -> None:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.engine_info:
        sys.stdout.write(render_engine_info())
        return
    if args.query:
        if args.lane == "app" and "--lane" not in (argv or sys.argv):
            args.lane = None
        sys.exit(run_query(args))
    if not args.path_a:
        ap.error("give a path to scan, or --query DIR to search an existing report")
    sys.exit(run_scan(args))


if __name__ == "__main__":
    main()
