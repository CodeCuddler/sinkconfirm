#!/usr/bin/env python3
"""
scoreboard.py -- one consolidated, at-a-glance ledger across ALL candidate corpora.

The harness now has TWO independent candidate corpora produced by TWO generators, and it will
likely grow more. Reading them one results file at a time makes it hard to see the whole picture
and easy to confuse one corpus's CONFIRMED count with another's. This script reads every known
results file, groups verdicts by corpus and by vulnerability class, names every CONFIRMED, and
writes CONSOLIDATED_SCOREBOARD.md so a human (or the next session) can understand the state in
one glance.

Run from inside sinkconfirm/:
    python3 scoreboard.py            # uses the frozen sample_results/ by default
    python3 scoreboard.py --results results.jsonl results_serverside.jsonl   # custom inputs
"""
from __future__ import annotations
import argparse, collections, json, os, sys

# Each corpus: (human label, generator/engine, default frozen results path, how CONFIRMEDs are scoped,
# and `app` = which target application it belongs to, for per-lab coverage aggregation).
CORPORA = [
    {"label": "Frontend DOM-XSS", "app": "juice-shop",
     "generator": "sinkaudit-stage1 (engine ast-flow-1)",
     "default": "sample_results/results.jsonl",
     "scope": "browser DOM execution (engine matrix applies)"},
    {"label": "Server-side injection / Prototype pollution / DOM clobbering", "app": "juice-shop",
     "generator": "sinkaudit-stage1b (engine serverside-flow-1)",
     "default": "sample_results/results.serverside.jsonl",
     "scope": "HTTP/server-tier observation (engine-independent)"},
    {"label": "VAmPI (vlab target #2) — vulnerable REST API", "app": "vampi",
     "generator": "vlab-integration/vampi_confirm.py (vlab golden-snapshot reset)",
     "default": "sample_results/results.vampi.jsonl",
     "scope": "HTTP/API observation; reset via vlab golden-snapshot (not Juice Shop)"},
    {"label": "DVGA (vlab target #3) — Damn Vulnerable GraphQL App", "app": "dvga",
     "generator": "vlab-integration/dvga_confirm.py (vlab golden-snapshot reset)",
     "default": "sample_results/results.dvga.jsonl",
     "scope": "GraphQL (POST /graphql) observation; reset via vlab golden-snapshot"},
    {"label": "Pixi (vlab target #4) — MEAN-stack app (Node/Express + MongoDB)", "app": "pixi",
     "generator": "vlab-integration/pixi_confirm.py (vlab golden-snapshot reset, mongorestore --drop)",
     "default": "sample_results/results.pixi.jsonl",
     "scope": "HTTP/API observation against MongoDB; first NoSQL target; reset via vlab golden-snapshot"},
    {"label": "NodeGoat (vlab target #5) — OWASP Top 10 for Node.js (Express + MongoDB)", "app": "nodegoat",
     "generator": "vlab-integration/nodegoat_confirm.py (vlab golden-snapshot reset, mongorestore --drop)",
     "default": "sample_results/results.nodegoat.jsonl",
     "scope": "session-cookie web app (CSRF-aware) over MongoDB; reset via vlab golden-snapshot"},
]

# Per-lab KNOWN (documented) vulnerability counts, each grounded in the app's OWN artifacts so the
# denominator is auditable, not guessed. The harness is a TARGETED confirmer of representative /
# candidate-surfaced vulns, NOT an exhaustive scanner, so confirmed<<known is expected and honest.
KNOWN_VULNS = {
    "juice-shop": {"name": "OWASP Juice Shop", "known": 116,
        "source": "data/static/challenges.yml (116 canonical challenges)",
        "caveat": "116 = the full official challenge set across all categories. The harness confirms a "
                  "representative subset; the 9 frontend confirms are DOM-XSS executions that map to a few "
                  "distinct XSS challenges, the 14 server-side confirms map ~1:1 to specific challenges."},
    "vampi": {"name": "VAmPI", "known": 7,
        "source": "VAmPI README 'List of Vulnerabilities' (7 items)",
        "caveat": "SQLi, unauthorized password change, BOLA, mass assignment, excessive data exposure, "
                  "user/password enumeration, weak-JWT auth bypass."},
    "dvga": {"name": "DVGA (Damn Vulnerable GraphQL App)", "known": 21,
        "source": "DVGA README 'Scenarios' (21 vuln scenarios; excludes 2 recon + install/credits)",
        "caveat": "Includes 5 DoS scenarios the harness deliberately HOLDS (authorized-scope policy) rather "
                  "than detonating, so they are not counted as confirmed."},
    "pixi": {"name": "Pixi (DevSlop)", "known": 10,
        "source": "DevSlop Pixi has NO in-repo numbered registry; ~10 classes enumerated from app/server.js",
        "caveat": "Approximate: NoSQLi, weak-JWT/broken auth, IDOR, mass assignment, cleartext-password "
                  "exposure, user enumeration, missing rate-limit, stored XSS, CSRF, SSRF-via-image-fetch. "
                  "Denominator is source-enumerated, not an authoritative list like the others."},
    "nodegoat": {"name": "OWASP NodeGoat", "known": 10,
        "source": "app/views/tutorial/a1..a10 (OWASP Top 10 categories; +2 bonus: ReDoS, SSRF)",
        "caveat": "10 = the OWASP Top 10 teaching categories; several are design/config lessons (A5/A9) "
                  "with no single server-observable PoC. The harness confirms the directly-exploitable ones."},
}

CLASS_OF = {
    # map a result to a readable vuln class using sink family / poc type / strategy
}


def _klass(r: dict) -> str:
    poc = r.get("poc") or {}
    t = (poc.get("type") or "").lower()
    strat = (r.get("strategy") or "").lower()
    lbl = (r.get("sink_label") or "").lower()
    # discovered-sink shapes are checked first so an UNVERIFIED strategy like "discovered/nosqli"
    # is counted as a discovery -- UNLESS it was promoted to CONFIRMED by a prover, in which case
    # it falls through to its real confirmed class below.
    if (strat.startswith("discovered/") or r.get("evidence_kind_in") == "discovered_sink") \
            and r.get("verdict") != "CONFIRMED":
        return "Discovered sink (unverified shape)"
    # VAmPI (vlab) API classes
    if strat.startswith("dvga/"):
        return {"dvga/introspection": "GraphQL introspection (info disclosure)",
                "dvga/command_injection": "OS command injection (RCE)",
                "dvga/dos/hold": "Denial of service (reachable, not detonated)"}.get(strat, "DVGA GraphQL vuln")
    if strat.startswith("nodegoat/"):
        return {"nodegoat/ssji/eval_rce": "Server-side JS injection (RCE)",
                "nodegoat/nosqli/allocations_where": "NoSQL injection ($where)",
                "nodegoat/idor/allocations": "Broken access control (IDOR)"}.get(strat, "NodeGoat vuln")
    if strat.startswith("pixi/"):
        return {"pixi/nosql/auth_bypass": "NoSQL injection (auth bypass)",
                "pixi/broken_auth/forged_jwt": "Broken authentication (forged JWT)",
                "pixi/idor/picture": "Broken access control (IDOR)",
                "pixi/mass_assignment/is_admin": "Mass assignment (priv-esc)"}.get(strat, "Pixi API vuln")
    if strat.startswith("vampi/"):
        return {"vampi/excessive_data_exposure": "Excessive data exposure",
                "vampi/mass_assignment": "Mass assignment (priv-esc)",
                "vampi/user_enumeration": "Username enumeration",
                "vampi/bfla_password": "Broken function-level authz (account takeover)"}.get(strat, "VAmPI API vuln")
    if "auth_bypass" in t or ("sqli/login" in strat): return "SQL injection (auth bypass)"
    if "union" in t or "sqli/union" in strat: return "SQL injection (UNION/exfil)"
    if "template_injection" in t or "ssti" in strat: return "Server-side template injection"
    if "nosql" in t or "nosql" in strat: return "NoSQL injection"
    if "xxe" in t or "xxe" in strat: return "XML external entity (XXE)"
    if "ssrf" in t or "ssrf" in strat: return "Server-side request forgery (SSRF)"
    if "dos" in strat or "vm_dos" in strat: return "Denial of service (reachable, not detonated)"
    if "idor" in t or "idor" in strat or "access_control" in strat: return "Broken access control (IDOR)"
    if "redirect" in t or "open_redirect" in strat: return "Unvalidated redirect"
    if "weak_password" in strat or "weak_known_credential" in t: return "Broken authentication (weak credential)"
    if "forged_jwt" in strat or "forged_jwt" in t: return "Broken authentication (forged JWT)"
    if "change_password" in strat or "broken_auth" in strat: return "Broken authentication (change password)"
    if "prototype" in strat or "prototype" in lbl: return "Prototype pollution"
    if "clobber" in strat or "clobber" in lbl: return "DOM clobbering"
    if "code_injection" in strat or "vm" in strat: return "Code injection (sandboxed eval)"
    if "captcha" in strat: return "Server eval (not attacker-controlled)"
    if "dom_xss" in t or "bypasssecuritytrust" in lbl or "xss" in t: return "DOM / stored XSS"
    if r.get("sink_label"): return r["sink_label"]
    return "other"


def load(path):
    if not os.path.exists(path): return None
    return [json.loads(l) for l in open(path) if l.strip()]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", nargs="*", default=None,
                    help="override result files (positional, same order as corpora)")
    ap.add_argument("-o", "--out", default="CONSOLIDATED_SCOREBOARD.md")
    args = ap.parse_args(argv)

    lines = ["# Consolidated scoreboard — all corpora", "",
             "One row per corpus; every CONFIRMED is named. Generated by `scoreboard.py` from the",
             "frozen results files. Verdicts obey the evidence contract (CONFIRMED = observed, "
             "REFUTED = positive evidence, INCONCLUSIVE = named blocker).", ""]
    grand = collections.Counter()
    confirmed_by_class = collections.Counter()
    confirmed_by_app = collections.Counter()
    candidates_by_app = collections.Counter()
    held_by_app = collections.Counter()   # INCONCLUSIVE holds (e.g. DoS) — surfaced, not confirmed
    any_missing = False

    for i, corp in enumerate(CORPORA):
        path = (args.results[i] if args.results and i < len(args.results) else corp["default"])
        rows = load(path)
        if rows is None:
            any_missing = True
            lines += [f"## {corp['label']}", f"- _results not found at `{path}` — run the confirmer first._", ""]
            continue
        c = collections.Counter(r["verdict"] for r in rows)
        grand.update(c)
        app = corp.get("app", corp["label"])
        confirmed_by_app[app] += c["CONFIRMED"]
        candidates_by_app[app] += len(rows)
        held_by_app[app] += c["INCONCLUSIVE"]
        lines += [f"## {corp['label']}",
                  f"- **Generator:** {corp['generator']}",
                  f"- **CONFIRMED scope:** {corp['scope']}",
                  f"- **Results:** `{path}` ({len(rows)} candidates)",
                  f"- **Tally:** {c['CONFIRMED']} CONFIRMED · {c['REFUTED']} REFUTED · {c['INCONCLUSIVE']} INCONCLUSIVE",
                  ""]
        confs = [r for r in rows if r["verdict"] == "CONFIRMED"]
        if confs:
            lines += ["  | id | class | sink | evidence |", "  |---|---|---|---|"]
            for r in confs:
                k = _klass(r); confirmed_by_class[k] += 1
                poc = r.get("poc") or {}
                obs = poc.get("observed") or {}
                ev = json.dumps(obs)[:90] if obs else (poc.get("type") or "")
                lines.append(f"  | {r['candidate_id']} | {k} | {r['sink_label'][:40]} | {ev} |")
            lines.append("")
        # also show refuted/inconclusive classes briefly
        others = [r for r in rows if r["verdict"] != "CONFIRMED"]
        if others:
            ob = collections.Counter((r["verdict"], _klass(r)) for r in others)
            lines.append("  Non-confirmed: " + "; ".join(f"{v} {k} ×{n}" for (v, k), n in sorted(ob.items())))
            lines.append("")

    # ---- per-lab coverage: confirmed vs the app's OWN documented vuln count ------------------
    lines += ["## Per-lab coverage — confirmed (observed) vs known (documented)",
              "",
              "\"Known\" is each app's own documented vulnerability count (cited below), so the denominator is "
              "auditable. The harness is a **targeted confirmer** of representative and candidate-surfaced vulns, "
              "not an exhaustive scanner — so `confirmed < known` is expected, and the gap is the backlog, not a "
              "failure. \"Held\" counts surfaced-but-not-detonated findings (e.g. DoS under the authorized-scope "
              "policy) and discovered-sink holds.",
              "",
              "| Lab (target app) | Confirmed (observed) | Known (documented) | Coverage | Harness candidates | Held/Inconclusive |",
              "|---|---|---|---|---|---|"]
    # stable lab order = order of first appearance in CORPORA
    seen = []
    for corp in CORPORA:
        a = corp.get("app", corp["label"])
        if a not in seen:
            seen.append(a)
    tot_conf = tot_known = 0
    for a in seen:
        meta = KNOWN_VULNS.get(a, {})
        name = meta.get("name", a)
        known = meta.get("known")
        conf = confirmed_by_app[a]
        cov = f"{(100.0*conf/known):.0f}%" if known else "—"
        tot_conf += conf
        tot_known += known or 0
        lines.append(f"| {name} | **{conf}** | {known if known is not None else '—'} | {cov} | "
                     f"{candidates_by_app[a]} | {held_by_app[a]} |")
    cov_all = f"{(100.0*tot_conf/tot_known):.0f}%" if tot_known else "—"
    lines.append(f"| **All labs** | **{tot_conf}** | **{tot_known}** | **{cov_all}** | "
                 f"{sum(candidates_by_app.values())} | {sum(held_by_app.values())} |")
    lines.append("")
    lines.append("**Known-count sources (auditable denominators):**")
    for a in seen:
        meta = KNOWN_VULNS.get(a, {})
        if meta:
            lines.append(f"- *{meta['name']}* — {meta['known']}: {meta['source']}. {meta.get('caveat','')}")
    lines.append("")

    lines += ["## Grand total (all corpora)",
              f"- **{grand['CONFIRMED']} CONFIRMED · {grand['REFUTED']} REFUTED · {grand['INCONCLUSIVE']} INCONCLUSIVE** "
              f"across {sum(grand.values())} candidates.", "",
              "### Confirmed vulnerabilities by class"]
    for k, n in confirmed_by_class.most_common():
        lines.append(f"- {k}: **{n}**")
    lines.append("")
    if any_missing:
        lines.append("_One or more corpora had no results file; run its confirmer to populate the scoreboard._")

    text = "\n".join(lines)
    with open(args.out, "w") as fh:
        fh.write(text + "\n")
    # also print a terse version to stdout
    print(f"CONFIRMED by class: {dict(confirmed_by_class)}")
    print("PER-LAB COVERAGE (confirmed/known): " + ", ".join(
        f"{KNOWN_VULNS.get(a,{}).get('name',a)} {confirmed_by_app[a]}/{KNOWN_VULNS.get(a,{}).get('known','?')}"
        for a in seen))
    print(f"GRAND TOTAL: {dict(grand)} across {sum(grand.values())} candidates")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
