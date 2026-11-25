"""
reporter.py -- make every verdict as inspectable as Stage-1's candidates.jsonl.

Emits a human-auditable Markdown view where each candidate shows: the verdict, the
evidence strength, EVERY evidence object (strength + detail + data), and the PoC /
refutation_evidence / blocker verbatim. This is the "shown, not asserted" artifact.
"""
from __future__ import annotations

import json
from .result import ConfirmResult, Verdict

_ORDER = {"CONFIRMED": 0, "REFUTED": 1, "INCONCLUSIVE": 2}


def to_markdown(results: list[ConfirmResult], provenance: dict) -> str:
    out: list[str] = []
    out.append("# sinkconfirm — auditable per-candidate verdicts\n")
    out.append("Run provenance (applies to every verdict below):\n")
    out.append("```json\n" + json.dumps(provenance, indent=2) + "\n```\n")
    rs = sorted(results, key=lambda r: (_ORDER.get(r.verdict.value, 9), r.candidate_id))
    for r in rs:
        d = r.to_dict()
        out.append(f"\n## {r.candidate_id} — **{r.verdict.value}** ({r.headline_strength.value})\n")
        out.append(f"- from Stage-1 `evidence_kind` = `{r.evidence_kind_in}` "
                   f"(readiness `{r.verification_readiness_in}`)")
        out.append(f"- sink: `{r.sink_label}` @ `{r.sink_at}`")
        out.append(f"- strategy: `{r.strategy}`")
        if r.notes:
            out.append(f"- notes: {r.notes}")
        out.append("\n**Evidence (each item carries its own strength):**")
        if d["evidence"]:
            for e in d["evidence"]:
                out.append(f"- `{e['strength']}` · `{e['kind']}` — {e['detail']}")
                if e.get("data"):
                    snip = json.dumps(e["data"])
                    if len(snip) > 400:
                        snip = snip[:400] + "…"
                    out.append(f"    - data: `{snip}`")
        else:
            out.append("- (none)")
        if r.verdict == Verdict.CONFIRMED:
            out.append("\n**PoC (reproducible, non-destructive):**")
            out.append("```json\n" + json.dumps(d["poc"], indent=2) + "\n```")
        elif r.verdict == Verdict.REFUTED:
            out.append("\n**Positive refutation evidence:**")
            out.append("```json\n" + json.dumps(d["refutation_evidence"], indent=2) + "\n```")
        else:
            out.append(f"\n**Blocker (why not resolved):** {r.blocker}")
    return "\n".join(out) + "\n"
