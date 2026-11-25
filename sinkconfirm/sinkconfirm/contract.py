"""
contract.py -- consume Stage-1's hand-off (candidates.jsonl + touchpoints.linked.json).

We CONSUME the enriched axes; we do not re-derive source facts.  Fail closed on an
unknown schema/engine (HANDOFF.md: "fail closed on an unknown contract").
"""
from __future__ import annotations

import dataclasses
import json
from typing import Any

SUPPORTED_SCHEMA = {"1.0"}
# ast-flow-1  : Stage-1 frontend DOM-taint generator (sinkaudit-stage1/).
# serverside-flow-1 : Stage-1-B generator (sinkaudit-stage1b/) for the classes the frontend
#                     taint engine cannot emit -- server_injection / prototype_pollution /
#                     dom_clobbering. Same candidate schema; the confirmer dispatches its new
#                     evidence_kinds to strategies_serverside.py.
SUPPORTED_ENGINE = {"ast-flow-1", "serverside-flow-1"}


@dataclasses.dataclass
class Candidate:
    raw: dict[str, Any]

    @property
    def id(self) -> str: return self.raw["candidate_id"]
    @property
    def evidence_kind(self) -> str: return self.raw["evidence_kind"]
    @property
    def opacity(self) -> str: return self.raw.get("opacity", "")
    @property
    def readiness(self) -> str: return self.raw.get("verification_readiness", "")
    @property
    def sink(self) -> dict: return self.raw.get("sink") or {}
    @property
    def sink_at(self) -> str: return self.sink.get("at", "")
    @property
    def sink_label(self) -> str: return self.sink.get("label", "")
    @property
    def sink_family(self) -> str: return self.sink.get("family", "")
    @property
    def sink_code(self) -> str: return self.sink.get("code") or ""
    @property
    def needs_contexts(self) -> list[str]: return self.sink.get("needs_contexts") or []
    @property
    def vuln_class(self) -> str: return self.raw.get("vuln_class", "") or self.sink.get("vuln_class", "")
    @property
    def source(self) -> dict | None: return self.raw.get("source")
    @property
    def opacity_detail(self) -> dict: return self.raw.get("opacity_detail") or {}
    @property
    def suggested_injection(self) -> dict: return self.raw.get("suggested_injection") or {}
    @property
    def framework_context(self) -> dict: return self.raw.get("framework_context") or {}
    @property
    def sanitizers_seen(self) -> list[str]: return self.framework_context.get("sanitizers_seen") or []
    @property
    def bypass_api(self) -> str | None: return self.framework_context.get("bypass_api")
    @property
    def touchpoint_ids(self) -> list[str]: return self.raw.get("touchpoint_ids") or []
    @property
    def component(self) -> str: return self.suggested_injection.get("exercises_component", "")
    @property
    def feeding_http_calls(self) -> list[str]:
        return (self.suggested_injection.get("feeding_http_calls")
                or self.opacity_detail.get("nearest_recoverable_facts", {}).get("http_calls")
                or [])

    def sink_file(self) -> str:
        # "app/foo/bar.component.ts:144:26" -> "app/foo/bar.component.ts"
        return self.sink_at.rsplit(":", 2)[0] if self.sink_at else ""


class ContractError(Exception):
    pass


def load_candidates(path: str) -> list[Candidate]:
    cands: list[Candidate] = []
    for ln, line in enumerate(open(path), 1):
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        sv = obj.get("schema_version")
        eng = obj.get("engine")
        if sv not in SUPPORTED_SCHEMA:
            raise ContractError(f"line {ln}: unsupported schema_version {sv!r} "
                                f"(supported {SUPPORTED_SCHEMA}); failing closed")
        if eng not in SUPPORTED_ENGINE:
            raise ContractError(f"line {ln}: unsupported engine {eng!r}; failing closed")
        cands.append(Candidate(obj))
    return cands


def load_touchpoints(path: str) -> dict[str, dict]:
    data = json.load(open(path))
    rows = data if isinstance(data, list) else data.get("touchpoints", [])
    return {t["id"]: t for t in rows}


def bucket(cands: list[Candidate]) -> dict[str, list[Candidate]]:
    out: dict[str, list[Candidate]] = {}
    for c in cands:
        out.setdefault(c.evidence_kind, []).append(c)
    return out
