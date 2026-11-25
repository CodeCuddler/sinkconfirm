"""
result.py -- the Stage-2 verdict record, and the invariants that keep it honest.

The whole point of this layer is that four things must never collapse into each
other (see the prompt's "epistemic contract"):

    "we proved this"          -> EvidenceStrength.OBSERVED
    "we have strong evidence" -> EvidenceStrength.STRONG_STATIC
    "we assumed this"         -> EvidenceStrength.ASSUMED
    "we could not determine"  -> EvidenceStrength.UNDETERMINED

A verdict (CONFIRMED / REFUTED / INCONCLUSIVE) is orthogonal to the *kind* of
evidence behind it, but they are not independent -- the invariants below are the
tool's defence against its own two worst failure modes:

  * A false CONFIRMED (claiming an exploit that is not real).  ==> CONFIRMED is
    only legal when we OBSERVED execution / the flow occurring.  Strong static
    reachability is NOT enough to say CONFIRMED; it is at most INCONCLUSIVE with
    a "reachable, not yet executed" blocker, or (for data flow we literally
    watched happen) an observed-flow CONFIRMED.

  * A false REFUTED (false comfort that buries a real bug).  ==> REFUTED needs
    POSITIVE evidence (observed non-execution of a sound guard, or a proof of
    unreachability / non-controllability).  "I tried and it didn't pop" is
    UNDETERMINED, which is INCONCLUSIVE -- never REFUTED.

validate() raises if a record violates these.  Construction goes through the
classmethods so the invariants are applied at the source.
"""
from __future__ import annotations

import dataclasses
import enum
import json
import time
from typing import Any


class Verdict(str, enum.Enum):
    CONFIRMED = "CONFIRMED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"


class EvidenceStrength(str, enum.Enum):
    # "we proved this"          -- observed execution or an observed data flow
    OBSERVED = "observed"
    # "we have strong evidence" -- e.g. a complete cross-tier static source->sink path,
    #                              or a pinned-version sanitizer proven (un)sound by analysis
    STRONG_STATIC = "strong_static"
    # "we assumed this"         -- a heuristic, an UNVERIFIED sanitizers_seen, a version guess
    ASSUMED = "assumed"
    # "we could not determine"  -- and the blocker says exactly why
    UNDETERMINED = "undetermined"


@dataclasses.dataclass
class Evidence:
    """One piece of evidence behind a verdict, carrying its own strength label."""
    strength: EvidenceStrength
    kind: str          # short machine tag, e.g. "dom_execution", "cross_tier_path", "version_pin"
    detail: str        # human-readable
    data: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "strength": self.strength.value,
            "kind": self.kind,
            "detail": self.detail,
            "data": self.data,
        }


@dataclasses.dataclass
class ConfirmResult:
    candidate_id: str
    evidence_kind_in: str          # back-pointer to Stage-1 evidence_kind we started from
    verification_readiness_in: str
    sink_at: str
    sink_label: str
    verdict: Verdict
    # The single headline strength -- the strongest piece that *supports the verdict*.
    headline_strength: EvidenceStrength
    evidence: list[Evidence] = dataclasses.field(default_factory=list)
    # exactly one of these is the payload of the verdict:
    poc: dict[str, Any] | None = None             # for CONFIRMED: reproducible, non-destructive
    refutation_evidence: dict[str, Any] | None = None  # for REFUTED: the positive proof
    blocker: str | None = None                    # for INCONCLUSIVE: the specific reason
    notes: str = ""
    strategy: str = ""                            # which strategy produced this
    ts: float = dataclasses.field(default_factory=time.time)
    # provenance: how/where this verdict was produced, so a reader can reproduce and
    # audit it the same way candidates.jsonl is auditable. Stamped by the orchestrator.
    provenance: dict[str, Any] = dataclasses.field(default_factory=dict)

    # ---- invariants -------------------------------------------------------
    def validate(self) -> None:
        v, s = self.verdict, self.headline_strength
        if v == Verdict.CONFIRMED:
            # A CONFIRMED must be backed by something we OBSERVED. Nothing weaker.
            if s != EvidenceStrength.OBSERVED:
                raise AssertionError(
                    f"[{self.candidate_id}] CONFIRMED requires OBSERVED evidence, "
                    f"got headline_strength={s.value}. This is exactly the false-CONFIRMED "
                    f"path; downgrade to INCONCLUSIVE."
                )
            if not self.poc:
                raise AssertionError(f"[{self.candidate_id}] CONFIRMED requires a poc.")
            if not any(e.strength == EvidenceStrength.OBSERVED for e in self.evidence):
                raise AssertionError(
                    f"[{self.candidate_id}] CONFIRMED has no OBSERVED evidence item."
                )
        elif v == Verdict.REFUTED:
            # A REFUTED needs POSITIVE evidence -- observed non-execution of a sound
            # guard, or a proof of unreachability / non-controllability.
            if s not in (EvidenceStrength.OBSERVED, EvidenceStrength.STRONG_STATIC):
                raise AssertionError(
                    f"[{self.candidate_id}] REFUTED requires OBSERVED or STRONG_STATIC "
                    f"positive evidence, got {s.value}. 'I tried and failed' is "
                    f"UNDETERMINED -> INCONCLUSIVE, not REFUTED."
                )
            if not self.refutation_evidence:
                raise AssertionError(
                    f"[{self.candidate_id}] REFUTED requires refutation_evidence."
                )
        elif v == Verdict.INCONCLUSIVE:
            if not self.blocker:
                raise AssertionError(
                    f"[{self.candidate_id}] INCONCLUSIVE requires a specific blocker reason."
                )
        else:  # pragma: no cover
            raise AssertionError(f"unknown verdict {v!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "evidence_kind_in": self.evidence_kind_in,
            "verification_readiness_in": self.verification_readiness_in,
            "sink_at": self.sink_at,
            "sink_label": self.sink_label,
            "verdict": self.verdict.value,
            "headline_strength": self.headline_strength.value,
            "evidence": [e.to_dict() for e in self.evidence],
            "poc": self.poc,
            "refutation_evidence": self.refutation_evidence,
            "blocker": self.blocker,
            "strategy": self.strategy,
            "notes": self.notes,
            "provenance": self.provenance,
        }

    # ---- honest constructors ---------------------------------------------
    @classmethod
    def confirmed(cls, cand, *, poc, evidence, strategy, notes="") -> "ConfirmResult":
        r = cls(
            candidate_id=cand.id, evidence_kind_in=cand.evidence_kind,
            verification_readiness_in=cand.readiness, sink_at=cand.sink_at,
            sink_label=cand.sink_label, verdict=Verdict.CONFIRMED,
            headline_strength=EvidenceStrength.OBSERVED, evidence=list(evidence),
            poc=poc, strategy=strategy, notes=notes,
        )
        r.validate()
        return r

    @classmethod
    def refuted(cls, cand, *, refutation_evidence, evidence, strength, strategy, notes="") -> "ConfirmResult":
        r = cls(
            candidate_id=cand.id, evidence_kind_in=cand.evidence_kind,
            verification_readiness_in=cand.readiness, sink_at=cand.sink_at,
            sink_label=cand.sink_label, verdict=Verdict.REFUTED,
            headline_strength=strength, evidence=list(evidence),
            refutation_evidence=refutation_evidence, strategy=strategy, notes=notes,
        )
        r.validate()
        return r

    @classmethod
    def inconclusive(cls, cand, *, blocker, evidence=None, strength=EvidenceStrength.UNDETERMINED,
                     strategy="", notes="") -> "ConfirmResult":
        r = cls(
            candidate_id=cand.id, evidence_kind_in=cand.evidence_kind,
            verification_readiness_in=cand.readiness, sink_at=cand.sink_at,
            sink_label=cand.sink_label, verdict=Verdict.INCONCLUSIVE,
            headline_strength=strength, evidence=list(evidence or []),
            blocker=blocker, strategy=strategy, notes=notes,
        )
        r.validate()
        return r


def dump_jsonl(results: list[ConfirmResult], path: str) -> None:
    with open(path, "w") as fh:
        for r in results:
            fh.write(json.dumps(r.to_dict()) + "\n")
