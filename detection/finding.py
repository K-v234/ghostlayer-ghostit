"""Finding: the one shape every detector's output can be put in (ghost.finding.v1). Pure data and checks, stdlib only; nothing here is wired into scoring or alerts.

Why it exists (directive sections 4 and 14): raw scores of different detectors are not comparable (the combo scorer measured worse than flow alone), and a detection
must carry traceable evidence. A Finding says WHO found it, WHAT entity, WHEN, HOW MUCH in a named unit, HOW SURE (None = not calibrated; never 0 as a stand-in),
the NAMED evidence, the context (platform, quality flags), and the detector's known limits.

Rules enforced by validate():
  * at least one evidence item, each with a kind and a name (an alert that cannot name its flow, tool or rule is refused);
  * score is a finite number in a declared unit; units are never mixed or summed (corroboration() reports the maximum per unit and the set of detectors);
  * confidence is None or in [0, 1]; a detector that is not calibrated says None;
  * a detector that could not score (model missing, status unavailable) produces NO Finding: missing is not zero.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

SCHEMA = "ghost.finding.v1"
UNITS = ("benign_rarity_log10", "rule_confidence_pct", "raw_model_score", "silence_seconds", "loss_fraction", "rate_ratio", "baseline_shift_z")
ENTITY_TYPES = ("machine", "process", "user", "flow", "file_set", "sequence")
EVIDENCE_KINDS = ("flow", "tool", "file_set", "rule", "deception", "process", "event", "model_window", "sensor", "baseline")


class FindingError(ValueError):
    pass


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


@dataclass(frozen=True)
class Evidence:
    kind: str
    name: str
    detail: dict = field(default_factory=dict, hash=False, compare=True)
    event_ids: tuple = ()


@dataclass(frozen=True)
class Finding:
    detector: str
    version: str
    entity_type: str
    entity_key: str
    window_start: float
    window_end: float
    score: float
    unit: str
    evidence: tuple
    reason: str
    confidence: Optional[float] = None
    context: dict = field(default_factory=dict, hash=False, compare=True)
    limits: tuple = ()
    flag: Optional[bool] = None        # the detector's own verdict at its own threshold, when it has one; None = the detector has no threshold

    def validate(self) -> "Finding":
        for n in ("detector", "version", "entity_key", "reason"):
            v = getattr(self, n)
            if not isinstance(v, str) or not v.strip():
                raise FindingError("%s must be a non-empty string" % n)
        if self.entity_type not in ENTITY_TYPES:
            raise FindingError("entity_type %r is not one of %s" % (self.entity_type, ENTITY_TYPES))
        if not (_num(self.window_start) and _num(self.window_end)) or self.window_start > self.window_end:
            raise FindingError("window must be two finite numbers, start <= end")
        if not _num(self.score):
            raise FindingError("score must be a finite number (a detector that could not score emits no Finding)")
        if self.unit not in UNITS:
            raise FindingError("unit %r is not one of %s" % (self.unit, UNITS))
        if self.confidence is not None and not (_num(self.confidence) and 0.0 <= self.confidence <= 1.0):
            raise FindingError("confidence must be None or in [0, 1]")
        if self.flag is not None and not isinstance(self.flag, bool):
            raise FindingError("flag must be None or a bool")
        if not self.evidence:
            raise FindingError("a finding needs at least one named evidence item")
        for e in self.evidence:
            if not isinstance(e, Evidence) or e.kind not in EVIDENCE_KINDS or not isinstance(e.name, str) or not e.name.strip():
                raise FindingError("evidence needs a known kind and a non-empty name: %r" % (e,))
        return self

    def to_dict(self) -> dict:
        self.validate()
        return {"schema": SCHEMA, "detector": self.detector, "version": self.version, "entity_type": self.entity_type, "entity_key": self.entity_key,
                "window_start": self.window_start, "window_end": self.window_end, "score": self.score, "unit": self.unit, "confidence": self.confidence,
                "flag": self.flag, "reason": self.reason, "limits": list(self.limits), "context": dict(self.context),
                "evidence": [{"kind": e.kind, "name": e.name, "detail": dict(e.detail), "event_ids": list(e.event_ids)} for e in self.evidence]}

    @staticmethod
    def from_dict(d: dict) -> "Finding":
        if not isinstance(d, dict) or d.get("schema") != SCHEMA:
            raise FindingError("not a %s record" % SCHEMA)
        ev = tuple(Evidence(e.get("kind"), e.get("name"), dict(e.get("detail") or {}), tuple(e.get("event_ids") or ())) for e in (d.get("evidence") or []))
        return Finding(d.get("detector"), d.get("version"), d.get("entity_type"), d.get("entity_key"), d.get("window_start"), d.get("window_end"),
                       d.get("score"), d.get("unit"), ev, d.get("reason"), d.get("confidence"), dict(d.get("context") or {}), tuple(d.get("limits") or ()),
                       d.get("flag")).validate()


def by_entity(findings: Iterable[Finding]) -> dict:
    out: dict = {}
    for f in findings:
        out.setdefault((f.entity_type, f.entity_key), []).append(f)
    return out


def corroboration(group: Iterable[Finding]) -> dict:
    """What several findings about one entity say together, WITHOUT adding scores: the detectors that agree, the highest score per unit (units never mix), the
    evidence names, and the union of the detectors' limits. A weak detector cannot raise another's number."""
    g = list(group)
    units: dict = {}
    for f in g:
        if f.unit not in units or f.score > units[f.unit]:
            units[f.unit] = f.score
    return {"detectors": sorted({f.detector for f in g}), "max_by_unit": units, "evidence": sorted({e.name for f in g for e in f.evidence}),
            "flagged_by": sorted({f.detector for f in g if f.flag}), "limits": sorted({x for f in g for x in f.limits})}


def count_incidents(findings: Iterable[Finding], gap: float = 60.0) -> int:
    """Flagged findings (flag is True) about the same entity whose windows are at most `gap` seconds apart are one incident: what an analyst would see."""
    per: dict = {}
    for f in findings:
        if f.flag:
            per.setdefault((f.entity_type, f.entity_key, f.detector), []).append((f.window_start, f.window_end))
    n = 0
    for spans in per.values():
        spans.sort()
        n += 1
        end = spans[0][1]
        for s, e in spans[1:]:
            if s - end > gap:
                n += 1
            end = max(end, e)
    return n
