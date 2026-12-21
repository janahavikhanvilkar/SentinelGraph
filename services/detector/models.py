"""AlertCandidate data model and helper utilities."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AlertCandidate:
    alert_id: str
    timestamp: str
    score: float
    detector_type: str  # "rule" | "anomaly" | "drift"
    mitre_tactic: str
    reason_codes: list[str]
    explanation: str
    evidence_refs: list[str]
    entities: dict[str, str | None]
    source: str
    title: str
    severity: str
    rule_id: str | None = None
    mitre_technique: str | None = None
    feature_attributions: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def score_to_severity(score: float) -> str:
    if score >= 0.85:
        return "critical"
    if score >= 0.72:
        return "high"
    if score >= 0.55:
        return "medium"
    return "low"
