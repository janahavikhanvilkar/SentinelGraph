"""Unified layered detection orchestrator."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from services.detector.anomaly import AnomalyDetector
from services.detector.drift import DriftDetector
from services.detector.models import AlertCandidate, score_to_severity
from services.detector.rules import RuleEngine

__all__ = ["AlertCandidate", "LayeredDetector"]


class LayeredDetector:
    """Runs deterministic rules, per-entity IsolationForest, and rolling drift checks."""

    def __init__(
        self,
        rules_dir: Path | None = None,
        anomaly_threshold: float = 0.60,
        drift_threshold: float = 0.62,
        random_state: int = 42,
    ) -> None:
        self.rule_engine = RuleEngine(rules_dir=rules_dir)
        self.anomaly_detector = AnomalyDetector(score_threshold=anomaly_threshold, random_state=random_state)
        self.drift_detector = DriftDetector(score_threshold=drift_threshold)

    def detect(
        self,
        events: list[dict[str, Any]],
        reset_rules: bool = True,
        deduplicate_per_event: bool = True,
    ) -> list[AlertCandidate]:
        if not events:
            return []
        if reset_rules:
            self.rule_engine.reset_state()

        rule_alerts = self.rule_engine.evaluate(events)
        anomaly_alerts = self.anomaly_detector.fit_and_score(events)
        drift_alerts = self.drift_detector.detect(events)

        combined = rule_alerts + anomaly_alerts + drift_alerts
        if not deduplicate_per_event:
            return sorted(combined, key=lambda a: (a.timestamp, -a.score, a.alert_id))

        # Keep strongest candidate per primary event_id while merging corroborating detector signals
        by_event: dict[str, list[AlertCandidate]] = defaultdict(list)
        for alert in combined:
            primary_ev = alert.evidence_refs[-1] if alert.evidence_refs else alert.alert_id
            by_event[primary_ev].append(alert)

        fused: list[AlertCandidate] = []
        for ev_id, group in by_event.items():
            # Prefer rule > drift > anomaly for tactic/title when tied closely
            type_prio = {"rule": 3, "drift": 2, "anomaly": 1}
            group.sort(key=lambda a: (a.score + 0.05 * type_prio.get(a.detector_type, 0), a.alert_id), reverse=True)
            best = group[0]
            if len(group) > 1:
                det_types = sorted({a.detector_type for a in group})
                extra_refs = [r for a in group for r in a.evidence_refs]
                extra_reasons = [c for a in group for c in a.reason_codes]
                extra_attrs = [x for a in group for x in a.feature_attributions]
                boost = min(0.08, 0.04 * (len(det_types) - 1))
                new_score = min(0.99, round(best.score + boost, 4))
                best = AlertCandidate(
                    alert_id=best.alert_id,
                    timestamp=best.timestamp,
                    score=new_score,
                    detector_type="+".join(det_types),
                    mitre_tactic=best.mitre_tactic,
                    mitre_technique=best.mitre_technique,
                    reason_codes=list(dict.fromkeys(extra_reasons)),
                    explanation=best.explanation,
                    evidence_refs=list(dict.fromkeys(extra_refs)),
                    entities=best.entities,
                    source=best.source,
                    title=best.title,
                    severity=score_to_severity(new_score),
                    rule_id=best.rule_id,
                    feature_attributions=extra_attrs[:6],
                )
            fused.append(best)

        return sorted(fused, key=lambda a: (a.timestamp, -a.score, a.alert_id))
