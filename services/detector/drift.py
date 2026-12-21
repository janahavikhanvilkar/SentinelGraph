"""Rolling behavioral drift detector for session and sequence novelty."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from services.common import CORPORATE_ASNS, clamp
from services.detector.models import AlertCandidate, score_to_severity


class DriftDetector:
    """Detects sudden shifts in per-entity geo/ASN, source transitions, and transfer scale."""

    def __init__(self, min_baseline: int = 8, score_threshold: float = 0.62) -> None:
        self.min_baseline = min_baseline
        self.score_threshold = score_threshold

    def detect(self, events: list[dict[str, Any]]) -> list[AlertCandidate]:
        ordered = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
        entity_geo: dict[str, Counter[str]] = defaultdict(Counter)
        entity_asn: dict[str, Counter[str]] = defaultdict(Counter)
        entity_action: dict[str, Counter[str]] = defaultdict(Counter)
        entity_bytes_sum: dict[str, float] = defaultdict(float)
        entity_count: dict[str, int] = defaultdict(int)
        last_source: dict[str, str] = {}
        entity_transitions: dict[str, Counter[str]] = defaultdict(Counter)

        alerts: list[AlertCandidate] = []

        for ev in ordered:
            entities = ev.get("entities") or {}
            ent_key = entities.get("user") or entities.get("host")
            if not ent_key:
                continue
            attrs = ev.get("attributes") or {}
            geo = str(attrs.get("geo_country") or "UNKNOWN")
            asn = str(attrs.get("asn") or "UNKNOWN")
            action = str(attrs.get("action") or ev["category"])
            bytes_out = float(attrs.get("bytes_out") or 0.0)
            src = ev["source"]
            count = entity_count[ent_key]

            prev_src = last_source.get(ent_key)
            transition = f"{prev_src}->{src}" if prev_src else f"start->{src}"

            if count >= self.min_baseline:
                drift_components: list[tuple[str, float, str]] = []

                if geo != "UNKNOWN" and entity_geo[ent_key][geo] == 0:
                    drift_components.append(("geo_shift", 0.34, f"new country {geo}"))

                if asn not in CORPORATE_ASNS and asn != "UNKNOWN" and entity_asn[ent_key][asn] == 0:
                    drift_components.append(("asn_shift", 0.34, f"new external ASN {asn}"))

                if entity_action[ent_key][action] == 0 and action in {
                    "oauth_consent", "AttachRolePolicy", "UpdateAssumeRolePolicy",
                    "CreateAccessKey", "StopLogging", "UpdateTrail", "CopyObjectExternal",
                    "ModifySnapshotAttribute", "ssh_lateral", "winrm_exec", "rdp_pivot",
                    "spawn_shell", "GetSecretValue",
                }:
                    drift_components.append(("action_novelty", 0.28, f"unseen action {action}"))

                mean_bytes = entity_bytes_sum[ent_key] / max(1, count)
                if bytes_out > 1_500_000 and bytes_out > max(mean_bytes * 12.0, 2_000_000):
                    ratio = bytes_out / max(mean_bytes, 1.0)
                    drift_components.append(("volume_drift", 0.30, f"outbound bytes {ratio:.0f}x entity mean"))

                if prev_src and entity_transitions[ent_key][transition] == 0 and src in {"database", "cloud"} and prev_src in {"endpoint", "idp"}:
                    drift_components.append(("sequence_drift", 0.16, f"rare transition {transition}"))

                raw_score = sum(w for _, w, _ in drift_components)
                if raw_score >= self.score_threshold:
                    score = clamp(raw_score)
                    details = "; ".join(msg for _, _, msg in drift_components)
                    reason_codes = [name for name, _, _ in drift_components]
                    tactic = (
                        "Exfiltration"
                        if any(c[0] == "volume_drift" for c in drift_components)
                        else ("Privilege Escalation" if "Attach" in action or "Logging" in action or "Policy" in action else "Initial Access")
                    )
                    alerts.append(
                        AlertCandidate(
                            alert_id=f"alt-drift-{ev['event_id']}",
                            timestamp=ev["timestamp"],
                            score=round(score, 4),
                            detector_type="drift",
                            mitre_tactic=tactic,
                            reason_codes=reason_codes,
                            explanation=(
                                f"Rolling drift detected for {ent_key} on {ev['event_id']}: {details}."
                            ),
                            evidence_refs=[ev["event_id"]],
                            entities=dict(entities),
                            source=src,
                            title=f"Behavioral Drift ({ent_key})",
                            severity=score_to_severity(score),
                            feature_attributions=[
                                {"feature": name, "value": msg, "baseline": f"n={count} events", "delta": f"+{weight:.2f}"}
                                for name, weight, msg in drift_components
                            ],
                        )
                    )

            entity_geo[ent_key][geo] += 1
            entity_asn[ent_key][asn] += 1
            entity_action[ent_key][action] += 1
            entity_bytes_sum[ent_key] += bytes_out
            entity_count[ent_key] += 1
            entity_transitions[ent_key][transition] += 1
            last_source[ent_key] = src

        return alerts
