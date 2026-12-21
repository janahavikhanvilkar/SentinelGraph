"""Per-entity IsolationForest anomaly detector with feature attribution."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from services.common import CORPORATE_ASNS, clamp, parse_iso_ts
from services.detector.models import AlertCandidate, score_to_severity

FEATURE_NAMES = [
    "hour_sin",
    "hour_cos",
    "geo_novelty",
    "asn_novelty",
    "distinct_dst_count",
    "process_rarity",
    "auth_fail_ratio",
    "log_bytes_out",
    "log_rows_returned",
    "mfa_missing",
]

SOURCE_TO_TACTIC = {
    "idp": "Initial Access",
    "web": "Initial Access",
    "endpoint": "Execution",
    "cloud": "Privilege Escalation",
    "database": "Exfiltration",
}


def _infer_tactic(event: dict[str, Any]) -> str:
    attrs = event.get("attributes") or {}
    cat = event.get("category")
    if cat == "data_transfer" or float(attrs.get("bytes_out") or 0) > 5_000_000:
        return "Exfiltration"
    if cat == "database_query" and (attrs.get("rows_returned") or 0) >= 1000:
        return "Exfiltration"
    if cat == "network_activity" and attrs.get("target_host"):
        return "Lateral Movement"
    if cat == "iam_change" or attrs.get("privilege_delta"):
        return "Privilege Escalation"
    return SOURCE_TO_TACTIC.get(event.get("source", ""), "Execution")


class AnomalyDetector:
    """Fits global and per-entity IsolationForest baselines over behavioral features."""

    def __init__(self, contamination: float = 0.015, random_state: int = 42, score_threshold: float = 0.60) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self.score_threshold = score_threshold
        self.global_model: IsolationForest | None = None
        self.entity_models: dict[str, IsolationForest] = {}
        self.feature_mean: np.ndarray | None = None
        self.feature_std: np.ndarray | None = None
        # Observed baseline distributions
        self._entity_geos: dict[str, Counter[str]] = defaultdict(Counter)
        self._entity_asns: dict[str, Counter[str]] = defaultdict(Counter)
        self._entity_dsts: dict[str, set[str]] = defaultdict(set)
        self._entity_procs: dict[str, Counter[str]] = defaultdict(Counter)
        self._entity_auth_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # [fail, total]
        self._global_procs: Counter[str] = Counter()
        self._global_geos: Counter[str] = Counter()

    def _entity_key(self, event: dict[str, Any]) -> str:
        entities = event.get("entities") or {}
        return entities.get("user") or entities.get("host") or entities.get("ip") or "entity:unknown"

    def _extract_features(
        self,
        events: list[dict[str, Any]],
        update_stats: bool = True,
    ) -> tuple[np.ndarray, list[str]]:
        """Extract 10-D behavioral vectors using causal (prior) entity statistics."""
        # Pre-pass for global rarity when fitting
        if update_stats:
            for ev in events:
                proc = (ev.get("entities") or {}).get("process")
                geo = str((ev.get("attributes") or {}).get("geo_country") or "UNKNOWN")
                if proc:
                    self._global_procs[proc] += 1
                self._global_geos[geo] += 1

        total_proc_obs = max(1, sum(self._global_procs.values()))
        ordered_indices = sorted(range(len(events)), key=lambda i: (events[i]["timestamp"], events[i]["event_id"]))
        matrix = np.zeros((len(events), len(FEATURE_NAMES)), dtype=np.float64)
        entity_keys = [""] * len(events)

        for idx in ordered_indices:
            ev = events[idx]
            ts = parse_iso_ts(ev["timestamp"])
            hour_frac = ts.hour + ts.minute / 60.0
            angle = 2.0 * math.pi * hour_frac / 24.0
            hour_sin = math.sin(angle)
            hour_cos = math.cos(angle)

            ent_key = self._entity_key(ev)
            entity_keys[idx] = ent_key
            attrs = ev.get("attributes") or {}
            entities = ev.get("entities") or {}

            geo = str(attrs.get("geo_country") or "UNKNOWN")
            asn = str(attrs.get("asn") or "UNKNOWN")
            dst = str(entities.get("resource") or attrs.get("target_host") or attrs.get("dst_ip") or "")
            proc = entities.get("process")

            prior_geo_total = sum(self._entity_geos[ent_key].values())
            geo_seen = self._entity_geos[ent_key][geo]
            geo_novelty = 0.0 if (prior_geo_total < 3 or geo_seen > 0) else 1.0
            if geo not in {"US", "IN", "GB", "DE", "UNKNOWN"} and geo_seen <= 1:
                geo_novelty = max(geo_novelty, 0.92)

            prior_asn_total = sum(self._entity_asns[ent_key].values())
            asn_seen = self._entity_asns[ent_key][asn]
            if asn not in CORPORATE_ASNS and asn != "UNKNOWN":
                asn_novelty = 1.0 if asn_seen <= 2 else 0.75
            elif prior_asn_total >= 3 and asn_seen == 0:
                asn_novelty = 0.55
            else:
                asn_novelty = 0.0

            distinct_dst = float(len(self._entity_dsts[ent_key]))
            dst_novelty = 1.0 if (dst and len(self._entity_dsts[ent_key]) >= 3 and dst not in self._entity_dsts[ent_key]) else 0.0
            distinct_dst_feat = math.log1p(distinct_dst) * 0.25 + dst_novelty * 0.75

            if proc:
                ent_proc_seen = self._entity_procs[ent_key][proc]
                global_freq = self._global_procs[proc] / total_proc_obs
                process_rarity = clamp(1.0 - min(1.0, global_freq * 8.0) - (0.25 if ent_proc_seen >= 3 else 0.0), 0.0, 1.0)
            else:
                process_rarity = 0.0

            fails, total_auth = self._entity_auth_counts[ent_key]
            is_auth = ev.get("category") == "authentication"
            if is_auth and attrs.get("outcome") == "failure":
                fails += 1
                total_auth += 1
            elif is_auth:
                total_auth += 1
            auth_fail_ratio = (fails / total_auth) if total_auth >= 2 else 0.0

            bytes_out = float(attrs.get("bytes_out") or 0.0)
            rows_ret = float(attrs.get("rows_returned") or 0.0)
            log_bytes_out = math.log1p(max(0.0, bytes_out)) / 18.5
            log_rows = math.log1p(max(0.0, rows_ret)) / 10.5
            mfa_missing = 1.0 if (is_auth and attrs.get("mfa_used") is False) else 0.0

            matrix[idx] = [
                hour_sin,
                hour_cos,
                geo_novelty,
                asn_novelty,
                distinct_dst_feat,
                process_rarity,
                auth_fail_ratio,
                log_bytes_out,
                log_rows,
                mfa_missing,
            ]

            if update_stats:
                self._entity_geos[ent_key][geo] += 1
                self._entity_asns[ent_key][asn] += 1
                if dst:
                    self._entity_dsts[ent_key].add(dst)
                if proc:
                    self._entity_procs[ent_key][proc] += 1
                if is_auth:
                    self._entity_auth_counts[ent_key][1] += 1
                    if attrs.get("outcome") == "failure":
                        self._entity_auth_counts[ent_key][0] += 1

        return matrix, entity_keys

    def _fit_if_needed(self, matrix: np.ndarray, entity_keys: list[str]) -> None:
        if len(matrix) < 12:
            return
        self.feature_mean = np.mean(matrix, axis=0)
        self.feature_std = np.std(matrix, axis=0) + 1e-6

        self.global_model = IsolationForest(
            n_estimators=120,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        self.global_model.fit(matrix)

        grouped: dict[str, list[int]] = defaultdict(list)
        for i, key in enumerate(entity_keys):
            grouped[key].append(i)

        self.entity_models.clear()
        for key, idxs in grouped.items():
            if len(idxs) >= 40:
                model = IsolationForest(
                    n_estimators=80,
                    contamination=min(0.05, max(0.008, self.contamination)),
                    random_state=self.random_state,
                )
                model.fit(matrix[idxs])
                self.entity_models[key] = model

    def _normalize_if_score(self, raw_scores: np.ndarray) -> np.ndarray:
        """Convert sklearn decision_function (lower = more anomalous) into [0, 1]."""
        # Typical range for IsolationForest decision_function is [-0.25, 0.25]
        return np.clip(0.5 - raw_scores * 2.1, 0.0, 1.0)

    def _attributions(self, vec: np.ndarray) -> list[dict[str, Any]]:
        if self.feature_mean is None or self.feature_std is None:
            return []
        z = (vec - self.feature_mean) / self.feature_std
        ranked = sorted(range(len(FEATURE_NAMES)), key=lambda i: abs(float(z[i])), reverse=True)
        out: list[dict[str, Any]] = []
        for i in ranked[:3]:
            if abs(float(z[i])) < 0.75:
                continue
            out.append({
                "feature": FEATURE_NAMES[i],
                "value": round(float(vec[i]), 3),
                "baseline": round(float(self.feature_mean[i]), 3),
                "z_score": round(float(z[i]), 2),
                "delta": f"{z[i]:+.1f} sigma",
            })
        return out

    def fit_and_score(self, events: list[dict[str, Any]]) -> list[AlertCandidate]:
        """Fit per-entity and global IsolationForest models and return anomaly AlertCandidates."""
        if len(events) < 20:
            return []
        matrix, entity_keys = self._extract_features(events, update_stats=True)
        self._fit_if_needed(matrix, entity_keys)
        if self.global_model is None:
            return []

        global_scores = self._normalize_if_score(self.global_model.decision_function(matrix))
        alerts: list[AlertCandidate] = []

        # Batch per-entity inference
        final_scores = global_scores.copy()
        grouped: dict[str, list[int]] = defaultdict(list)
        for i, key in enumerate(entity_keys):
            grouped[key].append(i)
        for key, idxs in grouped.items():
            model = self.entity_models.get(key)
            if model is not None:
                ent_scores = self._normalize_if_score(model.decision_function(matrix[idxs]))
                final_scores[idxs] = 0.55 * global_scores[idxs] + 0.45 * ent_scores

        for i, ev in enumerate(events):
            vec = matrix[i]
            # Slight deterministic domain boost for multi-indicator behavioral outliers
            domain_signal = (
                0.16 * vec[2]  # geo novelty
                + 0.16 * vec[3]  # asn novelty
                + 0.12 * vec[9]  # mfa missing
                + 0.14 * max(0.0, vec[7] - 0.55)  # high outbound bytes
                + 0.14 * max(0.0, vec[8] - 0.55)  # high db rows
            )
            combined = clamp(float(final_scores[i]) * 0.78 + domain_signal)
            # Suppress pure timing noise with zero novelty or volume deviation
            novelty_sum = float(vec[2] + vec[3] + vec[5] + vec[9] + max(0.0, vec[7] - 0.6) + max(0.0, vec[8] - 0.6))
            if combined < self.score_threshold or novelty_sum < 0.45:
                continue

            attrs_list = self._attributions(vec)
            top_reasons = [f"iforest_{a['feature']}" for a in attrs_list] or ["iforest_outlier"]
            ent_label = entity_keys[i]
            top_desc = ", ".join(f"{a['feature']} ({a['delta']})" for a in attrs_list) or "multivariate outlier"
            explanation = (
                f"IsolationForest flagged {ev['source']} event {ev['event_id']} for {ent_label} "
                f"(score={combined:.2f}); top deviations: {top_desc}."
            )
            alerts.append(
                AlertCandidate(
                    alert_id=f"alt-anom-{ev['event_id']}",
                    timestamp=ev["timestamp"],
                    score=round(combined, 4),
                    detector_type="anomaly",
                    mitre_tactic=_infer_tactic(ev),
                    mitre_technique="T1078" if ev["source"] == "idp" else None,
                    reason_codes=top_reasons,
                    explanation=explanation,
                    evidence_refs=[ev["event_id"]],
                    entities=dict(ev["entities"]),
                    source=ev["source"],
                    title=f"Behavioral Anomaly ({ev['source'].upper()})",
                    severity=score_to_severity(combined),
                    feature_attributions=attrs_list,
                )
            )

        return alerts
