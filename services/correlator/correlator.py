"""Sliding-window incident clustering, ATT&CK progression, and bounded risk scoring."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from typing import Any

from services.common import (
    HIGH_FANOUT_PREFIXES,
    TACTIC_INDEX,
    TACTIC_ORDER,
    asset_criticality_for,
    clamp,
    parse_iso_ts,
)
from services.correlator.graph import TemporalEntityGraph
from services.detector.models import AlertCandidate


@dataclass
class IncidentRecord:
    incident_id: str
    title: str
    risk_score: float
    status: str  # Open | Investigating | Contained | Closed
    first_seen: str
    last_seen: str
    tactics: list[str]
    tactic_progression_ratio: float
    sources: list[str]
    alert_count: int
    event_ids: list[str]
    primary_entities: dict[str, str | None]
    risk_breakdown: dict[str, float]
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    summary_verification: dict[str, Any] = field(default_factory=dict)
    recommended_actions: list[dict[str, Any]] = field(default_factory=list)
    feedback_weight: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_composite_risk(
    alerts: list[AlertCandidate],
    nodes: list[dict[str, Any]],
    tactics: list[str],
    sources: list[str],
    feedback_adjustment: float = 0.0,
) -> tuple[float, dict[str, float]]:
    """Bounded [0, 100] composite risk formula combining five weighted factors."""
    if not alerts:
        return 0.0, {
            "peak_anomaly": 0.0,
            "stage_progression": 0.0,
            "asset_criticality": 0.0,
            "source_corroboration": 0.0,
            "feedback_adjustment": round(feedback_adjustment, 4),
        }

    peak_anomaly = clamp(max(a.score for a in alerts), 0.0, 1.0)
    # Progression combines unique tactics covered and deepest ATT&CK stage reached
    deepest_idx = max((TACTIC_INDEX.get(t, 0) for t in tactics), default=0)
    coverage_ratio = len(set(tactics)) / len(TACTIC_ORDER)
    depth_ratio = (deepest_idx + 1) / len(TACTIC_ORDER)
    stage_progression = clamp(0.65 * coverage_ratio + 0.35 * depth_ratio, 0.0, 1.0)

    # Asset criticality across entities present in the subgraph
    crit = 0.45
    for node in nodes:
        nid = node["id"]
        ntype = node["type"]
        if ntype in {"resource", "host", "user"}:
            crit = max(crit, asset_criticality_for({ntype: nid}, fallback=0.45))
    asset_criticality = clamp(crit, 0.0, 1.0)

    # Multi-source corroboration saturates across all 5 sources
    source_corroboration = clamp(len(set(sources)) / 5.0, 0.0, 1.0)

    raw_01 = (
        0.30 * peak_anomaly
        + 0.25 * stage_progression
        + 0.20 * asset_criticality
        + 0.15 * source_corroboration
        + 0.10 * clamp(0.5 + feedback_adjustment, 0.0, 1.0)
    )
    score_100 = round(clamp(raw_01 * 100.0, 0.0, 100.0), 1)
    breakdown = {
        "peak_anomaly": round(peak_anomaly, 4),
        "stage_progression": round(stage_progression, 4),
        "asset_criticality": round(asset_criticality, 4),
        "source_corroboration": round(source_corroboration, 4),
        "feedback_adjustment": round(feedback_adjustment, 4),
    }
    return score_100, breakdown


def _alert_pivot_keys(alert: AlertCandidate, ignore_hubs: bool = True) -> set[str]:
    keys: set[str] = set()
    entities = alert.entities or {}
    user = entities.get("user")
    ip = entities.get("ip")
    host = entities.get("host")

    if user and (not ignore_hubs or user not in HIGH_FANOUT_PREFIXES):
        keys.add(user)
    if ip and not ip.startswith(("ip:10.", "ip:172.16.", "ip:192.168.")) and (not ignore_hubs or ip not in HIGH_FANOUT_PREFIXES):
        keys.add(ip)
    if not keys and host and (not ignore_hubs or host not in HIGH_FANOUT_PREFIXES):
        keys.add(host)
    return keys


class IncidentCorrelator:
    """Clusters temporal entity-graph alerts into ranked Incident records."""

    def __init__(
        self,
        window_minutes: int = 180,
        ttl_minutes: int = 480,
        max_proxy_degree: int = 18,
    ) -> None:
        self.window = timedelta(minutes=window_minutes)
        self.ttl_minutes = ttl_minutes
        self.max_proxy_degree = max_proxy_degree
        self.last_graph: TemporalEntityGraph | None = None

    def _build_title(self, primary_entities: dict[str, str | None], tactics: list[str]) -> str:
        user = primary_entities.get("user")
        host = primary_entities.get("host")
        actor = user.split(":", 1)[1] if user else (host.split(":", 1)[1] if host else "entity")
        if len(tactics) >= 2:
            return f"{tactics[0]} to {tactics[-1]} ({actor})"
        if tactics:
            return f"{tactics[0]} Activity ({actor})"
        return f"Correlated Activity ({actor})"

    def correlate(
        self,
        alerts: list[AlertCandidate],
        events: list[dict[str, Any]] | None = None,
        feedback_weights: dict[str, float] | None = None,
        min_cluster_alerts: int = 2,
        solo_score_floor: float = 0.90,
    ) -> list[IncidentRecord]:
        if not alerts:
            return []

        weights = feedback_weights or {}
        event_lookup = {ev["event_id"]: ev for ev in (events or [])}
        ordered = sorted(alerts, key=lambda a: (a.timestamp, a.alert_id))

        teg = TemporalEntityGraph(ttl_minutes=self.ttl_minutes, max_proxy_degree=self.max_proxy_degree)
        for alert in ordered:
            teg.add_alert(alert, event_lookup=event_lookup)
        self.last_graph = teg

        # Sliding-window connected-component clustering over canonical user/host/external-IP keys
        clusters: list[dict[str, Any]] = []
        for alert in ordered:
            ts = parse_iso_ts(alert.timestamp)
            pivots = _alert_pivot_keys(alert)
            # Only add lateral target_host as a merge pivot when user/external-IP is absent
            if not pivots:
                primary_ev = alert.evidence_refs[-1] if alert.evidence_refs else ""
                if primary_ev in event_lookup:
                    t_host = (event_lookup[primary_ev].get("attributes") or {}).get("target_host")
                    if t_host and t_host.startswith("host:"):
                        pivots.add(t_host)

            matching_indices = [
                i for i, cl in enumerate(clusters)
                if (ts - cl["last_ts"]) <= self.window and bool(pivots & cl["pivots"])
            ]

            if not matching_indices:
                clusters.append({
                    "alerts": [alert],
                    "pivots": set(pivots),
                    "first_ts": ts,
                    "last_ts": ts,
                })
            else:
                # Merge all matching clusters into the first one
                root_idx = matching_indices[0]
                root = clusters[root_idx]
                root["alerts"].append(alert)
                root["pivots"].update(pivots)
                root["first_ts"] = min(root["first_ts"], ts)
                root["last_ts"] = max(root["last_ts"], ts)

                for other_idx in reversed(matching_indices[1:]):
                    other = clusters.pop(other_idx)
                    root["alerts"].extend(other["alerts"])
                    root["pivots"].update(other["pivots"])
                    root["first_ts"] = min(root["first_ts"], other["first_ts"])
                    root["last_ts"] = max(root["last_ts"], other["last_ts"])

        incidents: list[IncidentRecord] = []
        for cl in clusters:
            cl_alerts: list[AlertCandidate] = sorted(cl["alerts"], key=lambda a: (a.timestamp, a.alert_id))
            peak = max(a.score for a in cl_alerts)
            tactic_set = {a.mitre_tactic for a in cl_alerts}
            # Suppress isolated low-confidence noise while preserving multi-alert chains & critical singletons
            if len(cl_alerts) < min_cluster_alerts and peak < solo_score_floor and len(tactic_set) < 2:
                continue

            ordered_tactics = sorted(tactic_set, key=lambda t: TACTIC_INDEX.get(t, 99))
            sources = sorted({a.source for a in cl_alerts})
            event_ids = list(dict.fromkeys(ref for a in cl_alerts for ref in a.evidence_refs))
            alert_ids = {a.alert_id for a in cl_alerts}

            node_ids: set[str] = set()
            for a in cl_alerts:
                for val in (a.entities or {}).values():
                    if val:
                        node_ids.add(val)
                pe = a.evidence_refs[-1] if a.evidence_refs else ""
                if pe in event_lookup:
                    th = (event_lookup[pe].get("attributes") or {}).get("target_host")
                    if th:
                        node_ids.add(th)

            nodes, edges = teg.serialize_subgraph(node_ids, alert_ids=alert_ids)

            # Determine primary entities by frequency
            primary_entities: dict[str, str | None] = {
                "user": None,
                "host": None,
                "ip": None,
                "resource": None,
            }
            for ntype in primary_entities:
                candidates = [n for n in nodes if n["type"] == ntype]
                if candidates:
                    candidates.sort(key=lambda n: (-n["alert_count"], n["id"]))
                    primary_entities[ntype] = candidates[0]["id"]

            # Local analyst feedback weight lookup across entities and rule IDs
            fb_adj = 0.0
            for key_ent in primary_entities.values():
                if key_ent and key_ent in weights:
                    fb_adj += weights[key_ent]
            rule_keys = {a.rule_id for a in cl_alerts if a.rule_id}
            for rk in rule_keys:
                if rk in weights:
                    fb_adj += weights[rk]
            fb_adj = clamp(fb_adj, -0.5, 0.5)

            risk_score, risk_breakdown = compute_composite_risk(
                cl_alerts,
                nodes,
                ordered_tactics,
                sources,
                feedback_adjustment=fb_adj,
            )

            # Stable deterministic incident ID from primary entities + first event_id
            sig = f"{primary_entities.get('user') or ''}|{primary_entities.get('host') or ''}|{event_ids[0] if event_ids else cl_alerts[0].alert_id}"
            short_hash = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:8].upper()
            incident_id = f"INC-{short_hash}"

            incidents.append(
                IncidentRecord(
                    incident_id=incident_id,
                    title=self._build_title(primary_entities, ordered_tactics),
                    risk_score=risk_score,
                    status="Open",
                    first_seen=cl_alerts[0].timestamp,
                    last_seen=cl_alerts[-1].timestamp,
                    tactics=ordered_tactics,
                    tactic_progression_ratio=round(len(ordered_tactics) / len(TACTIC_ORDER), 3),
                    sources=sources,
                    alert_count=len(cl_alerts),
                    event_ids=event_ids,
                    primary_entities=primary_entities,
                    risk_breakdown=risk_breakdown,
                    nodes=nodes,
                    edges=edges,
                    alerts=[a.to_dict() for a in cl_alerts],
                    feedback_weight=round(fb_adj, 4),
                )
            )

        incidents.sort(key=lambda inc: (-inc.risk_score, -len(inc.tactics), inc.first_seen, inc.incident_id))
        return incidents

    @staticmethod
    def build_replay_snapshot(incident: dict[str, Any], ts_iso: str) -> dict[str, Any]:
        """Return deterministic subgraph state strictly at or before `ts_iso`."""
        cutoff = parse_iso_ts(ts_iso)
        edges = [e for e in incident.get("edges", []) if parse_iso_ts(e["timestamp"]) <= cutoff]
        alerts = [a for a in incident.get("alerts", []) if parse_iso_ts(a["timestamp"]) <= cutoff]

        active_node_ids: set[str] = set()
        for edge in edges:
            active_node_ids.add(edge["source"])
            active_node_ids.add(edge["target"])
        for alert in alerts:
            for val in (alert.get("entities") or {}).values():
                if val:
                    active_node_ids.add(val)

        nodes = [n for n in incident.get("nodes", []) if n["id"] in active_node_ids]
        tactics_seen = list(dict.fromkeys(a["mitre_tactic"] for a in alerts))
        all_timestamps = sorted({a["timestamp"] for a in incident.get("alerts", [])})

        return {
            "incident_id": incident["incident_id"],
            "replay_ts": ts_iso,
            "first_seen": incident["first_seen"],
            "last_seen": incident["last_seen"],
            "available_timestamps": all_timestamps,
            "nodes": nodes,
            "edges": edges,
            "alerts": alerts,
            "tactics_observed": tactics_seen,
            "alert_count": len(alerts),
            "edge_count": len(edges),
            "node_count": len(nodes),
        }
