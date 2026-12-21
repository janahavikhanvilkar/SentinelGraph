"""Temporal entity multigraph with TTL pruning and proxy/NAT degree caps."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import networkx as nx

from services.common import HIGH_FANOUT_PREFIXES, format_iso_ts, parse_iso_ts
from services.detector.models import AlertCandidate


def node_type_from_id(entity_id: str) -> str:
    if ":" in entity_id:
        return entity_id.split(":", 1)[0]
    return "unknown"


def node_label_from_id(entity_id: str) -> str:
    if ":" in entity_id:
        return entity_id.split(":", 1)[1]
    return entity_id


class TemporalEntityGraph:
    """NetworkX MultiDiGraph storing time-bounded entity relationships."""

    def __init__(self, ttl_minutes: int = 360, max_proxy_degree: int = 18) -> None:
        self.ttl = timedelta(minutes=ttl_minutes)
        self.max_proxy_degree = max_proxy_degree
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()
        self.pruned_edges_count = 0
        self.capped_edges_count = 0

    def is_high_fanout(self, node_id: str) -> bool:
        if node_id in HIGH_FANOUT_PREFIXES:
            return True
        if node_id.startswith(("host:proxy", "host:nat-gw", "ip:10.0.0.")):
            return True
        return self.graph.has_node(node_id) and self.graph.degree(node_id) >= self.max_proxy_degree

    def _ensure_node(self, node_id: str, ts_iso: str, source: str) -> None:
        ntype = node_type_from_id(node_id)
        if not self.graph.has_node(node_id):
            self.graph.add_node(
                node_id,
                id=node_id,
                type=ntype,
                label=node_label_from_id(node_id),
                first_seen=ts_iso,
                last_seen=ts_iso,
                sources={source},
                alert_count=0,
            )
        else:
            data = self.graph.nodes[node_id]
            if ts_iso < data["first_seen"]:
                data["first_seen"] = ts_iso
            if ts_iso > data["last_seen"]:
                data["last_seen"] = ts_iso
            data["sources"].add(source)

    def _add_directed_edge(
        self,
        src: str,
        dst: str,
        relation: str,
        ts_iso: str,
        event_id: str,
        alert_id: str,
        tactic: str,
        source: str,
        score: float,
    ) -> bool:
        if not src or not dst or src == dst:
            return False
        # Prevent high-fanout proxy/NAT hubs from exploding correlation components
        if (src in HIGH_FANOUT_PREFIXES or dst in HIGH_FANOUT_PREFIXES) and (
            self.graph.has_node(src) and self.graph.degree(src) >= self.max_proxy_degree
            or self.graph.has_node(dst) and self.graph.degree(dst) >= self.max_proxy_degree
        ):
            self.capped_edges_count += 1
            return False

        self._ensure_node(src, ts_iso, source)
        self._ensure_node(dst, ts_iso, source)
        edge_key = f"{alert_id}:{src}:{dst}:{relation}"
        self.graph.add_edge(
            src,
            dst,
            key=edge_key,
            relation=relation,
            timestamp=ts_iso,
            event_id=event_id,
            alert_id=alert_id,
            mitre_tactic=tactic,
            source=source,
            score=score,
        )
        return True

    def add_alert(self, alert: AlertCandidate, event_lookup: dict[str, dict[str, Any]] | None = None) -> None:
        ts_iso = alert.timestamp
        entities = alert.entities or {}
        user = entities.get("user")
        host = entities.get("host")
        ip = entities.get("ip")
        proc = entities.get("process")
        res = entities.get("resource")
        primary_ev = alert.evidence_refs[-1] if alert.evidence_refs else alert.alert_id

        for node_id in (user, host, ip, proc, res):
            if node_id:
                self._ensure_node(node_id, ts_iso, alert.source)
                self.graph.nodes[node_id]["alert_count"] += 1

        # Add semantically meaningful kill-chain directed edges
        if ip and user:
            self._add_directed_edge(ip, user, "authenticates_as", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)
        if user and host:
            self._add_directed_edge(user, host, "operates_on", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)
        elif ip and host:
            self._add_directed_edge(ip, host, "connects_to", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)
        if host and proc:
            self._add_directed_edge(host, proc, "executes", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)
        if proc and res:
            self._add_directed_edge(proc, res, "accesses", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)
        elif host and res:
            self._add_directed_edge(host, res, "accesses", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)
        elif user and res:
            self._add_directed_edge(user, res, "invokes", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)

        # Capture explicit lateral target_host edge when present
        if event_lookup and primary_ev in event_lookup:
            target_host = (event_lookup[primary_ev].get("attributes") or {}).get("target_host")
            if host and target_host and target_host.startswith("host:"):
                self._add_directed_edge(host, target_host, "pivots_to", ts_iso, primary_ev, alert.alert_id, alert.mitre_tactic, alert.source, alert.score)

    def prune_expired(self, reference_ts: datetime) -> int:
        cutoff = reference_ts - self.ttl
        to_remove: list[tuple[str, str, str]] = []
        for u, v, k, data in self.graph.edges(keys=True, data=True):
            edge_ts = parse_iso_ts(data["timestamp"])
            if edge_ts < cutoff:
                to_remove.append((u, v, k))
        for u, v, k in to_remove:
            self.graph.remove_edge(u, v, key=k)
        # Drop isolated nodes
        isolated = [n for n in self.graph.nodes if self.graph.degree(n) == 0]
        self.graph.remove_nodes_from(isolated)
        self.pruned_edges_count += len(to_remove)
        return len(to_remove)

    def serialize_subgraph(self, node_ids: set[str], alert_ids: set[str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        sub = self.graph.subgraph(node_ids)
        nodes: list[dict[str, Any]] = []
        for nid, data in sorted(sub.nodes(data=True)):
            nodes.append({
                "id": nid,
                "type": data.get("type", node_type_from_id(nid)),
                "label": data.get("label", node_label_from_id(nid)),
                "first_seen": data.get("first_seen", format_iso_ts(datetime.now())),
                "last_seen": data.get("last_seen", format_iso_ts(datetime.now())),
                "sources": sorted(list(data.get("sources", set()))),
                "alert_count": int(data.get("alert_count", 0)),
            })

        edges: list[dict[str, Any]] = []
        for u, v, k, data in sorted(sub.edges(keys=True, data=True), key=lambda item: (item[3]["timestamp"], item[2])):
            if alert_ids is not None and data.get("alert_id") not in alert_ids:
                continue
            edges.append({
                "id": k,
                "source": u,
                "target": v,
                "relation": data["relation"],
                "timestamp": data["timestamp"],
                "event_id": data["event_id"],
                "alert_id": data["alert_id"],
                "mitre_tactic": data["mitre_tactic"],
                "telemetry_source": data["source"],
                "score": round(float(data.get("score", 0.0)), 4),
            })
        return nodes, edges
