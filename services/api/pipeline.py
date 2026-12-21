"""End-to-end SentinelGraph ingestion, correlation, narration, and metrics pipeline."""

from __future__ import annotations

import json
from typing import Any

from services.api.db import DatabaseStore
from services.common import DATA_DIR, clamp
from services.correlator import IncidentCorrelator, compute_composite_risk
from services.detector import AlertCandidate, LayeredDetector
from services.generator import generate_dataset
from services.narrator import GroundedNarrator, PlaybookEngine
from services.normalizer import OCSFNormalizer


class SentinelPipeline:
    """Orchestrates normalization, layered detection, graph correlation, narration, and persistence."""

    def __init__(self, store: DatabaseStore | None = None) -> None:
        self.store = store or DatabaseStore()
        self.normalizer = OCSFNormalizer()
        self.detector = LayeredDetector()
        self.correlator = IncidentCorrelator(window_minutes=180, ttl_minutes=480)
        self.narrator = GroundedNarrator()
        self.playbooks = PlaybookEngine()

    def _enrich_and_persist_incidents(self, incidents_obj: list[Any]) -> list[dict[str, Any]]:
        serialized: list[dict[str, Any]] = []
        for inc in incidents_obj:
            inc_dict = inc.to_dict()
            # Preserve existing status & approvals if already in DB
            existing = self.store.get_incident(inc_dict["incident_id"])
            if existing:
                inc_dict["status"] = existing.get("status", "Open")

            summary, verify_meta = self.narrator.narrate(inc_dict)
            inc_dict["summary"] = summary
            inc_dict["summary_verification"] = verify_meta
            inc_dict["recommended_actions"] = self.playbooks.recommend(inc_dict)

            self.store.upsert_incident(inc_dict)
            # Persist deterministic replay snapshots at every unique alert timestamp
            self.store.clear_replay_snapshots(inc_dict["incident_id"])
            unique_ts = sorted({a["timestamp"] for a in inc_dict.get("alerts", [])})
            for ts_iso in unique_ts:
                snap = IncidentCorrelator.build_replay_snapshot(inc_dict, ts_iso)
                self.store.save_replay_snapshot(inc_dict["incident_id"], ts_iso, snap)

            serialized.append(self.store.get_incident(inc_dict["incident_id"]) or inc_dict)
        return serialized

    def ingest_raw_batch(self, raw_events: list[dict[str, Any]], reprocess_all: bool = True) -> dict[str, Any]:
        norm_res = self.normalizer.normalize_batch(raw_events)
        self.store.upsert_events(norm_res.events)

        prev_dropped = int(self.store.get_state("dropped_events", 0))
        prev_malformed = int(self.store.get_state("malformed_events", 0))
        self.store.set_state("dropped_events", prev_dropped + norm_res.dropped_count)
        self.store.set_state("malformed_events", prev_malformed + norm_res.malformed_count)

        events_for_detect = self.store.load_all_events() if reprocess_all else norm_res.events
        alerts = self.detector.detect(events_for_detect)
        self.store.replace_alerts([a.to_dict() for a in alerts])

        weights = self.store.get_feedback_weights()
        incidents_obj = self.correlator.correlate(alerts, events=events_for_detect, feedback_weights=weights)
        incidents = self._enrich_and_persist_incidents(incidents_obj)

        graph_stats = {
            "pruned_edges": self.correlator.last_graph.pruned_edges_count if self.correlator.last_graph else 0,
            "capped_edges": self.correlator.last_graph.capped_edges_count if self.correlator.last_graph else 0,
            "graph_nodes": self.correlator.last_graph.graph.number_of_nodes() if self.correlator.last_graph else 0,
            "graph_edges": self.correlator.last_graph.graph.number_of_edges() if self.correlator.last_graph else 0,
        }
        self.store.set_state("graph_stats", graph_stats)

        return {
            "received": len(raw_events),
            "normalized": len(norm_res.events),
            "dropped": norm_res.dropped_count,
            "malformed": norm_res.malformed_count,
            "errors": norm_res.errors[:10],
            "total_events": len(events_for_detect),
            "alert_count": len(alerts),
            "incident_count": len(incidents),
            "incidents": incidents,
            "alerts_preview": [a.to_dict() for a in alerts[-20:]],
        }

    def recalculate_incident_risk(self, incident_id: str) -> dict[str, Any] | None:
        inc = self.store.get_incident(incident_id)
        if not inc:
            return None
        weights = self.store.get_feedback_weights()
        fb_adj = 0.0
        for val in (inc.get("primary_entities") or {}).values():
            if val and val in weights:
                fb_adj += weights[val]
        rule_ids = {a.get("rule_id") for a in inc.get("alerts", []) if a.get("rule_id")}
        for rid in rule_ids:
            if rid in weights:
                fb_adj += weights[rid]
        fb_adj = clamp(fb_adj, -0.5, 0.5)

        alert_objs = [AlertCandidate(**a) for a in inc.get("alerts", [])]
        new_score, breakdown = compute_composite_risk(
            alert_objs,
            inc.get("nodes", []),
            inc.get("tactics", []),
            inc.get("sources", []),
            feedback_adjustment=fb_adj,
        )
        inc["risk_score"] = new_score
        inc["risk_breakdown"] = breakdown
        inc["feedback_weight"] = round(fb_adj, 4)
        summary, verify_meta = self.narrator.narrate(inc)
        inc["summary"] = summary
        inc["summary_verification"] = verify_meta
        self.store.upsert_incident(inc)
        return self.store.get_incident(incident_id)

    def seed_if_empty(self, total_events: int = 10000, seed: int = 42, malformed_count: int = 12) -> dict[str, Any] | None:
        if self.store.count_events() > 0:
            return None
        ds = generate_dataset(total_events=total_events, seed=seed, stealth=False, malformed_count=malformed_count)
        return self.ingest_raw_batch(ds.raw_events, reprocess_all=False)

    def get_metrics(self) -> dict[str, Any]:
        total_events = self.store.count_events()
        total_alerts = self.store.count_alerts()
        total_incidents = self.store.count_incidents()
        dropped = int(self.store.get_state("dropped_events", 0))
        malformed = int(self.store.get_state("malformed_events", 0))
        graph_stats = self.store.get_state("graph_stats", {})

        eval_path = DATA_DIR / "eval_results.json"
        eval_data: dict[str, Any] | None = None
        if eval_path.exists():
            with eval_path.open("r", encoding="utf-8") as fh:
                eval_data = json.load(fh)

        std = (eval_data or {}).get("standard", {})
        stealth = (eval_data or {}).get("stealth", {})
        delta = (eval_data or {}).get("stealth_delta", {})

        compression_ratio = round(total_events / max(1, total_incidents), 1) if total_events else 0.0
        alert_compression = round(total_events / max(1, total_alerts), 1) if total_events else 0.0

        return {
            "pipeline": {
                "total_events": total_events,
                "total_alerts": total_alerts,
                "total_incidents": total_incidents,
                "dropped_events": dropped,
                "malformed_events": malformed,
                "event_to_alert_ratio": alert_compression,
                "event_to_incident_ratio": compression_ratio,
                "graph_stats": graph_stats,
            },
            "compression_ratio": std.get("compression_ratio", compression_ratio),
            "precision": std.get("event_precision", 0.0),
            "recall": std.get("event_recall", 0.0),
            "f1": std.get("event_f1", 0.0),
            "fpr": std.get("event_fpr", 0.0),
            "campaign_recall": std.get("campaign_recall", 0.0),
            "stealth_delta": delta,
            "evaluation": eval_data,
        }
