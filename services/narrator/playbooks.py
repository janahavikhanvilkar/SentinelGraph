"""Approval-gated containment playbook recommender."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from services.common import PLAYBOOKS_PATH


class PlaybookEngine:
    """Maps correlated incident tactics and entities to approval-gated containment playbooks."""

    def __init__(self, playbooks_path: Path | None = None) -> None:
        self.path = playbooks_path or PLAYBOOKS_PATH
        self.playbooks: list[dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        with self.path.open("r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        self.playbooks = list(doc.get("playbooks", []))

    def recommend(self, incident: dict[str, Any]) -> list[dict[str, Any]]:
        tactics = set(incident.get("tactics", []))
        primary = incident.get("primary_entities") or {}
        nodes = incident.get("nodes") or []
        risk = float(incident.get("risk_score", 0.0))

        recommendations: list[dict[str, Any]] = []
        for pb in self.playbooks:
            pb_tactics = set(pb.get("tactics", []))
            matched = sorted(tactics & pb_tactics)
            if not matched:
                continue

            sev_floor = pb.get("severity_floor", "medium")
            if sev_floor == "high" and risk < 55.0:
                continue

            target_type = pb.get("target_entity", "user")
            target_id = primary.get(target_type)
            if not target_id:
                candidates = [n["id"] for n in nodes if n.get("type") == target_type]
                if target_type == "ip":
                    # Prefer external IP over RFC1918 corporate IP
                    ext = [c for c in candidates if not c.startswith(("ip:10.", "ip:172.16.", "ip:192.168."))]
                    target_id = ext[0] if ext else (candidates[0] if candidates else None)
                else:
                    target_id = candidates[0] if candidates else None

            if not target_id:
                continue

            action_id = f"{pb['id'].lower()}-{incident['incident_id'].lower()}"
            recommendations.append({
                "action_id": action_id,
                "playbook_id": pb["id"],
                "title": pb["title"],
                "action_type": pb["action_type"],
                "target_entity": target_id,
                "matched_tactics": matched,
                "approval_required": True,
                "status": "pending_approval",
                "approved_by": None,
                "approved_at": None,
                "description": pb["description"],
                "blast_radius": pb["blast_radius"],
                "rollback_prerequisites": list(pb.get("rollback_prerequisites", [])),
                "estimated_disruption": pb.get("estimated_disruption", "Unknown"),
            })

        return recommendations
