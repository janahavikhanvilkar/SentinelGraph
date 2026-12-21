"""SQLAlchemy persistence supporting zero-config SQLite and PostgreSQL via DATABASE_URL."""

from __future__ import annotations

import json
import os
from typing import Any

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
    desc,
    func,
)
from sqlalchemy.orm import declarative_base, sessionmaker

from services.common import DATA_DIR, utc_now_iso

Base = declarative_base()


def resolve_database_url() -> str:
    env_url = os.getenv("DATABASE_URL", "").strip()
    if env_url:
        return env_url
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    db_path = DATA_DIR / "sentinelgraph.db"
    return f"sqlite:///{db_path.as_posix()}"


class EventModel(Base):
    __tablename__ = "events"
    event_id = Column(String(128), primary_key=True)
    timestamp = Column(String(64), index=True, nullable=False)
    source = Column(String(32), index=True, nullable=False)
    category = Column(String(64), nullable=False)
    entities_json = Column(Text, nullable=False)
    attributes_json = Column(Text, nullable=False)


class AlertModel(Base):
    __tablename__ = "alerts"
    alert_id = Column(String(192), primary_key=True)
    timestamp = Column(String(64), index=True, nullable=False)
    score = Column(Float, nullable=False)
    detector_type = Column(String(64), nullable=False)
    mitre_tactic = Column(String(64), index=True, nullable=False)
    source = Column(String(32), nullable=False)
    severity = Column(String(32), nullable=False)
    rule_id = Column(String(64), nullable=True)
    payload_json = Column(Text, nullable=False)


class IncidentModel(Base):
    __tablename__ = "incidents"
    incident_id = Column(String(64), primary_key=True)
    title = Column(String(256), nullable=False)
    risk_score = Column(Float, index=True, nullable=False)
    status = Column(String(32), index=True, nullable=False, default="Open")
    first_seen = Column(String(64), nullable=False)
    last_seen = Column(String(64), nullable=False)
    tactics_json = Column(Text, nullable=False)
    sources_json = Column(Text, nullable=False)
    alert_count = Column(Integer, nullable=False, default=0)
    payload_json = Column(Text, nullable=False)


class ReplaySnapshotModel(Base):
    __tablename__ = "replay_snapshots"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), index=True, nullable=False)
    replay_ts = Column(String(64), index=True, nullable=False)
    snapshot_json = Column(Text, nullable=False)


class AnalystNoteModel(Base):
    __tablename__ = "analyst_notes"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), index=True, nullable=False)
    author = Column(String(128), nullable=False)
    content = Column(Text, nullable=False)
    status_transition = Column(String(64), nullable=True)
    created_at = Column(String(64), nullable=False)


class ActionApprovalModel(Base):
    __tablename__ = "action_approvals"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), index=True, nullable=False)
    action_id = Column(String(128), index=True, nullable=False)
    playbook_id = Column(String(64), nullable=False)
    target_entity = Column(String(256), nullable=False)
    approved_by = Column(String(128), nullable=False)
    rationale = Column(Text, nullable=True)
    approved_at = Column(String(64), nullable=False)


class FeedbackModel(Base):
    __tablename__ = "feedback_records"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), index=True, nullable=True)
    alert_id = Column(String(192), nullable=True)
    entity_key = Column(String(256), nullable=True)
    rule_id = Column(String(64), nullable=True)
    label = Column(String(8), nullable=False)  # TP | FP
    analyst = Column(String(128), nullable=False)
    comment = Column(Text, nullable=True)
    weight_delta = Column(Float, nullable=False)
    created_at = Column(String(64), nullable=False)


class FeedbackWeightModel(Base):
    __tablename__ = "feedback_weights"
    key = Column(String(256), primary_key=True)
    weight = Column(Float, nullable=False, default=0.0)
    fp_count = Column(Integer, nullable=False, default=0)
    tp_count = Column(Integer, nullable=False, default=0)
    updated_at = Column(String(64), nullable=False)


class PipelineStateModel(Base):
    __tablename__ = "pipeline_state"
    key = Column(String(64), primary_key=True)
    value_json = Column(Text, nullable=False)


class DatabaseStore:
    """Thread-safe repository wrapper around SQLAlchemy."""

    def __init__(self, database_url: str | None = None) -> None:
        self.url = database_url or resolve_database_url()
        connect_args = {"check_same_thread": False} if self.url.startswith("sqlite") else {}
        self.engine = create_engine(self.url, connect_args=connect_args, future=True)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False, future=True)
        Base.metadata.create_all(self.engine)

    def count_events(self) -> int:
        with self.Session() as s:
            return int(s.query(func.count(EventModel.event_id)).scalar() or 0)

    def count_alerts(self) -> int:
        with self.Session() as s:
            return int(s.query(func.count(AlertModel.alert_id)).scalar() or 0)

    def count_incidents(self) -> int:
        with self.Session() as s:
            return int(s.query(func.count(IncidentModel.incident_id)).scalar() or 0)

    def upsert_events(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        with self.Session() as s:
            for ev in events:
                s.merge(EventModel(
                    event_id=ev["event_id"],
                    timestamp=ev["timestamp"],
                    source=ev["source"],
                    category=ev["category"],
                    entities_json=json.dumps(ev["entities"]),
                    attributes_json=json.dumps(ev["attributes"]),
                ))
            s.commit()

    def load_all_events(self) -> list[dict[str, Any]]:
        with self.Session() as s:
            rows = s.query(EventModel).order_by(EventModel.timestamp, EventModel.event_id).all()
            return [
                {
                    "event_id": r.event_id,
                    "timestamp": r.timestamp,
                    "source": r.source,
                    "category": r.category,
                    "entities": json.loads(r.entities_json),
                    "attributes": json.loads(r.attributes_json),
                }
                for r in rows
            ]

    def replace_alerts(self, alerts: list[dict[str, Any]]) -> None:
        with self.Session() as s:
            s.query(AlertModel).delete()
            for a in alerts:
                s.merge(AlertModel(
                    alert_id=a["alert_id"],
                    timestamp=a["timestamp"],
                    score=float(a["score"]),
                    detector_type=a["detector_type"],
                    mitre_tactic=a["mitre_tactic"],
                    source=a["source"],
                    severity=a["severity"],
                    rule_id=a.get("rule_id"),
                    payload_json=json.dumps(a),
                ))
            s.commit()

    def upsert_incident(self, inc: dict[str, Any]) -> None:
        with self.Session() as s:
            existing = s.get(IncidentModel, inc["incident_id"])
            if existing:
                # Preserve analyst status updates & approved action state across re-correlation
                old_payload = json.loads(existing.payload_json)
                inc["status"] = existing.status
                old_actions = {
                    a["action_id"]: a
                    for a in old_payload.get("recommended_actions", [])
                    if a.get("status") == "approved"
                }
                for act in inc.get("recommended_actions", []):
                    if act["action_id"] in old_actions:
                        act["status"] = "approved"
                        act["approved_by"] = old_actions[act["action_id"]].get("approved_by")
                        act["approved_at"] = old_actions[act["action_id"]].get("approved_at")

            s.merge(IncidentModel(
                incident_id=inc["incident_id"],
                title=inc["title"],
                risk_score=float(inc["risk_score"]),
                status=inc.get("status", "Open"),
                first_seen=inc["first_seen"],
                last_seen=inc["last_seen"],
                tactics_json=json.dumps(inc.get("tactics", [])),
                sources_json=json.dumps(inc.get("sources", [])),
                alert_count=int(inc.get("alert_count", 0)),
                payload_json=json.dumps(inc),
            ))
            s.commit()

    def list_incidents(
        self,
        min_risk: float | None = None,
        status: str | None = None,
        tactic: str | None = None,
    ) -> list[dict[str, Any]]:
        with self.Session() as s:
            q = s.query(IncidentModel)
            if min_risk is not None:
                q = q.filter(IncidentModel.risk_score >= min_risk)
            if status:
                q = q.filter(IncidentModel.status == status)
            rows = q.order_by(desc(IncidentModel.risk_score), IncidentModel.first_seen).all()
            out: list[dict[str, Any]] = []
            for r in rows:
                tactics = json.loads(r.tactics_json)
                if tactic and tactic.lower() not in {t.lower() for t in tactics}:
                    continue
                payload = json.loads(r.payload_json)
                payload["status"] = r.status
                payload["risk_score"] = r.risk_score
                out.append(payload)
            return out

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self.Session() as s:
            r = s.get(IncidentModel, incident_id)
            if not r:
                return None
            payload = json.loads(r.payload_json)
            payload["status"] = r.status
            payload["risk_score"] = r.risk_score
            return payload

    def save_replay_snapshot(self, incident_id: str, replay_ts: str, snapshot: dict[str, Any]) -> None:
        with self.Session() as s:
            s.add(ReplaySnapshotModel(
                incident_id=incident_id,
                replay_ts=replay_ts,
                snapshot_json=json.dumps(snapshot),
            ))
            s.commit()

    def clear_replay_snapshots(self, incident_id: str) -> None:
        with self.Session() as s:
            s.query(ReplaySnapshotModel).filter(ReplaySnapshotModel.incident_id == incident_id).delete()
            s.commit()

    def add_note(
        self,
        incident_id: str,
        author: str,
        content: str,
        status_transition: str | None = None,
    ) -> dict[str, Any]:
        ts = utc_now_iso()
        with self.Session() as s:
            row = AnalystNoteModel(
                incident_id=incident_id,
                author=author,
                content=content,
                status_transition=status_transition,
                created_at=ts,
            )
            s.add(row)
            if status_transition:
                inc_row = s.get(IncidentModel, incident_id)
                if inc_row:
                    inc_row.status = status_transition
                    payload = json.loads(inc_row.payload_json)
                    payload["status"] = status_transition
                    inc_row.payload_json = json.dumps(payload)
            s.commit()
            return {
                "id": row.id,
                "incident_id": incident_id,
                "author": author,
                "content": content,
                "status_transition": status_transition,
                "created_at": ts,
            }

    def record_action_approval(
        self,
        incident_id: str,
        action_id: str,
        approved_by: str,
        rationale: str | None = None,
    ) -> dict[str, Any] | None:
        ts = utc_now_iso()
        with self.Session() as s:
            inc_row = s.get(IncidentModel, incident_id)
            if not inc_row:
                return None
            payload = json.loads(inc_row.payload_json)
            target_action = None
            for act in payload.get("recommended_actions", []):
                if act["action_id"] == action_id:
                    act["status"] = "approved"
                    act["approved_by"] = approved_by
                    act["approved_at"] = ts
                    target_action = act
                    break
            if target_action is None:
                return None
            inc_row.payload_json = json.dumps(payload)
            s.add(ActionApprovalModel(
                incident_id=incident_id,
                action_id=action_id,
                playbook_id=target_action["playbook_id"],
                target_entity=target_action["target_entity"],
                approved_by=approved_by,
                rationale=rationale or "",
                approved_at=ts,
            ))
            s.commit()
            return target_action

    def get_feedback_weights(self) -> dict[str, float]:
        with self.Session() as s:
            rows = s.query(FeedbackWeightModel).all()
            return {r.key: float(r.weight) for r in rows}

    def record_feedback(
        self,
        label: str,
        analyst: str,
        incident_id: str | None = None,
        alert_id: str | None = None,
        entity_key: str | None = None,
        rule_id: str | None = None,
        comment: str | None = None,
    ) -> dict[str, Any]:
        ts = utc_now_iso()
        delta = -0.18 if label == "FP" else 0.12
        weight_keys = [k for k in (entity_key, rule_id) if k]

        with self.Session() as s:
            rec = FeedbackModel(
                incident_id=incident_id,
                alert_id=alert_id,
                entity_key=entity_key,
                rule_id=rule_id,
                label=label,
                analyst=analyst,
                comment=comment or "",
                weight_delta=delta,
                created_at=ts,
            )
            s.add(rec)

            updated_weights: dict[str, float] = {}
            for key in weight_keys:
                row = s.get(FeedbackWeightModel, key)
                if row is None:
                    row = FeedbackWeightModel(
                        key=key,
                        weight=max(-0.5, min(0.5, delta)),
                        fp_count=1 if label == "FP" else 0,
                        tp_count=1 if label == "TP" else 0,
                        updated_at=ts,
                    )
                    s.add(row)
                else:
                    row.weight = max(-0.5, min(0.5, float(row.weight) + delta))
                    if label == "FP":
                        row.fp_count += 1
                    else:
                        row.tp_count += 1
                    row.updated_at = ts
                updated_weights[key] = round(float(row.weight), 4)

            s.commit()
            return {
                "id": rec.id,
                "incident_id": incident_id,
                "alert_id": alert_id,
                "entity_key": entity_key,
                "rule_id": rule_id,
                "label": label,
                "analyst": analyst,
                "comment": comment or "",
                "weight_delta": delta,
                "updated_weights": updated_weights,
                "created_at": ts,
            }

    def get_incident_history(self, incident_id: str) -> dict[str, Any]:
        with self.Session() as s:
            notes = (
                s.query(AnalystNoteModel)
                .filter(AnalystNoteModel.incident_id == incident_id)
                .order_by(desc(AnalystNoteModel.created_at), desc(AnalystNoteModel.id))
                .all()
            )
            approvals = (
                s.query(ActionApprovalModel)
                .filter(ActionApprovalModel.incident_id == incident_id)
                .order_by(desc(ActionApprovalModel.approved_at), desc(ActionApprovalModel.id))
                .all()
            )
            feedback = (
                s.query(FeedbackModel)
                .filter(FeedbackModel.incident_id == incident_id)
                .order_by(desc(FeedbackModel.created_at), desc(FeedbackModel.id))
                .all()
            )
            return {
                "notes": [
                    {
                        "id": n.id,
                        "author": n.author,
                        "content": n.content,
                        "status_transition": n.status_transition,
                        "created_at": n.created_at,
                    }
                    for n in notes
                ],
                "approvals": [
                    {
                        "id": a.id,
                        "action_id": a.action_id,
                        "playbook_id": a.playbook_id,
                        "target_entity": a.target_entity,
                        "approved_by": a.approved_by,
                        "rationale": a.rationale,
                        "approved_at": a.approved_at,
                    }
                    for a in approvals
                ],
                "feedback": [
                    {
                        "id": f.id,
                        "alert_id": f.alert_id,
                        "entity_key": f.entity_key,
                        "rule_id": f.rule_id,
                        "label": f.label,
                        "analyst": f.analyst,
                        "comment": f.comment,
                        "weight_delta": f.weight_delta,
                        "created_at": f.created_at,
                    }
                    for f in feedback
                ],
            }

    def set_state(self, key: str, value: Any) -> None:
        with self.Session() as s:
            s.merge(PipelineStateModel(key=key, value_json=json.dumps(value)))
            s.commit()

    def get_state(self, key: str, default: Any = None) -> Any:
        with self.Session() as s:
            row = s.get(PipelineStateModel, key)
            if not row:
                return default
            return json.loads(row.value_json)
