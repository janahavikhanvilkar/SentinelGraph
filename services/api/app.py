"""FastAPI REST and WebSocket server for SentinelGraph."""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from services.api.db import DatabaseStore
from services.api.pipeline import SentinelPipeline
from services.common import INCIDENT_STATUSES, parse_iso_ts, utc_now_iso
from services.correlator import IncidentCorrelator


class ConnectionManager:
    """Broadcasts alert and incident graph deltas to connected WebSocket clients."""

    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        stale: list[WebSocket] = []
        for ws in list(self.active):
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)


ws_manager = ConnectionManager()
store = DatabaseStore()
pipeline = SentinelPipeline(store=store)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    auto_seed = os.getenv("AUTO_SEED", "true").lower() in {"1", "true", "yes"}
    if auto_seed:
        pipeline.seed_if_empty(total_events=10000, seed=42, malformed_count=12)
    yield


app = FastAPI(title="SentinelGraph API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class IngestBatchRequest(BaseModel):
    events: list[dict[str, Any]]
    reprocess_all: bool = True


class NoteRequest(BaseModel):
    author: str = Field(default="soc_analyst", min_length=1, max_length=128)
    content: str = Field(min_length=1, max_length=4000)
    status: str | None = Field(default=None)


class ApproveActionRequest(BaseModel):
    approved_by: str = Field(default="soc_lead", min_length=1, max_length=128)
    rationale: str | None = Field(default="")


class FeedbackRequest(BaseModel):
    label: str = Field(pattern="^(TP|FP)$")
    analyst: str = Field(default="soc_analyst", min_length=1, max_length=128)
    incident_id: str | None = None
    alert_id: str | None = None
    entity_key: str | None = None
    rule_id: str | None = None
    comment: str | None = ""


@app.get("/api/v1/health")
def healthcheck() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/ingest/batch")
async def ingest_batch(payload: IngestBatchRequest) -> dict[str, Any]:
    result = pipeline.ingest_raw_batch(payload.events, reprocess_all=payload.reprocess_all)
    await ws_manager.broadcast({
        "type": "batch_ingested",
        "timestamp": utc_now_iso(),
        "normalized": result["normalized"],
        "dropped": result["dropped"],
        "alert_count": result["alert_count"],
        "incident_count": result["incident_count"],
        "incidents": [
            {
                "incident_id": i["incident_id"],
                "title": i["title"],
                "risk_score": i["risk_score"],
                "status": i["status"],
                "tactics": i["tactics"],
                "alert_count": i["alert_count"],
            }
            for i in result["incidents"]
        ],
    })
    return {
        "received": result["received"],
        "normalized": result["normalized"],
        "dropped": result["dropped"],
        "malformed": result["malformed"],
        "errors": result["errors"],
        "total_events": result["total_events"],
        "alert_count": result["alert_count"],
        "incident_count": result["incident_count"],
    }


@app.get("/api/v1/incidents")
def list_incidents(
    min_risk: float | None = Query(default=None, ge=0.0, le=100.0),
    status: str | None = Query(default=None),
    tactic: str | None = Query(default=None),
) -> dict[str, Any]:
    incidents = store.list_incidents(min_risk=min_risk, status=status, tactic=tactic)
    return {
        "count": len(incidents),
        "total_events": store.count_events(),
        "total_alerts": store.count_alerts(),
        "dropped_events": int(store.get_state("dropped_events", 0)),
        "incidents": incidents,
    }


@app.get("/api/v1/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict[str, Any]:
    inc = store.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    inc["history"] = store.get_incident_history(incident_id)
    return inc


@app.get("/api/v1/incidents/{incident_id}/replay")
def replay_incident(incident_id: str, ts: str = Query(..., description="ISO timestamp cutoff")) -> dict[str, Any]:
    inc = store.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    try:
        parse_iso_ts(ts)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid ISO timestamp: {exc}") from exc
    return IncidentCorrelator.build_replay_snapshot(inc, ts)


@app.post("/api/v1/incidents/{incident_id}/notes")
async def add_incident_note(incident_id: str, req: NoteRequest) -> dict[str, Any]:
    inc = store.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    if req.status is not None and req.status not in INCIDENT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status {req.status!r}; allowed: {list(INCIDENT_STATUSES)}",
        )
    note = store.add_note(incident_id, req.author, req.content, status_transition=req.status)
    updated = store.get_incident(incident_id)
    await ws_manager.broadcast({
        "type": "incident_updated",
        "timestamp": utc_now_iso(),
        "incident_id": incident_id,
        "status": updated["status"] if updated else req.status,
        "risk_score": updated["risk_score"] if updated else inc["risk_score"],
    })
    return {"note": note, "status": updated["status"] if updated else inc["status"]}


@app.post("/api/v1/incidents/{incident_id}/actions/{action_id}/approve")
async def approve_action(incident_id: str, action_id: str, req: ApproveActionRequest) -> dict[str, Any]:
    action = store.record_action_approval(incident_id, action_id, req.approved_by, req.rationale)
    if not action:
        raise HTTPException(status_code=404, detail="Incident or playbook action not found")
    await ws_manager.broadcast({
        "type": "action_approved",
        "timestamp": utc_now_iso(),
        "incident_id": incident_id,
        "action_id": action_id,
        "approved_by": req.approved_by,
    })
    return {"action": action}


@app.post("/api/v1/feedback")
async def submit_feedback(req: FeedbackRequest) -> dict[str, Any]:
    # Infer entity_key/rule_id from incident/alert if omitted
    entity_key = req.entity_key
    rule_id = req.rule_id
    if req.incident_id:
        inc = store.get_incident(req.incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail=f"Incident {req.incident_id} not found")
        if not entity_key:
            primary = inc.get("primary_entities") or {}
            entity_key = primary.get("user") or primary.get("host") or primary.get("ip")
        if req.alert_id and not rule_id:
            match = next((a for a in inc.get("alerts", []) if a["alert_id"] == req.alert_id), None)
            if match:
                rule_id = match.get("rule_id")

    fb = store.record_feedback(
        label=req.label,
        analyst=req.analyst,
        incident_id=req.incident_id,
        alert_id=req.alert_id,
        entity_key=entity_key,
        rule_id=rule_id,
        comment=req.comment,
    )

    recalculated = None
    if req.incident_id:
        recalculated = pipeline.recalculate_incident_risk(req.incident_id)
        if recalculated:
            await ws_manager.broadcast({
                "type": "risk_recalculated",
                "timestamp": utc_now_iso(),
                "incident_id": req.incident_id,
                "risk_score": recalculated["risk_score"],
                "feedback_weight": recalculated["feedback_weight"],
            })

    return {
        "feedback": fb,
        "updated_incident": recalculated,
        "local_weights": store.get_feedback_weights(),
    }


@app.get("/api/v1/metrics")
def get_metrics() -> dict[str, Any]:
    return pipeline.get_metrics()


@app.websocket("/api/v1/stream")
async def stream_updates(ws: WebSocket) -> None:
    await ws_manager.connect(ws)
    try:
        incidents = store.list_incidents()
        await ws.send_json({
            "type": "snapshot",
            "timestamp": utc_now_iso(),
            "incident_count": len(incidents),
            "alert_count": store.count_alerts(),
            "event_count": store.count_events(),
            "incidents": [
                {
                    "incident_id": i["incident_id"],
                    "title": i["title"],
                    "risk_score": i["risk_score"],
                    "status": i["status"],
                }
                for i in incidents
            ],
        })
        while True:
            try:
                await asyncio.wait_for(ws.receive_text(), timeout=30.0)
            except asyncio.TimeoutError:
                await ws.send_json({"type": "heartbeat", "timestamp": utc_now_iso()})
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
    except Exception:
        ws_manager.disconnect(ws)
