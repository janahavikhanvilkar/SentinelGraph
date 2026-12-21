# API Specification

Base URL: `http://localhost:8000`

All timestamps are ISO-8601 UTC strings (`YYYY-MM-DDTHH:MM:SSZ`).

---

## `POST /api/v1/ingest/batch`

Normalize a raw batch of multi-source events, validate against `configs/schema_ocsf.json`, run layered detection, re-correlate incidents, persist results, and broadcast a `batch_ingested` frame on `WS /api/v1/stream`.

**Request Body**

```json
{
  "events": [
    {
      "event_id": "evt-ext-001",
      "timestamp": "2026-12-20T12:00:00Z",
      "source": "idp",
      "event_type": "sso_login",
      "actor_email": "alice@corp.local",
      "client_ip": "198.51.100.44",
      "device": "wkst-fin-04",
      "result": "success",
      "mfa_verified": false,
      "geo_country": "RU",
      "asn": "AS20473"
    }
  ],
  "reprocess_all": true
}
```

**Response `200`**

```json
{
  "received": 1,
  "normalized": 1,
  "dropped": 0,
  "malformed": 0,
  "errors": [],
  "total_events": 10001,
  "alert_count": 36,
  "incident_count": 3
}
```

---

## `GET /api/v1/incidents`

Return correlated incidents ranked by descending `risk_score`.

**Query Parameters**

| Parameter | Type | Description |
|---|---|---|
| `min_risk` | float (0–100) | Exclude incidents with `risk_score < min_risk` |
| `status` | string | Filter by `Open`, `Investigating`, `Contained`, or `Closed` |
| `tactic` | string | Filter incidents containing the MITRE ATT&CK tactic |

**Response `200`**

```json
{
  "count": 3,
  "total_events": 10000,
  "total_alerts": 35,
  "dropped_events": 12,
  "incidents": [
    {
      "incident_id": "INC-76B5090E",
      "title": "Initial Access to Exfiltration (alice)",
      "risk_score": 94.7,
      "status": "Open",
      "first_seen": "2026-12-20T07:15:00Z",
      "last_seen": "2026-12-20T08:11:00Z",
      "tactics": ["Initial Access", "Execution", "Privilege Escalation", "Lateral Movement", "Exfiltration"],
      "sources": ["cloud", "database", "endpoint", "idp", "web"],
      "alert_count": 12,
      "event_ids": ["evt-c1-001", "evt-c1-002"],
      "primary_entities": {
        "user": "user:alice",
        "host": "host:wkst-fin-04.corp.local",
        "ip": "ip:198.51.100.44",
        "resource": "resource:iam://role/prod-admin"
      }
    }
  ]
}
```

---

## `GET /api/v1/incidents/{id}`

Return full incident record including subgraph `nodes` and `edges`, correlated `alerts`, `risk_breakdown`, `summary`, `summary_verification`, `recommended_actions`, and `history` (`notes`, `approvals`, `feedback`). Returns `404` if not found.

---

## `GET /api/v1/incidents/{id}/replay?ts=<iso_timestamp>`

Return the deterministic subgraph state containing only edges, alerts, and participating nodes at or before `ts`.

**Response `200`**

```json
{
  "incident_id": "INC-76B5090E",
  "replay_ts": "2026-12-20T07:38:00Z",
  "first_seen": "2026-12-20T07:15:00Z",
  "last_seen": "2026-12-20T08:11:00Z",
  "available_timestamps": ["2026-12-20T07:25:00Z", "..."],
  "nodes": [],
  "edges": [],
  "alerts": [],
  "tactics_observed": ["Initial Access", "Execution"],
  "alert_count": 4,
  "edge_count": 10,
  "node_count": 7
}
```

---

## `POST /api/v1/incidents/{id}/notes`

Append an analyst investigation note and optionally transition the incident status (`Open`, `Investigating`, `Contained`, `Closed`). Broadcasts `incident_updated` over WebSocket.

**Request Body**

```json
{
  "author": "soc_analyst",
  "content": "Verified impossible travel login originated outside corporate VPN.",
  "status": "Investigating"
}
```

**Response `200`**

```json
{
  "note": {
    "id": 1,
    "incident_id": "INC-76B5090E",
    "author": "soc_analyst",
    "content": "Verified impossible travel login originated outside corporate VPN.",
    "status_transition": "Investigating",
    "created_at": "2026-12-20T11:10:00Z"
  },
  "status": "Investigating"
}
```

---

## `POST /api/v1/incidents/{id}/actions/{action_id}/approve`

Record human approval for a containment playbook action. Does not auto-execute destructive commands. Broadcasts `action_approved` over WebSocket.

**Request Body**

```json
{
  "approved_by": "soc_lead",
  "rationale": "Confirmed unauthorized IAM AttachRolePolicy and payroll extraction."
}
```

**Response `200`**

```json
{
  "action": {
    "action_id": "pb-revoke-sessions-inc-76b5090e",
    "playbook_id": "PB-REVOKE-SESSIONS",
    "target_entity": "user:alice",
    "status": "approved",
    "approved_by": "soc_lead",
    "approved_at": "2026-12-20T11:12:00Z"
  }
}
```

---

## `POST /api/v1/feedback`

Record a True Positive (`TP`, `+0.12` weight delta) or False Positive (`FP`, `-0.18` weight delta) label, update local entity/rule weights, and immediately recalculate the incident's composite risk score. Broadcasts `risk_recalculated` over WebSocket.

**Request Body**

```json
{
  "label": "FP",
  "analyst": "soc_analyst",
  "incident_id": "INC-76B5090E",
  "alert_id": "alt-rule-id-001-evt-c1-002",
  "entity_key": "user:alice",
  "rule_id": "ID-001",
  "comment": "Scheduled travel window confirmed"
}
```

**Response `200`**

```json
{
  "feedback": {
    "id": 1,
    "label": "FP",
    "weight_delta": -0.18,
    "updated_weights": {
      "user:alice": -0.18,
      "ID-001": -0.18
    }
  },
  "updated_incident": {
    "incident_id": "INC-76B5090E",
    "risk_score": 91.1,
    "feedback_weight": -0.36
  },
  "local_weights": {
    "user:alice": -0.18,
    "ID-001": -0.18
  }
}
```

---

## `GET /api/v1/metrics`

Return live pipeline counts, event-to-incident compression ratio, and computed evaluation results (`precision`, `recall`, `f1`, `fpr`, `campaign_recall`, `stealth_delta`, and full `evaluation` object from `eval/run_eval.py`).

---

## `WS /api/v1/stream`

WebSocket endpoint pushing JSON deltas:

- `snapshot` (on connect)
- `batch_ingested`
- `incident_updated`
- `action_approved`
- `risk_recalculated`
- `heartbeat` (every 30s idle)
