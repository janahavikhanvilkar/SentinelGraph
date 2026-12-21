# Architecture

SentinelGraph correlates fragmented multi-source security telemetry into ranked, replayable kill-chain incidents with strict citation guardrails and human-gated containment.

## Pipeline Data Flow

```text
Multi-Source Telemetry (cloud, endpoint, web, database, idp)
    │
    ▼
services/normalizer (OCSF Envelope + Draft 2020-12 Validation + Alias Resolution)
    ├── Malformed / invalid events ──► Dropped/dead-letter counters
    ▼
services/detector (Layered AlertCandidate Emission)
    ├── Deterministic YAML/Sigma-style rules (configs/rules/*.yaml)
    ├── Per-entity + global IsolationForest (10 behavioral features)
    └── Rolling behavioral drift (geo/ASN/action/volume/sequence shifts)
    ▼
services/correlator (NetworkX MultiDiGraph + TTL Pruning + Hub Degree Caps)
    ├── Sliding-window clustering over canonical entity pivot keys
    ├── MITRE ATT&CK tactic progression tracking
    └── Bounded [0, 100] composite risk scoring + analyst feedback weights
    ▼
services/narrator (Subgraph-Only Summary + event_id Citation Verifier)
    └── Playbook mapping (configs/playbooks.yaml, approval-gated only)
    ▼
services/api (FastAPI REST + WebSocket + SQLAlchemy SQLite/PostgreSQL)
    ▼
frontend (React + TypeScript + Cytoscape.js SOC Console)
```

## OCSF-Style Event Envelope

All ingested events are mapped and validated against `configs/schema_ocsf.json`:

```json
{
  "event_id": "evt-c1-002",
  "timestamp": "2026-12-20T07:25:00Z",
  "source": "idp",
  "category": "authentication",
  "entities": {
    "user": "user:alice",
    "host": "host:wkst-fin-04.corp.local",
    "ip": "ip:198.51.100.44",
    "process": null,
    "resource": "resource:idp://corp-sso"
  },
  "attributes": {
    "action": "oauth_consent",
    "outcome": "success",
    "geo_country": "RU",
    "asn": "AS20473",
    "mfa_used": false,
    "asset_criticality": 0.65
  }
}
```

### Canonical Entity Alias Resolution

Entity resolution runs prior to detection and graph construction so subgraphs do not fragment across log formats:

- **Users**: `alice@corp.local`, `CORP\alice`, `alice` → `user:alice`
- **Hosts**: `wkst-fin-04`, `WKST-FIN-04.corp.local` → `host:wkst-fin-04.corp.local`
- **IPs**: normalized to `ip:<address>`
- **Processes**: path-stripped lowercase basename → `process:<basename>`
- **Resources**: normalized URI/ARN → `resource:<canonical_id>`

## Layered Detection Engine

1. **Deterministic Rules (`services/detector/rules.py`)**: Evaluates 20 YAML rules covering `field_match`, `numeric_threshold`, `impossible_travel`, `threshold_sequence`, and `distinct_entity_threshold`. For `impossible_travel`, bounce-back transitions back to the established home anchor are suppressed so a single compromised login does not flood alerts for the user's subsequent benign sessions.
2. **Unsupervised Anomaly Detection (`services/detector/anomaly.py`)**: Extracts 10 causal behavioral features per event:
   - `hour_sin`, `hour_cos` (circular hour-of-day encoding)
   - `geo_novelty`, `asn_novelty`
   - `distinct_dst_count`
   - `process_rarity`
   - `auth_fail_ratio`
   - `log_bytes_out`, `log_rows_returned`
   - `mfa_missing`
   Fits a global `IsolationForest` plus per-entity `IsolationForest` models (for entities with ≥ 40 observations). Computes z-score feature attributions for every flagged event.
3. **Rolling Drift (`services/detector/drift.py`)**: Compares each event against the entity's prior baseline distribution for country/ASN shifts, unseen high-risk actions, outbound volume spikes (≥ 12x entity mean), and rare cross-source transitions.

When multiple layers flag the same `event_id`, `LayeredDetector` fuses them into a single corroborated `AlertCandidate`, combining `evidence_refs`, `reason_codes`, `feature_attributions`, and a bounded corroboration score boost.

## Temporal Entity Graph & Correlation

`TemporalEntityGraph` (`services/correlator/graph.py`) maintains a `networkx.MultiDiGraph` with directed kill-chain edges (`authenticates_as`, `operates_on`, `connects_to`, `executes`, `accesses`, `invokes`, `pivots_to`).

### Safeguards Against Graph Blow-Up

- **TTL pruning**: Edges older than `ttl_minutes` (default `480`) are evicted along with resulting isolated nodes.
- **High-fanout degree caps**: Known corporate proxy/NAT/gateway nodes are capped at `max_proxy_degree` (default `18`) and excluded from cluster merge pivot keys.
- **Scoped merge pivots**: Sliding-window (`180 min`) clustering bridges on `user` and non-RFC1918 external `ip`, falling back to `host` only when both are absent. This prevents shared multi-tenant servers (e.g., `db-prod-01`) from merging unrelated user incidents.

## Composite Risk Score Formula

Each incident receives a bounded score `R ∈ [0, 100]`:

$$R = \text{clamp}\Big(100 \cdot \big(0.30 \cdot P + 0.25 \cdot S + 0.20 \cdot C + 0.15 \cdot M + 0.10 \cdot \text{clamp}(0.5 + F, 0, 1)\big),\; 0,\; 100\Big)$$

Where:

- `P` (`peak_anomaly`): Maximum fused `AlertCandidate.score` inside the incident.
- `S` (`stage_progression`): `0.65 × (unique_tactics / 5) + 0.35 × ((deepest_tactic_index + 1) / 5)` over ordered phases `Initial Access → Execution → Privilege Escalation → Lateral Movement → Exfiltration`.
- `C` (`asset_criticality`): Highest criticality score across `resource`, `host`, and `user` nodes in the subgraph.
- `M` (`source_corroboration`): `distinct_sources / 5` (saturates when corroborated across all 5 telemetry sources).
- `F` (`feedback_adjustment`): Sum of local entity and rule weight adjustments persisted from analyst TP (`+0.12`) and FP (`-0.18`) feedback, clamped to `[-0.5, +0.5]`.

## Grounded Narration & Containment Guardrails

- **Narrator Contract**: `GroundedNarrator` serializes only the incident's nodes, edges, timestamps, and alerts. Every claim must cite one or more `[event_id]` tokens.
- **Deterministic Citation Verifier**: `verify_grounded_summary` parses every sentence, strips any sentence missing `[event_id]` citations or referencing an ID absent from the incident subgraph, and reports `verified`, `kept_claim_count`, `rejected_claim_count`, and `valid_event_ids_cited`.
- **Fallback**: When `LLM_API_KEY` is unset (or if an LLM returns invalid citations), narration uses a deterministic template guaranteed to cite verified subgraph evidence.
- **Human-Gated Playbooks**: Containment actions loaded from `configs/playbooks.yaml` are never auto-executed. Each recommendation includes `blast_radius`, `rollback_prerequisites`, `estimated_disruption`, and requires explicit sign-off via `POST /api/v1/incidents/{id}/actions/{action_id}/approve`.
