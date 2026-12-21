"""End-to-end automated tests for SentinelGraph pipeline and FastAPI service."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eval.benchmark_public import load_cic_ids2017_csv, load_lanl_auth_log
from services.api.db import DatabaseStore
from services.api.pipeline import SentinelPipeline
from services.correlator import TemporalEntityGraph
from services.detector import AlertCandidate, LayeredDetector
from services.generator import generate_dataset
from services.narrator import verify_grounded_summary
from services.normalizer import (
    OCSFNormalizer,
    canonicalize_host,
    canonicalize_user,
)


def test_canonical_alias_resolution() -> None:
    assert canonicalize_user("alice@corp.local") == "user:alice"
    assert canonicalize_user("CORP\\alice") == "user:alice"
    assert canonicalize_user("alice") == "user:alice"
    assert canonicalize_host("wkst-fin-04") == "host:wkst-fin-04.corp.local"
    assert canonicalize_host("WKST-FIN-04.CORP.LOCAL") == "host:wkst-fin-04.corp.local"


def test_ground_truth_stripped_and_malformed_dropped() -> None:
    ds = generate_dataset(total_events=500, seed=7, stealth=False, malformed_count=6)
    for ev in ds.raw_events:
        assert "is_attack" not in ev
        assert "campaign_id" not in ev
    assert ds.manifest.malformed_event_count == 6

    norm = OCSFNormalizer().normalize_batch(ds.raw_events)
    assert norm.dropped_count == 6
    assert norm.malformed_count == 6
    assert len(norm.events) == 500


def test_narrator_citation_verifier_strips_ungrounded_claims() -> None:
    valid_ids = {"evt-1", "evt-2"}
    text = (
        "Valid initial access claim [evt-1]. "
        "This sentence has no citation at all. "
        "Hallucinated event reference [evt-999]. "
        "Valid exfiltration claim [evt-2]."
    )
    res = verify_grounded_summary(text, valid_ids)
    assert res["verified"] is False
    assert res["kept_claim_count"] == 2
    assert res["rejected_claim_count"] == 2
    assert "evt-999" not in res["verified_summary"]
    assert "no citation" not in res["verified_summary"]
    assert res["valid_event_ids_cited"] == ["evt-1", "evt-2"]


def test_temporal_graph_ttl_and_proxy_cap() -> None:
    teg = TemporalEntityGraph(ttl_minutes=60, max_proxy_degree=2)
    for i in range(6):
        alert = AlertCandidate(
            alert_id=f"a-{i}",
            timestamp=f"2026-12-20T0{i}:00:00Z",
            score=0.7,
            detector_type="rule",
            mitre_tactic="Initial Access",
            reason_codes=["test"],
            explanation="test",
            evidence_refs=[f"e-{i}"],
            entities={"user": f"user:u{i}", "ip": "ip:10.0.0.1", "host": f"host:h{i}.corp.local"},
            source="idp",
            title="Test",
            severity="medium",
        )
        teg.add_alert(alert)
    assert teg.capped_edges_count > 0
    from services.common import parse_iso_ts
    pruned = teg.prune_expired(parse_iso_ts("2026-12-20T10:00:00Z"))
    assert pruned > 0


def test_public_benchmark_adapters(tmp_path: Path) -> None:
    cic_file = tmp_path / "cic.csv"
    cic_file.write_text(
        "Destination Port,Total Length of Fwd Packets,Total Length of Bwd Packets,Label\n"
        "443,1200,4500,BENIGN\n"
        "8080,250000,100,DDoS\n",
        encoding="utf-8",
    )
    cic_events, cic_labels = load_cic_ids2017_csv(cic_file)
    assert len(cic_events) == 2
    assert cic_labels["cic-000001"] is False
    assert cic_labels["cic-000002"] is True

    lanl_file = tmp_path / "auth.txt"
    lanl_file.write_text(
        "10,U12@DOM1,U12@DOM1,C100,C200,Kerberos,Network,LogOn,Success\n"
        "20,U12@DOM1,U12@DOM1,C100,C200,NTLM,Network,LogOn,Fail\n",
        encoding="utf-8",
    )
    lanl_events = load_lanl_auth_log(lanl_file)
    assert len(lanl_events) == 2
    norm = OCSFNormalizer().normalize_batch(lanl_events)
    assert norm.dropped_count == 0


def test_api_end_to_end_endpoints() -> None:
    os.environ["AUTO_SEED"] = "false"
    from services.api import app as api_module

    with tempfile.TemporaryDirectory() as tmpdir:
        db_url = f"sqlite:///{Path(tmpdir) / 'test.db'}"
        api_module.store = DatabaseStore(database_url=db_url)
        api_module.pipeline = SentinelPipeline(store=api_module.store)
        try:
            ds = generate_dataset(total_events=600, seed=42, stealth=False, malformed_count=3)
            client = TestClient(api_module.app)

            r_ing = client.post("/api/v1/ingest/batch", json={"events": ds.raw_events, "reprocess_all": False})
            assert r_ing.status_code == 200
            body = r_ing.json()
            assert body["dropped"] == 3
            assert body["incident_count"] >= 3

            r_list = client.get("/api/v1/incidents?min_risk=50&tactic=Exfiltration")
            assert r_list.status_code == 200
            incidents = r_list.json()["incidents"]
            assert len(incidents) >= 1
            inc_id = incidents[0]["incident_id"]
            orig_risk = incidents[0]["risk_score"]

            r_detail = client.get(f"/api/v1/incidents/{inc_id}")
            assert r_detail.status_code == 200
            detail = r_detail.json()
            assert detail["summary_verification"]["verified"] is True

            first_ts = detail["alerts"][0]["timestamp"]
            r_rep = client.get(f"/api/v1/incidents/{inc_id}/replay", params={"ts": first_ts})
            assert r_rep.status_code == 200
            assert r_rep.json()["alert_count"] >= 1

            r_note = client.post(
                f"/api/v1/incidents/{inc_id}/notes",
                json={"author": "analyst_1", "content": "Triaged", "status": "Investigating"},
            )
            assert r_note.status_code == 200
            assert r_note.json()["status"] == "Investigating"

            action_id = detail["recommended_actions"][0]["action_id"]
            r_app = client.post(
                f"/api/v1/incidents/{inc_id}/actions/{action_id}/approve",
                json={"approved_by": "lead_1", "rationale": "Verified"},
            )
            assert r_app.status_code == 200
            assert r_app.json()["action"]["status"] == "approved"

            r_fb = client.post(
                "/api/v1/feedback",
                json={"label": "FP", "analyst": "analyst_1", "incident_id": inc_id, "comment": "Test FP"},
            )
            assert r_fb.status_code == 200
            new_risk = r_fb.json()["updated_incident"]["risk_score"]
            assert new_risk < orig_risk

            r_met = client.get("/api/v1/metrics")
            assert r_met.status_code == 200
            assert "compression_ratio" in r_met.json()
            assert "stealth_delta" in r_met.json()

            with client.websocket_connect("/api/v1/stream") as ws:
                msg = ws.receive_json()
                assert msg["type"] == "snapshot"
                assert msg["incident_count"] >= 3
        finally:
            api_module.store.engine.dispose()
