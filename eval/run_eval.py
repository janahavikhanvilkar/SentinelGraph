"""End-to-end evaluation harness comparing standard vs. stealth multi-stage campaigns."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from services.common import DATA_DIR, PROJECT_ROOT, utc_now_iso
from services.correlator import IncidentCorrelator
from services.detector import LayeredDetector
from services.generator import generate_dataset, write_dataset
from services.narrator import GroundedNarrator
from services.normalizer import OCSFNormalizer


def _safe_div(num: float, den: float) -> float:
    return num / den if den > 0 else 0.0


def evaluate_profile(total_events: int, seed: int, stealth: bool, malformed_count: int = 12) -> dict[str, Any]:
    dataset = generate_dataset(
        total_events=total_events,
        seed=seed,
        stealth=stealth,
        malformed_count=malformed_count,
    )
    prefix = "stealth" if stealth else "standard"
    write_dataset(dataset, DATA_DIR, prefix=prefix)

    # Strict separation: pipeline only receives raw_events, never manifest labels
    normalizer = OCSFNormalizer()
    norm = normalizer.normalize_batch(dataset.raw_events)

    detector = LayeredDetector(random_state=seed)
    alerts = detector.detect(norm.events)

    # Use slightly wider window? Keep identical window across both profiles for honest stealth delta!
    correlator = IncidentCorrelator(window_minutes=180, ttl_minutes=480)
    incidents = correlator.correlate(alerts, events=norm.events)

    narrator = GroundedNarrator()
    verified_summaries = 0
    total_rejected_claims = 0
    for inc in incidents:
        inc_dict = inc.to_dict()
        summary, meta = narrator.narrate(inc_dict)
        if meta["verified"]:
            verified_summaries += 1
        total_rejected_claims += int(meta["rejected_claim_count"])

    labels = dataset.manifest.labels
    attack_ids = {eid for eid, info in labels.items() if info["is_attack"]}
    benign_ids = {eid for eid, info in labels.items() if not info["is_attack"]}

    # Event-level evaluation at the ALERT stage
    alerted_event_ids: set[str] = set()
    for a in alerts:
        alerted_event_ids.update(a.evidence_refs)

    tp_ev = len(alerted_event_ids & attack_ids)
    fp_ev = len(alerted_event_ids & benign_ids)
    fn_ev = len(attack_ids - alerted_event_ids)
    tn_ev = len(benign_ids - alerted_event_ids)

    event_precision = _safe_div(tp_ev, tp_ev + fp_ev)
    event_recall = _safe_div(tp_ev, tp_ev + fn_ev)
    event_f1 = _safe_div(2 * event_precision * event_recall, event_precision + event_recall)
    event_fpr = _safe_div(fp_ev, fp_ev + tn_ev)

    # Correlated INCIDENT-level evaluation (post-graph clustering)
    incident_event_ids: set[str] = set()
    for inc in incidents:
        incident_event_ids.update(inc.event_ids)

    inc_tp_ev = len(incident_event_ids & attack_ids)
    inc_fp_ev = len(incident_event_ids & benign_ids)
    inc_fn_ev = len(attack_ids - incident_event_ids)
    inc_tn_ev = len(benign_ids - incident_event_ids)

    inc_precision = _safe_div(inc_tp_ev, inc_tp_ev + inc_fp_ev)
    inc_recall = _safe_div(inc_tp_ev, inc_tp_ev + inc_fn_ev)
    inc_f1 = _safe_div(2 * inc_precision * inc_recall, inc_precision + inc_recall)
    inc_fpr = _safe_div(inc_fp_ev, inc_fp_ev + inc_tn_ev)

    # Campaign-level recall: a campaign is detected if an incident covers >= 2 attack events from it
    campaign_results: list[dict[str, Any]] = []
    detected_campaigns = 0
    for camp in dataset.manifest.campaigns:
        cid = camp["campaign_id"]
        camp_attack_ids = {eid for eid, info in labels.items() if info.get("campaign_id") == cid}
        covered_by_alert = len(camp_attack_ids & alerted_event_ids)
        covered_by_inc = len(camp_attack_ids & incident_event_ids)
        matched_incidents = [
            {
                "incident_id": inc.incident_id,
                "risk_score": inc.risk_score,
                "tactics": inc.tactics,
                "overlap_events": len(set(inc.event_ids) & camp_attack_ids),
            }
            for inc in incidents
            if len(set(inc.event_ids) & camp_attack_ids) > 0
        ]
        is_detected = any(m["overlap_events"] >= 2 for m in matched_incidents)
        if is_detected:
            detected_campaigns += 1
        campaign_results.append({
            "campaign_id": cid,
            "name": camp["name"],
            "total_attack_events": len(camp_attack_ids),
            "alert_covered_events": covered_by_alert,
            "incident_covered_events": covered_by_inc,
            "event_recall": round(_safe_div(covered_by_alert, len(camp_attack_ids)), 4),
            "detected": is_detected,
            "matched_incidents": matched_incidents,
        })

    campaign_recall = _safe_div(detected_campaigns, len(dataset.manifest.campaigns))
    compression_ratio = round(_safe_div(len(norm.events), max(1, len(incidents))), 1)
    alert_compression_ratio = round(_safe_div(len(norm.events), max(1, len(alerts))), 1)

    return {
        "profile": prefix,
        "seed": seed,
        "total_raw_events": len(dataset.raw_events),
        "normalized_events": len(norm.events),
        "dropped_malformed_events": norm.dropped_count,
        "attack_events": len(attack_ids),
        "benign_events": len(benign_ids),
        "alert_count": len(alerts),
        "incident_count": len(incidents),
        "compression_ratio": compression_ratio,
        "alert_compression_ratio": alert_compression_ratio,
        "event_tp": tp_ev,
        "event_fp": fp_ev,
        "event_fn": fn_ev,
        "event_tn": tn_ev,
        "event_precision": round(event_precision, 4),
        "event_recall": round(event_recall, 4),
        "event_f1": round(event_f1, 4),
        "event_fpr": round(event_fpr, 5),
        "incident_event_precision": round(inc_precision, 4),
        "incident_event_recall": round(inc_recall, 4),
        "incident_event_f1": round(inc_f1, 4),
        "incident_event_fpr": round(inc_fpr, 5),
        "campaigns_total": len(dataset.manifest.campaigns),
        "campaigns_detected": detected_campaigns,
        "campaign_recall": round(campaign_recall, 4),
        "verified_summaries": verified_summaries,
        "rejected_summary_claims": total_rejected_claims,
        "detector_breakdown": {
            "rule_only": sum(1 for a in alerts if a.detector_type == "rule"),
            "anomaly_only": sum(1 for a in alerts if a.detector_type == "anomaly"),
            "drift_only": sum(1 for a in alerts if a.detector_type == "drift"),
            "multi_layer_corroborated": sum(1 for a in alerts if "+" in a.detector_type),
        },
        "graph_stats": {
            "nodes": correlator.last_graph.graph.number_of_nodes() if correlator.last_graph else 0,
            "edges": correlator.last_graph.graph.number_of_edges() if correlator.last_graph else 0,
            "pruned_edges": correlator.last_graph.pruned_edges_count if correlator.last_graph else 0,
            "capped_edges": correlator.last_graph.capped_edges_count if correlator.last_graph else 0,
        },
        "incidents": [
            {
                "incident_id": i.incident_id,
                "title": i.title,
                "risk_score": i.risk_score,
                "tactics": i.tactics,
                "sources": i.sources,
                "alert_count": i.alert_count,
                "event_count": len(i.event_ids),
            }
            for i in incidents
        ],
        "campaigns": campaign_results,
    }


def render_markdown_report(results: dict[str, Any]) -> str:
    std = results["standard"]
    stl = results["stealth"]
    delta = results["stealth_delta"]

    lines = [
        "# Evaluation Report",
        "",
        f"Generated directly from `eval/run_eval.py` on `{results['generated_at']}` (seed `{std['seed']}`).",
        "All metrics below are computed end-to-end with ground-truth labels stripped into separate manifest files prior to inference.",
        "",
        "## Summary Comparison: Standard vs. Stealth Profile",
        "",
        "| Metric | Standard Campaigns | Stealth Campaigns | Stealth Delta (Standard - Stealth) |",
        "|---|---:|---:|---:|",
        f"| Raw Events | {std['total_raw_events']:,} | {stl['total_raw_events']:,} | - |",
        f"| Normalized Events (OCSF Valid) | {std['normalized_events']:,} | {stl['normalized_events']:,} | - |",
        f"| Dropped / Malformed Events | {std['dropped_malformed_events']} | {stl['dropped_malformed_events']} | - |",
        f"| Attack Events (Ground Truth) | {std['attack_events']} | {stl['attack_events']} | - |",
        f"| Alerts Emitted | {std['alert_count']} | {stl['alert_count']} | {std['alert_count'] - stl['alert_count']:+d} |",
        f"| Correlated Incidents | {std['incident_count']} | {stl['incident_count']} | {std['incident_count'] - stl['incident_count']:+d} |",
        f"| Compression Ratio (Events : Incident) | {std['compression_ratio']:.1f}x | {stl['compression_ratio']:.1f}x | - |",
        f"| Alert Event Precision | {std['event_precision']:.4f} | {stl['event_precision']:.4f} | {delta['event_precision_delta']:+.4f} |",
        f"| Alert Event Recall | {std['event_recall']:.4f} | {stl['event_recall']:.4f} | {delta['event_recall_delta']:+.4f} |",
        f"| Alert Event F1 | {std['event_f1']:.4f} | {stl['event_f1']:.4f} | {delta['event_f1_delta']:+.4f} |",
        f"| Alert Event FPR | {std['event_fpr']:.5f} | {stl['event_fpr']:.5f} | {delta['event_fpr_delta']:+.5f} |",
        f"| Incident-Stage Precision | {std['incident_event_precision']:.4f} | {stl['incident_event_precision']:.4f} | {delta['incident_precision_delta']:+.4f} |",
        f"| Incident-Stage Recall | {std['incident_event_recall']:.4f} | {stl['incident_event_recall']:.4f} | {delta['incident_recall_delta']:+.4f} |",
        f"| Incident-Stage F1 | {std['incident_event_f1']:.4f} | {stl['incident_event_f1']:.4f} | {delta['incident_f1_delta']:+.4f} |",
        f"| Incident-Stage FPR | {std['incident_event_fpr']:.5f} | {stl['incident_event_fpr']:.5f} | {delta['incident_fpr_delta']:+.5f} |",
        f"| Campaign Recall | {std['campaign_recall']:.4f} ({std['campaigns_detected']}/{std['campaigns_total']}) | {stl['campaign_recall']:.4f} ({stl['campaigns_detected']}/{stl['campaigns_total']}) | {delta['campaign_recall_delta']:+.4f} |",
        f"| Grounded Summaries Verified | {std['verified_summaries']}/{std['incident_count']} | {stl['verified_summaries']}/{stl['incident_count']} | - |",
        f"| Ungrounded Claims Stripped | {std['rejected_summary_claims']} | {stl['rejected_summary_claims']} | - |",
        "",
        "## Detector Layer Contribution",
        "",
        "| Layer | Standard Alerts | Stealth Alerts |",
        "|---|---:|---:|",
        f"| Deterministic Rules Only | {std['detector_breakdown']['rule_only']} | {stl['detector_breakdown']['rule_only']} |",
        f"| IsolationForest Anomaly Only | {std['detector_breakdown']['anomaly_only']} | {stl['detector_breakdown']['anomaly_only']} |",
        f"| Rolling Drift Only | {std['detector_breakdown']['drift_only']} | {stl['detector_breakdown']['drift_only']} |",
        f"| Multi-Layer Corroborated | {std['detector_breakdown']['multi_layer_corroborated']} | {stl['detector_breakdown']['multi_layer_corroborated']} |",
        "",
        "## Per-Campaign Breakdown (Standard)",
        "",
        "| Campaign | Attack Events | Alerted | Incident-Covered | Recall | Detected |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for c in std["campaigns"]:
        lines.append(
            f"| {c['name']} (`{c['campaign_id']}`) | {c['total_attack_events']} | "
            f"{c['alert_covered_events']} | {c['incident_covered_events']} | {c['event_recall']:.4f} | "
            f"{'Yes' if c['detected'] else 'No'} |"
        )

    lines.extend([
        "",
        "## Per-Campaign Breakdown (Stealth)",
        "",
        "| Campaign | Attack Events | Alerted | Incident-Covered | Recall | Detected |",
        "|---|---:|---:|---:|---:|---|",
    ])
    for c in stl["campaigns"]:
        lines.append(
            f"| {c['name']} (`{c['campaign_id']}`) | {c['total_attack_events']} | "
            f"{c['alert_covered_events']} | {c['incident_covered_events']} | {c['event_recall']:.4f} | "
            f"{'Yes' if c['detected'] else 'No'} |"
        )

    lines.extend([
        "",
        "## Stealth Stress Analysis",
        "",
        "The stealth overlay applies four concurrent evasions against the same detector and correlation window:",
        "",
        "1. **Rotated Source IPs & ASNs**: Each kill-chain stage originates from a distinct external IP and country.",
        "2. **Lower Event Cadence**: Inter-stage intervals expand from 2-14 minutes to 20-95 minutes, splitting credential-stuffing bursts below deterministic failure thresholds.",
        "3. **Reduced Transfer Volume**: Database row counts and outbound payloads are chunked beneath static byte/row rule thresholds (EX-001, EX-002, EX-004).",
        "4. **Subtle Command Obfuscation**: Known signature strings are replaced with quieter shell and SQL equivalents.",
        "",
        f"As a result, alert-stage event recall drops by `{delta['event_recall_delta']:+.4f}` and F1 shifts by `{delta['event_f1_delta']:+.4f}` under stealth conditions. "
        "Canonical user/host entity resolution and IsolationForest/drift layers preserve correlation across rotated IPs, preventing complete blind spots while honestly exposing signature evasion trade-offs.",
        "",
    ])
    return "\n".join(lines)


def run_evaluation(total_events: int = 10000, seed: int = 42, write_docs: bool = True) -> dict[str, Any]:
    std = evaluate_profile(total_events=total_events, seed=seed, stealth=False)
    stl = evaluate_profile(total_events=total_events, seed=seed, stealth=True)

    delta = {
        "event_precision_delta": round(std["event_precision"] - stl["event_precision"], 4),
        "event_recall_delta": round(std["event_recall"] - stl["event_recall"], 4),
        "event_f1_delta": round(std["event_f1"] - stl["event_f1"], 4),
        "event_fpr_delta": round(std["event_fpr"] - stl["event_fpr"], 5),
        "incident_precision_delta": round(std["incident_event_precision"] - stl["incident_event_precision"], 4),
        "incident_recall_delta": round(std["incident_event_recall"] - stl["incident_event_recall"], 4),
        "incident_f1_delta": round(std["incident_event_f1"] - stl["incident_event_f1"], 4),
        "incident_fpr_delta": round(std["incident_event_fpr"] - stl["incident_event_fpr"], 5),
        "campaign_recall_delta": round(std["campaign_recall"] - stl["campaign_recall"], 4),
    }

    results = {
        "generated_at": utc_now_iso(),
        "standard": std,
        "stealth": stl,
        "stealth_delta": delta,
    }

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    out_json = DATA_DIR / "eval_results.json"
    with out_json.open("w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)

    if write_docs:
        docs_path = PROJECT_ROOT / "docs" / "EVALUATION_REPORT.md"
        docs_path.parent.mkdir(parents=True, exist_ok=True)
        docs_path.write_text(render_markdown_report(results), encoding="utf-8")

    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SentinelGraph evaluation suite.")
    parser.add_argument("--events", type=int, default=10000, help="Total events per profile.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic random seed.")
    parser.add_argument("--no-docs", action="store_true", help="Skip updating docs/EVALUATION_REPORT.md.")
    args = parser.parse_args()

    res = run_evaluation(total_events=args.events, seed=args.seed, write_docs=not args.no_docs)
    print(json.dumps({
        "standard": {
            "events": res["standard"]["normalized_events"],
            "alerts": res["standard"]["alert_count"],
            "incidents": res["standard"]["incident_count"],
            "compression": res["standard"]["compression_ratio"],
            "precision": res["standard"]["event_precision"],
            "recall": res["standard"]["event_recall"],
            "f1": res["standard"]["event_f1"],
            "fpr": res["standard"]["event_fpr"],
            "campaign_recall": res["standard"]["campaign_recall"],
        },
        "stealth": {
            "events": res["stealth"]["normalized_events"],
            "alerts": res["stealth"]["alert_count"],
            "incidents": res["stealth"]["incident_count"],
            "compression": res["stealth"]["compression_ratio"],
            "precision": res["stealth"]["event_precision"],
            "recall": res["stealth"]["event_recall"],
            "f1": res["stealth"]["event_f1"],
            "fpr": res["stealth"]["event_fpr"],
            "campaign_recall": res["stealth"]["campaign_recall"],
        },
        "stealth_delta": res["stealth_delta"],
    }, indent=2))


if __name__ == "__main__":
    main()
