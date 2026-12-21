# Evaluation Report

Generated directly from `eval/run_eval.py` on `2026-12-20T10:58:21.202197Z` (seed `42`).
All metrics below are computed end-to-end with ground-truth labels stripped into separate manifest files prior to inference.

## Summary Comparison: Standard vs. Stealth Profile

| Metric | Standard Campaigns | Stealth Campaigns | Stealth Delta (Standard - Stealth) |
|---|---:|---:|---:|
| Raw Events | 10,012 | 10,012 | - |
| Normalized Events (OCSF Valid) | 10,000 | 10,000 | - |
| Dropped / Malformed Events | 12 | 12 | - |
| Attack Events (Ground Truth) | 35 | 32 | - |
| Alerts Emitted | 35 | 32 | +3 |
| Correlated Incidents | 3 | 3 | +0 |
| Compression Ratio (Events : Incident) | 3333.3x | 3333.3x | - |
| Alert Event Precision | 0.9189 | 0.8571 | +0.0618 |
| Alert Event Recall | 0.9714 | 0.9375 | +0.0339 |
| Alert Event F1 | 0.9444 | 0.8955 | +0.0489 |
| Alert Event FPR | 0.00030 | 0.00050 | -0.00020 |
| Incident-Stage Precision | 0.9444 | 0.9091 | +0.0353 |
| Incident-Stage Recall | 0.9714 | 0.9375 | +0.0339 |
| Incident-Stage F1 | 0.9577 | 0.9231 | +0.0346 |
| Incident-Stage FPR | 0.00020 | 0.00030 | -0.00010 |
| Campaign Recall | 1.0000 (3/3) | 1.0000 (3/3) | +0.0000 |
| Grounded Summaries Verified | 3/3 | 3/3 | - |
| Ungrounded Claims Stripped | 0 | 0 | - |

## Detector Layer Contribution

| Layer | Standard Alerts | Stealth Alerts |
|---|---:|---:|
| Deterministic Rules Only | 10 | 1 |
| IsolationForest Anomaly Only | 5 | 15 |
| Rolling Drift Only | 0 | 0 |
| Multi-Layer Corroborated | 20 | 16 |

## Per-Campaign Breakdown (Standard)

| Campaign | Attack Events | Alerted | Incident-Covered | Recall | Detected |
|---|---:|---:|---:|---:|---|
| OAuth Token Replay to Cloud Payroll Exfiltration (`camp_cloud_pivot`) | 13 | 12 | 12 | 0.9231 | Yes |
| Credential Stuffing to Web Archive Exfiltration (`camp_cred_stuff`) | 13 | 13 | 13 | 1.0000 | Yes |
| API Exploitation to Customer Snapshot Exfiltration (`camp_api_exploit`) | 9 | 9 | 9 | 1.0000 | Yes |

## Per-Campaign Breakdown (Stealth)

| Campaign | Attack Events | Alerted | Incident-Covered | Recall | Detected |
|---|---:|---:|---:|---:|---|
| OAuth Token Replay to Cloud Payroll Exfiltration (`camp_cloud_pivot`) | 13 | 11 | 11 | 0.8462 | Yes |
| Credential Stuffing to Web Archive Exfiltration (`camp_cred_stuff`) | 10 | 10 | 10 | 1.0000 | Yes |
| API Exploitation to Customer Snapshot Exfiltration (`camp_api_exploit`) | 9 | 9 | 9 | 1.0000 | Yes |

## Stealth Stress Analysis

The stealth overlay applies four concurrent evasions against the same detector and correlation window:

1. **Rotated Source IPs & ASNs**: Each kill-chain stage originates from a distinct external IP and country.
2. **Lower Event Cadence**: Inter-stage intervals expand from 2-14 minutes to 20-95 minutes, splitting credential-stuffing bursts below deterministic failure thresholds.
3. **Reduced Transfer Volume**: Database row counts and outbound payloads are chunked beneath static byte/row rule thresholds (EX-001, EX-002, EX-004).
4. **Subtle Command Obfuscation**: Known signature strings are replaced with quieter shell and SQL equivalents.

As a result, alert-stage event recall drops by `+0.0339` and F1 shifts by `+0.0489` under stealth conditions. Canonical user/host entity resolution and IsolationForest/drift layers preserve correlation across rotated IPs, preventing complete blind spots while honestly exposing signature evasion trade-offs.
