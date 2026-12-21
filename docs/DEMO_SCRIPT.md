# Demo Script (3 Minutes)

Target campaign: **OAuth Token Replay to Cloud Payroll Exfiltration** (`user:alice`, 5/5 MITRE ATT&CK tactics across all 5 telemetry sources).

## 0:00 – 0:30 | Incident Queue & Alert Compression

1. Open the console at **Incident Queue**.
2. Point to the top-right compression strip: `10,000 events -> 35 alerts -> 3 incidents` (`3333.3x` event-to-incident compression, 12 malformed raw records dropped cleanly).
3. Highlight the top-ranked incident for `user:alice` with composite risk score `94.7`, full `IA EX PE LM EF` tactic progression strip, and corroboration across `cloud`, `database`, `endpoint`, `idp`, and `web`.
4. Show the filters (`Min Risk`, `Status`, `Tactic`).

## 0:30 – 1:15 | Attack Graph & Time-Slider Replay

1. Click **Replay Graph** on the `user:alice` incident to open **Attack Graph & Replay**.
2. Drag the time slider to step `1`, then press **Replay**.
3. Walk through how the graph forms chronologically:
   - External IP `198.51.100.44` authenticates as `user:alice` on `host:wkst-fin-04.corp.local` (even though raw logs alternated `alice@corp.local`, `CORP\alice`, and `alice` — canonical alias resolution prevents fragmentation).
   - Execution and secret access edges appear on `wkst-fin-04.corp.local` (`powershell.exe`, `secret://prod/api-keys`).
   - Privilege escalation edge hits `iam://role/prod-admin`.
   - Lateral pivot edge links `wkst-fin-04.corp.local` to `db-prod-01.corp.local`.
   - Red exfiltration edges target `db://prod/payroll` and `s3://corp-finance-vault`.
4. Click an edge to display the Edge Inspector with exact `event_id`, `alert_id`, telemetry source, and score.

## 1:15 – 2:00 | Grounded Narrative & Citation Verification

1. Switch to **Incident Detail & Timeline**.
2. Read the **Grounded Incident Summary** and point to the verification badges: `citations verified`, `kept: N | rejected: 0`, and `mode: deterministic_template`.
3. Click an inline bracketed event ID citation (e.g., `evt-c1-002` or `evt-c1-012`) to scroll directly to and highlight the matching timeline entry with its plain-language explanation and feature attribution deltas.
4. Briefly show the 5-component **Composite Risk Breakdown** (`Peak Anomaly`, `Stage Progression`, `Asset Criticality`, `Source Corroboration`, `Feedback Weight`).

## 2:00 – 2:35 | Feedback Loop & Approval-Gated Containment

1. Switch to **Investigation History & Feedback**.
2. Click **Mark False Positive (-Weight)** (or toggle a per-alert `FP` label) and point out the immediate risk score recalculation and updated `Feedback Weight` in the audit table — local weights adjust without globally muting detections.
3. Add an analyst note and transition status from `Open` to `Investigating`, verifying the note appears in **Notes & Status Audit Log**.
4. Return to **Incident Detail & Timeline**, review **Approval-Gated Containment Playbooks** (blast radius + rollback prerequisites), enter approver name, and click **Approve** on **Revoke Active Identity Sessions**. Show it records sign-off without auto-executing destructive actions.

## 2:35 – 3:00 | Standard vs. Stealth Evaluation

1. Open the **Evaluation** tab.
2. Compare **Standard** vs. **Stealth** metrics computed directly by `eval/run_eval.py`:
   - Standard: Precision `0.9189`, Recall `0.9714`, F1 `0.9444`, FPR `0.0003`.
   - Stealth (rotated IPs, lower cadence, obfuscated commands, chunked volume): Precision `0.8571`, Recall `0.9375`, F1 `0.8955`, FPR `0.0005`.
   - Point to **Detector Layer Contribution**: under stealth evasion, `Deterministic Rules Only` drops from `10` to `1`, while `IsolationForest Anomaly Only` rises from `5` to `15`, preserving `3/3` campaign recall while honestly reporting the stealth delta.
