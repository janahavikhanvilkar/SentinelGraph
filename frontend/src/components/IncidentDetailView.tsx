import React, { useState } from "react";
import { approvePlaybookAction } from "../api";
import { Incident } from "../types";
import { riskClass, statusClass } from "./IncidentQueueView";

interface Props {
  incident: Incident | null;
  onRefresh: () => void;
}

function renderSummaryWithCitations(
  summary: string,
  onCiteClick: (eventId: string) => void
): React.ReactNode {
  const parts = summary.split(/(\[[a-zA-Z0-9._:-]+\])/g);
  return parts.map((part, idx) => {
    const match = part.match(/^\[([a-zA-Z0-9._:-]+)\]$/);
    if (match) {
      const eid = match[1];
      return (
        <button
          key={`${eid}-${idx}`}
          type="button"
          className="cite-token"
          onClick={() => onCiteClick(eid)}
          title={`Jump to event ${eid}`}
        >
          {eid}
        </button>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

export const IncidentDetailView: React.FC<Props> = ({ incident, onRefresh }) => {
  const [highlightedEventId, setHighlightedEventId] = useState<string | null>(null);
  const [approver, setApprover] = useState<string>("soc_lead");
  const [rationaleMap, setRationaleMap] = useState<Record<string, string>>({});
  const [busyActionId, setBusyActionId] = useState<string | null>(null);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);

  if (!incident) {
    return (
      <div className="panel">
        <div className="empty-state">Select an incident from the Incident Queue to view details and timeline.</div>
      </div>
    );
  }

  const sv = incident.summary_verification;
  const rb = incident.risk_breakdown;

  const handleApprove = async (actionId: string) => {
    setBusyActionId(actionId);
    setFeedbackMsg(null);
    try {
      await approvePlaybookAction(incident.incident_id, actionId, {
        approved_by: approver.trim() || "soc_lead",
        rationale: rationaleMap[actionId] || "Analyst approved after subgraph evidence review.",
      });
      setFeedbackMsg(`Approval recorded for ${actionId}.`);
      onRefresh();
    } catch (err) {
      setFeedbackMsg(`Approval failed: ${String(err)}`);
    } finally {
      setBusyActionId(null);
    }
  };

  return (
    <div className="stack">
      {feedbackMsg && <div className="notice-bar">{feedbackMsg}</div>}

      <div className="panel">
        <div className="panel-header">
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <span className="mono" style={{ fontWeight: 600 }}>
              {incident.incident_id}
            </span>
            <span style={{ fontWeight: 600 }}>{incident.title}</span>
            <span className={riskClass(incident.risk_score)}>{incident.risk_score.toFixed(1)}</span>
            <span className={statusClass(incident.status)}>{incident.status}</span>
          </div>
          <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
            {incident.first_seen} &rarr; {incident.last_seen}
          </span>
        </div>

        <div className="panel-body stack">
          <div>
            <div className="row-between" style={{ marginBottom: 6 }}>
              <span className="kpi-label" style={{ margin: 0 }}>
                Grounded Incident Summary
              </span>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <span className={sv?.verified ? "tag tag-ok mono" : "tag tag-warn mono"}>
                  {sv?.verified ? "citations verified" : "verification warning"}
                </span>
                <span className="tag mono">mode: {sv?.mode || "deterministic_template"}</span>
                <span className="tag mono">
                  kept: {sv?.kept_claim_count ?? 0} | rejected: {sv?.rejected_claim_count ?? 0}
                </span>
              </div>
            </div>
            <div className="summary-box">
              {renderSummaryWithCitations(incident.summary, (eid) => {
                setHighlightedEventId(eid);
                const el = document.getElementById(`ev-${eid}`);
                if (el) el.scrollIntoView({ behavior: "smooth", block: "center" });
              })}
            </div>
          </div>

          <div className="split-2">
            <div>
              <div className="kpi-label" style={{ marginBottom: 8 }}>
                Composite Risk Breakdown (0-100)
              </div>
              <div className="risk-bar-row">
                <span>Peak Anomaly (30%)</span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${(rb.peak_anomaly * 100).toFixed(0)}%` }} />
                </div>
                <span className="mono num-col">{(rb.peak_anomaly * 100).toFixed(1)}%</span>
              </div>
              <div className="risk-bar-row">
                <span>Stage Progression (25%)</span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${(rb.stage_progression * 100).toFixed(0)}%` }} />
                </div>
                <span className="mono num-col">{(rb.stage_progression * 100).toFixed(1)}%</span>
              </div>
              <div className="risk-bar-row">
                <span>Asset Criticality (20%)</span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${(rb.asset_criticality * 100).toFixed(0)}%` }} />
                </div>
                <span className="mono num-col">{(rb.asset_criticality * 100).toFixed(1)}%</span>
              </div>
              <div className="risk-bar-row">
                <span>Source Corroboration (15%)</span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${(rb.source_corroboration * 100).toFixed(0)}%` }} />
                </div>
                <span className="mono num-col">{(rb.source_corroboration * 100).toFixed(1)}%</span>
              </div>
              <div className="risk-bar-row">
                <span>Feedback Weight (10%)</span>
                <div className="bar-track">
                  <div
                    className="bar-fill"
                    style={{
                      width: `${Math.max(0, Math.min(100, (0.5 + rb.feedback_adjustment) * 100)).toFixed(0)}%`,
                    }}
                  />
                </div>
                <span className="mono num-col">
                  {rb.feedback_adjustment >= 0 ? `+${rb.feedback_adjustment.toFixed(2)}` : rb.feedback_adjustment.toFixed(2)}
                </span>
              </div>
            </div>

            <div className="kv-list">
              <span className="kv-key">Primary User</span>
              <span className="kv-val mono">{incident.primary_entities?.user || "-"}</span>
              <span className="kv-key">Primary Host</span>
              <span className="kv-val mono">{incident.primary_entities?.host || "-"}</span>
              <span className="kv-key">Primary IP</span>
              <span className="kv-val mono">{incident.primary_entities?.ip || "-"}</span>
              <span className="kv-key">Key Resource</span>
              <span className="kv-val mono">{incident.primary_entities?.resource || "-"}</span>
              <span className="kv-key">Valid Evidence IDs</span>
              <span className="kv-val mono">{incident.event_ids.length}</span>
            </div>
          </div>
        </div>
      </div>

      <div className="split-2">
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Chronological Event Timeline</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
              {incident.alerts.length} correlated alerts
            </span>
          </div>
          <div className="panel-body">
            {incident.alerts.map((alert) => {
              const isHit =
                highlightedEventId !== null && alert.evidence_refs.includes(highlightedEventId);
              const anchorId = alert.evidence_refs[alert.evidence_refs.length - 1] || alert.alert_id;
              return (
                <div
                  key={alert.alert_id}
                  id={`ev-${anchorId}`}
                  className={`timeline-item${isHit ? " highlighted" : ""}`}
                >
                  <div className="timeline-head">
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                      {alert.timestamp.replace("T", " ").replace("Z", "")}
                    </span>
                    <span className="tag tag-accent">{alert.mitre_tactic}</span>
                    <span className="tag mono">{alert.detector_type}</span>
                    <span className="tag mono">{alert.source}</span>
                    {alert.rule_id && <span className="tag mono">{alert.rule_id}</span>}
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-primary)" }}>
                      score {alert.score.toFixed(2)}
                    </span>
                  </div>
                  <div style={{ fontWeight: 600, marginBottom: 2 }}>{alert.title}</div>
                  <div style={{ color: "var(--text-secondary)", fontSize: 12, marginBottom: 5 }}>
                    {alert.explanation}
                  </div>
                  <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginBottom: 4 }}>
                    {alert.evidence_refs.map((eid) => (
                      <span key={eid} className="cite-token">
                        {eid}
                      </span>
                    ))}
                  </div>
                  {alert.feature_attributions.length > 0 && (
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      {alert.feature_attributions.map((fa, i) => (
                        <span key={i} className="tag mono" style={{ fontSize: 10 }}>
                          {fa.feature}: {String(fa.delta)}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Approval-Gated Containment Playbooks</span>
            <label className="field">
              <span>Approver</span>
              <input
                type="text"
                value={approver}
                onChange={(e) => setApprover(e.target.value)}
                style={{ width: 110 }}
              />
            </label>
          </div>
          <div className="panel-body">
            {incident.recommended_actions.map((act) => {
              const isApproved = act.status === "approved";
              return (
                <div key={act.action_id} className="playbook-card">
                  <div className="row-between" style={{ marginBottom: 4 }}>
                    <span style={{ fontWeight: 600 }}>{act.title}</span>
                    <span className={isApproved ? "tag tag-ok" : "tag tag-warn"}>
                      {isApproved ? "Approved" : "Pending Approval"}
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 6 }}>
                    {act.playbook_id} &middot; target: {act.target_entity} &middot; disruption: {act.estimated_disruption}
                  </div>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 6 }}>
                    {act.description}
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-primary)", marginBottom: 4 }}>
                    <strong>Blast radius:</strong> {act.blast_radius}
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 8 }}>
                    <strong>Rollback prerequisites:</strong>
                    <ul className="clean-list">
                      {act.rollback_prerequisites.map((req, idx) => (
                        <li key={idx}>{req}</li>
                      ))}
                    </ul>
                  </div>

                  {isApproved ? (
                    <div className="mono" style={{ fontSize: 11, color: "#86efac" }}>
                      Signed off by {act.approved_by} at {act.approved_at}
                    </div>
                  ) : (
                    <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                      <input
                        type="text"
                        placeholder="Approval rationale"
                        value={rationaleMap[act.action_id] || ""}
                        onChange={(e) =>
                          setRationaleMap((prev) => ({
                            ...prev,
                            [act.action_id]: e.target.value,
                          }))
                        }
                        style={{ flex: 1 }}
                      />
                      <button
                        className="btn btn-sm btn-primary"
                        disabled={busyActionId === act.action_id}
                        onClick={() => handleApprove(act.action_id)}
                      >
                        Approve
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
