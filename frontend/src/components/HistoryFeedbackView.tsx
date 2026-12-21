import React, { useState } from "react";
import { postNote, submitFeedback } from "../api";
import { Incident, IncidentStatus } from "../types";
import { riskClass, statusClass } from "./IncidentQueueView";

interface Props {
  incident: Incident | null;
  onRefresh: () => void;
}

const STATUS_OPTIONS: IncidentStatus[] = ["Open", "Investigating", "Contained", "Closed"];

export const HistoryFeedbackView: React.FC<Props> = ({ incident, onRefresh }) => {
  const [author, setAuthor] = useState("soc_analyst");
  const [noteContent, setNoteContent] = useState("");
  const [nextStatus, setNextStatus] = useState<string>("");
  const [fbComment, setFbComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  if (!incident) {
    return (
      <div className="panel">
        <div className="empty-state">Select an incident to manage investigation history and feedback.</div>
      </div>
    );
  }

  const history = incident.history || { notes: [], approvals: [], feedback: [] };

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteContent.trim()) return;
    setBusy(true);
    setMessage(null);
    try {
      await postNote(incident.incident_id, {
        author: author.trim() || "soc_analyst",
        content: noteContent.trim(),
        status: (nextStatus || undefined) as IncidentStatus | undefined,
      });
      setNoteContent("");
      setNextStatus("");
      setMessage("Investigation note and status update recorded.");
      onRefresh();
    } catch (err) {
      setMessage(`Failed to save note: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleFeedback = async (
    label: "TP" | "FP",
    alertId?: string,
    ruleId?: string | null
  ) => {
    setBusy(true);
    setMessage(null);
    try {
      const entityKey =
        incident.primary_entities?.user ||
        incident.primary_entities?.host ||
        incident.primary_entities?.ip ||
        undefined;
      const res = await submitFeedback({
        label,
        analyst: author.trim() || "soc_analyst",
        incident_id: incident.incident_id,
        alert_id: alertId,
        entity_key: entityKey,
        rule_id: ruleId || undefined,
        comment: fbComment.trim() || `${label} triage label submitted`,
      });
      const updatedScore = res.updated_incident?.risk_score;
      setFbComment("");
      setMessage(
        `Recorded ${label} feedback. Recalculated risk score: ${
          updatedScore !== undefined ? updatedScore.toFixed(1) : "-"
        }.`
      );
      onRefresh();
    } catch (err) {
      setMessage(`Feedback failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      {message && <div className="notice-bar">{message}</div>}

      <div className="split-2">
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Analyst Note &amp; Status Transition</span>
            <span className={statusClass(incident.status)}>{incident.status}</span>
          </div>
          <div className="panel-body">
            <form onSubmit={handleSaveNote} className="stack">
              <div className="filters-bar">
                <label className="field">
                  <span>Analyst</span>
                  <input
                    type="text"
                    value={author}
                    onChange={(e) => setAuthor(e.target.value)}
                    style={{ width: 140 }}
                  />
                </label>
                <label className="field">
                  <span>Transition Status</span>
                  <select value={nextStatus} onChange={(e) => setNextStatus(e.target.value)}>
                    <option value="">Keep ({incident.status})</option>
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <textarea
                placeholder="Document triage findings, scope confirmation, or handoff notes..."
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
              />
              <div>
                <button className="btn btn-primary" type="submit" disabled={busy || !noteContent.trim()}>
                  Save Note
                </button>
              </div>
            </form>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Feedback &amp; Local Weight Adjustment</span>
            <span className={riskClass(incident.risk_score)}>{incident.risk_score.toFixed(1)}</span>
          </div>
          <div className="panel-body stack">
            <div className="kv-list">
              <span className="kv-key">Incident</span>
              <span className="kv-val mono">{incident.incident_id}</span>
              <span className="kv-key">Primary Entity</span>
              <span className="kv-val mono">
                {incident.primary_entities?.user || incident.primary_entities?.host || "-"}
              </span>
              <span className="kv-key">Feedback Weight</span>
              <span className="kv-val mono">
                {incident.feedback_weight >= 0
                  ? `+${incident.feedback_weight.toFixed(3)}`
                  : incident.feedback_weight.toFixed(3)}
              </span>
            </div>
            <input
              type="text"
              placeholder="Optional feedback rationale (e.g. approved maintenance window)"
              value={fbComment}
              onChange={(e) => setFbComment(e.target.value)}
            />
            <div style={{ display: "flex", gap: 8 }}>
              <button
                className="btn btn-ok"
                disabled={busy}
                onClick={() => handleFeedback("TP")}
              >
                Mark True Positive (+Weight)
              </button>
              <button
                className="btn btn-danger"
                disabled={busy}
                onClick={() => handleFeedback("FP")}
              >
                Mark False Positive (-Weight)
              </button>
            </div>
            <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
              Feedback adjusts local entity and rule scoring weights without globally disabling detections. Risk score recalculates immediately.
            </div>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">Per-Alert Feedback Triage</span>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Alert</th>
              <th>Tactic</th>
              <th>Rule</th>
              <th>Score</th>
              <th>Label</th>
            </tr>
          </thead>
          <tbody>
            {incident.alerts.map((a) => (
              <tr key={a.alert_id}>
                <td className="mono">{a.timestamp.replace("T", " ").replace("Z", "")}</td>
                <td>{a.title}</td>
                <td>{a.mitre_tactic}</td>
                <td className="mono">{a.rule_id || a.detector_type}</td>
                <td className="mono">{a.score.toFixed(2)}</td>
                <td>
                  <div style={{ display: "flex", gap: 4 }}>
                    <button
                      className="btn btn-sm btn-ok"
                      disabled={busy}
                      onClick={() => handleFeedback("TP", a.alert_id, a.rule_id)}
                    >
                      TP
                    </button>
                    <button
                      className="btn btn-sm btn-danger"
                      disabled={busy}
                      onClick={() => handleFeedback("FP", a.alert_id, a.rule_id)}
                    >
                      FP
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="split-2">
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Notes &amp; Status Audit Log</span>
          </div>
          {history.notes.length === 0 ? (
            <div className="empty-state">No analyst notes recorded yet.</div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Author</th>
                  <th>Status</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {history.notes.map((n) => (
                  <tr key={n.id}>
                    <td className="mono">{n.created_at.replace("T", " ").replace("Z", "")}</td>
                    <td className="mono">{n.author}</td>
                    <td>{n.status_transition ? <span className={statusClass(n.status_transition)}>{n.status_transition}</span> : "-"}</td>
                    <td>{n.content}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Feedback &amp; Containment Audit Trail</span>
          </div>
          {history.feedback.length === 0 && history.approvals.length === 0 ? (
            <div className="empty-state">No feedback or approval decisions recorded yet.</div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Type</th>
                  <th>Actor</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {history.approvals.map((ap) => (
                  <tr key={`ap-${ap.id}`}>
                    <td className="mono">{ap.approved_at.replace("T", " ").replace("Z", "")}</td>
                    <td>
                      <span className="tag tag-ok">Approval</span>
                    </td>
                    <td className="mono">{ap.approved_by}</td>
                    <td className="mono">
                      {ap.playbook_id} &rarr; {ap.target_entity}
                    </td>
                  </tr>
                ))}
                {history.feedback.map((fb) => (
                  <tr key={`fb-${fb.id}`}>
                    <td className="mono">{fb.created_at.replace("T", " ").replace("Z", "")}</td>
                    <td>
                      <span className={fb.label === "TP" ? "tag tag-ok" : "tag tag-warn"}>
                        {fb.label} ({fb.weight_delta >= 0 ? `+${fb.weight_delta}` : fb.weight_delta})
                      </span>
                    </td>
                    <td className="mono">{fb.analyst}</td>
                    <td className="mono">
                      {[fb.entity_key, fb.rule_id].filter(Boolean).join(" / ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
};
