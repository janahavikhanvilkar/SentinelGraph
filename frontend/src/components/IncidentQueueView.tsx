import React from "react";
import { Incident, IncidentStatus, TACTIC_ORDER } from "../types";

interface Props {
  incidents: Incident[];
  totalEvents: number;
  totalAlerts: number;
  droppedEvents: number;
  selectedId: string | null;
  filters: {
    minRisk: number;
    status: string;
    tactic: string;
  };
  onFiltersChange: (next: { minRisk: number; status: string; tactic: string }) => void;
  onSelect: (id: string, openGraph?: boolean) => void;
}

const TACTIC_SHORT: Record<string, string> = {
  "Initial Access": "IA",
  Execution: "EX",
  "Privilege Escalation": "PE",
  "Lateral Movement": "LM",
  Exfiltration: "EF",
};

const STATUS_OPTIONS: IncidentStatus[] = ["Open", "Investigating", "Contained", "Closed"];

export function riskClass(score: number): string {
  if (score >= 85) return "risk-score risk-crit";
  if (score >= 70) return "risk-score risk-high";
  if (score >= 50) return "risk-score risk-med";
  return "risk-score risk-low";
}

export function statusClass(status: string): string {
  return `status-tag status-${status.toLowerCase()}`;
}

export const IncidentQueueView: React.FC<Props> = ({
  incidents,
  totalEvents,
  totalAlerts,
  droppedEvents,
  selectedId,
  filters,
  onFiltersChange,
  onSelect,
}) => {
  const compressionRatio =
    incidents.length > 0 ? (totalEvents / incidents.length).toFixed(1) : "0.0";

  return (
    <div className="stack">
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Normalized Events</div>
          <div className="kpi-value">{totalEvents.toLocaleString()}</div>
          <div className="kpi-note mono">{droppedEvents} malformed dropped</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Raw Alert Candidates</div>
          <div className="kpi-value">{totalAlerts.toLocaleString()}</div>
          <div className="kpi-note">Rules, IsolationForest, drift</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Correlated Incidents</div>
          <div className="kpi-value">{incidents.length}</div>
          <div className="kpi-note">Ranked by composite risk</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Compression Ratio</div>
          <div className="kpi-value">{compressionRatio}x</div>
          <div className="kpi-note mono">
            {totalEvents.toLocaleString()} &rarr; {totalAlerts} &rarr; {incidents.length}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">Incident Queue</span>
          <div className="filters-bar">
            <label className="field">
              <span>Min Risk</span>
              <input
                type="number"
                min={0}
                max={100}
                step={5}
                value={filters.minRisk}
                onChange={(e) =>
                  onFiltersChange({
                    ...filters,
                    minRisk: Math.max(0, Math.min(100, Number(e.target.value) || 0)),
                  })
                }
                style={{ width: 68 }}
              />
            </label>
            <label className="field">
              <span>Status</span>
              <select
                value={filters.status}
                onChange={(e) => onFiltersChange({ ...filters, status: e.target.value })}
              >
                <option value="">All</option>
                {STATUS_OPTIONS.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Tactic</span>
              <select
                value={filters.tactic}
                onChange={(e) => onFiltersChange({ ...filters, tactic: e.target.value })}
              >
                <option value="">All</option>
                {TACTIC_ORDER.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            {(filters.minRisk > 0 || filters.status || filters.tactic) && (
              <button
                className="btn btn-sm"
                onClick={() => onFiltersChange({ minRisk: 0, status: "", tactic: "" })}
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {incidents.length === 0 ? (
          <div className="empty-state">No incidents match the current filter criteria.</div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 112 }}>Incident ID</th>
                <th style={{ width: 76 }}>Risk</th>
                <th>Title</th>
                <th style={{ width: 205 }}>ATT&amp;CK Progression</th>
                <th>Primary Entity</th>
                <th>Sources</th>
                <th className="num-col" style={{ width: 66 }}>
                  Alerts
                </th>
                <th style={{ width: 110 }}>Status</th>
                <th style={{ width: 165 }}>Last Seen (UTC)</th>
                <th style={{ width: 120 }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => {
                const isSelected = inc.incident_id === selectedId;
                const primaryUser = inc.primary_entities?.user || inc.primary_entities?.host || "-";
                return (
                  <tr
                    key={inc.incident_id}
                    className={isSelected ? "selected-row" : undefined}
                    onClick={() => onSelect(inc.incident_id, false)}
                  >
                    <td className="mono">{inc.incident_id}</td>
                    <td>
                      <span className={riskClass(inc.risk_score)}>{inc.risk_score.toFixed(1)}</span>
                    </td>
                    <td>{inc.title}</td>
                    <td>
                      <div className="tactic-strip" title={inc.tactics.join(" -> ")}>
                        {TACTIC_ORDER.map((tac) => {
                          const hit = inc.tactics.includes(tac);
                          const isExfil = tac === "Exfiltration" && hit;
                          return (
                            <span
                              key={tac}
                              className={`tactic-cell${hit ? " hit" : ""}${isExfil ? " hit-exfil" : ""}`}
                              title={tac}
                            >
                              {TACTIC_SHORT[tac]}
                            </span>
                          );
                        })}
                      </div>
                    </td>
                    <td className="mono">{primaryUser}</td>
                    <td>
                      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                        {inc.sources.map((src) => (
                          <span key={src} className="tag mono">
                            {src}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="num-col mono">{inc.alert_count}</td>
                    <td>
                      <span className={statusClass(inc.status)}>{inc.status}</span>
                    </td>
                    <td className="mono">{inc.last_seen.replace("T", " ").replace("Z", "")}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={() => onSelect(inc.incident_id, true)}
                      >
                        Replay Graph
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
