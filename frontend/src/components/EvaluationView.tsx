import React from "react";
import { MetricsResponse } from "../types";

interface Props {
  metrics: MetricsResponse | null;
}

export const EvaluationView: React.FC<Props> = ({ metrics }) => {
  const ev = metrics?.evaluation;
  if (!ev) {
    return (
      <div className="panel">
        <div className="empty-state">
          No evaluation artifact found. Run <code>python -m eval.run_eval</code> to compute benchmark metrics.
        </div>
      </div>
    );
  }

  const std = ev.standard;
  const stl = ev.stealth;
  const delta = ev.stealth_delta;

  const barMetrics = [
    { label: "Precision", std: std.event_precision, stl: stl.event_precision },
    { label: "Recall", std: std.event_recall, stl: stl.event_recall },
    { label: "F1 Score", std: std.event_f1, stl: stl.event_f1 },
    { label: "Campaign Recall", std: std.campaign_recall, stl: stl.campaign_recall },
  ];

  return (
    <div className="stack">
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Compression Ratio</div>
          <div className="kpi-value">{std.compression_ratio.toFixed(1)}x</div>
          <div className="kpi-note mono">
            {std.normalized_events.toLocaleString()} &rarr; {std.alert_count} &rarr; {std.incident_count}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Standard Event F1</div>
          <div className="kpi-value">{std.event_f1.toFixed(4)}</div>
          <div className="kpi-note mono">
            P {std.event_precision.toFixed(4)} / R {std.event_recall.toFixed(4)}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Stealth Event F1</div>
          <div className="kpi-value">{stl.event_f1.toFixed(4)}</div>
          <div className="kpi-note mono">
            Delta {(delta.event_f1_delta ?? 0) >= 0 ? `-${(delta.event_f1_delta ?? 0).toFixed(4)}` : `+${Math.abs(delta.event_f1_delta ?? 0).toFixed(4)}`}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">False Positive Rate</div>
          <div className="kpi-value">{(std.event_fpr * 100).toFixed(3)}%</div>
          <div className="kpi-note mono">Stealth: {(stl.event_fpr * 100).toFixed(3)}%</div>
        </div>
      </div>

      <div className="split-2">
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Standard vs. Stealth Comparison</span>
            <div className="legend-row">
              <span className="legend-item">
                <span className="swatch" style={{ background: "#3b82f6" }} />
                Standard
              </span>
              <span className="legend-item">
                <span className="swatch" style={{ background: "#d97706" }} />
                Stealth
              </span>
            </div>
          </div>
          <div className="panel-body">
            {barMetrics.map((m) => (
              <div key={m.label} className="chart-group">
                <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>{m.label}</span>
                <div className="dual-bar">
                  <div className="bar-line">
                    <div className="bar-track">
                      <div className="bar-fill" style={{ width: `${(m.std * 100).toFixed(1)}%` }} />
                    </div>
                    <span className="mono num-col" style={{ fontSize: 11 }}>
                      {m.std.toFixed(4)}
                    </span>
                  </div>
                  <div className="bar-line">
                    <div className="bar-track">
                      <div
                        className="bar-fill bar-fill-stealth"
                        style={{ width: `${(m.stl * 100).toFixed(1)}%` }}
                      />
                    </div>
                    <span className="mono num-col" style={{ fontSize: 11 }}>
                      {m.stl.toFixed(4)}
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Detector Layer Contribution</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Layer</th>
                <th className="num-col">Standard</th>
                <th className="num-col">Stealth</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Deterministic Rules Only</td>
                <td className="num-col mono">{std.detector_breakdown.rule_only}</td>
                <td className="num-col mono">{stl.detector_breakdown.rule_only}</td>
              </tr>
              <tr>
                <td>IsolationForest Anomaly Only</td>
                <td className="num-col mono">{std.detector_breakdown.anomaly_only}</td>
                <td className="num-col mono">{stl.detector_breakdown.anomaly_only}</td>
              </tr>
              <tr>
                <td>Rolling Drift Only</td>
                <td className="num-col mono">{std.detector_breakdown.drift_only}</td>
                <td className="num-col mono">{stl.detector_breakdown.drift_only}</td>
              </tr>
              <tr>
                <td>Multi-Layer Corroborated</td>
                <td className="num-col mono">{std.detector_breakdown.multi_layer_corroborated}</td>
                <td className="num-col mono">{stl.detector_breakdown.multi_layer_corroborated}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">Computed Metrics Matrix</span>
          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
            eval/run_eval.py &middot; seed {std.seed} &middot; {ev.generated_at}
          </span>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th>Metric</th>
              <th className="num-col">Standard</th>
              <th className="num-col">Stealth</th>
              <th className="num-col">Stealth Delta (Std - Stl)</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Normalized Events</td>
              <td className="num-col mono">{std.normalized_events.toLocaleString()}</td>
              <td className="num-col mono">{stl.normalized_events.toLocaleString()}</td>
              <td className="num-col mono">-</td>
            </tr>
            <tr>
              <td>Dropped / Malformed Events</td>
              <td className="num-col mono">{std.dropped_malformed_events}</td>
              <td className="num-col mono">{stl.dropped_malformed_events}</td>
              <td className="num-col mono">-</td>
            </tr>
            <tr>
              <td>Alerts Emitted</td>
              <td className="num-col mono">{std.alert_count}</td>
              <td className="num-col mono">{stl.alert_count}</td>
              <td className="num-col mono">{std.alert_count - stl.alert_count}</td>
            </tr>
            <tr>
              <td>Correlated Incidents</td>
              <td className="num-col mono">{std.incident_count}</td>
              <td className="num-col mono">{stl.incident_count}</td>
              <td className="num-col mono">{std.incident_count - stl.incident_count}</td>
            </tr>
            <tr>
              <td>Alert Event Precision</td>
              <td className="num-col mono">{std.event_precision.toFixed(4)}</td>
              <td className="num-col mono">{stl.event_precision.toFixed(4)}</td>
              <td className="num-col mono">{(delta.event_precision_delta ?? 0).toFixed(4)}</td>
            </tr>
            <tr>
              <td>Alert Event Recall</td>
              <td className="num-col mono">{std.event_recall.toFixed(4)}</td>
              <td className="num-col mono">{stl.event_recall.toFixed(4)}</td>
              <td className="num-col mono">{(delta.event_recall_delta ?? 0).toFixed(4)}</td>
            </tr>
            <tr>
              <td>Alert Event F1</td>
              <td className="num-col mono">{std.event_f1.toFixed(4)}</td>
              <td className="num-col mono">{stl.event_f1.toFixed(4)}</td>
              <td className="num-col mono">{(delta.event_f1_delta ?? 0).toFixed(4)}</td>
            </tr>
            <tr>
              <td>Alert Event FPR</td>
              <td className="num-col mono">{std.event_fpr.toFixed(5)}</td>
              <td className="num-col mono">{stl.event_fpr.toFixed(5)}</td>
              <td className="num-col mono">{(delta.event_fpr_delta ?? 0).toFixed(5)}</td>
            </tr>
            <tr>
              <td>Incident-Stage Precision</td>
              <td className="num-col mono">{std.incident_event_precision.toFixed(4)}</td>
              <td className="num-col mono">{stl.incident_event_precision.toFixed(4)}</td>
              <td className="num-col mono">{(delta.incident_precision_delta ?? 0).toFixed(4)}</td>
            </tr>
            <tr>
              <td>Incident-Stage Recall</td>
              <td className="num-col mono">{std.incident_event_recall.toFixed(4)}</td>
              <td className="num-col mono">{stl.incident_event_recall.toFixed(4)}</td>
              <td className="num-col mono">{(delta.incident_recall_delta ?? 0).toFixed(4)}</td>
            </tr>
            <tr>
              <td>Campaign Recall</td>
              <td className="num-col mono">
                {std.campaign_recall.toFixed(4)} ({std.campaigns_detected}/{std.campaigns_total})
              </td>
              <td className="num-col mono">
                {stl.campaign_recall.toFixed(4)} ({stl.campaigns_detected}/{stl.campaigns_total})
              </td>
              <td className="num-col mono">{(delta.campaign_recall_delta ?? 0).toFixed(4)}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div className="split-2">
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Standard Campaign Coverage</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Campaign</th>
                <th className="num-col">Events</th>
                <th className="num-col">Alerted</th>
                <th className="num-col">Recall</th>
                <th>Detected</th>
              </tr>
            </thead>
            <tbody>
              {std.campaigns.map((c) => (
                <tr key={c.campaign_id}>
                  <td>{c.name}</td>
                  <td className="num-col mono">{c.total_attack_events}</td>
                  <td className="num-col mono">{c.alert_covered_events}</td>
                  <td className="num-col mono">{c.event_recall.toFixed(4)}</td>
                  <td>
                    <span className={c.detected ? "tag tag-ok" : "tag tag-warn"}>
                      {c.detected ? "Yes" : "No"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Stealth Campaign Coverage</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Campaign</th>
                <th className="num-col">Events</th>
                <th className="num-col">Alerted</th>
                <th className="num-col">Recall</th>
                <th>Detected</th>
              </tr>
            </thead>
            <tbody>
              {stl.campaigns.map((c) => (
                <tr key={c.campaign_id}>
                  <td>{c.name}</td>
                  <td className="num-col mono">{c.total_attack_events}</td>
                  <td className="num-col mono">{c.alert_covered_events}</td>
                  <td className="num-col mono">{c.event_recall.toFixed(4)}</td>
                  <td>
                    <span className={c.detected ? "tag tag-ok" : "tag tag-warn"}>
                      {c.detected ? "Yes" : "No"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
