import React, { useEffect, useMemo, useRef, useState } from "react";
import cytoscape, { Core } from "cytoscape";
import { fetchReplay } from "../api";
import { GraphEdge, GraphNode, Incident, ReplaySnapshot } from "../types";

interface Props {
  incident: Incident | null;
}

const NODE_COLORS: Record<string, string> = {
  user: "#3b82f6",
  host: "#0ea5e9",
  ip: "#d97706",
  process: "#8b5cf6",
  resource: "#dc2626",
};

const NODE_SHAPES: Record<string, string> = {
  user: "ellipse",
  host: "round-rectangle",
  ip: "diamond",
  process: "hexagon",
  resource: "rectangle",
};

export const AttackGraphView: React.FC<Props> = ({ incident }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [stepIdx, setStepIdx] = useState<number>(0);
  const [playing, setPlaying] = useState<boolean>(false);
  const [snapshot, setSnapshot] = useState<ReplaySnapshot | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [error, setError] = useState<string | null>(null);

  const timestamps = useMemo(() => {
    if (!incident) return [];
    const uniq = Array.from(new Set(incident.alerts.map((a) => a.timestamp))).sort();
    return uniq;
  }, [incident]);

  useEffect(() => {
    setPlaying(false);
    setSelectedNode(null);
    setSelectedEdge(null);
    setError(null);
    setStepIdx(Math.max(0, timestamps.length - 1));
  }, [incident?.incident_id, timestamps.length]);

  useEffect(() => {
    if (!incident || timestamps.length === 0) {
      setSnapshot(null);
      return;
    }
    const targetTs = timestamps[Math.min(stepIdx, timestamps.length - 1)];
    let cancelled = false;
    fetchReplay(incident.incident_id, targetTs)
      .then((snap) => {
        if (!cancelled) {
          setSnapshot(snap);
          setError(null);
        }
      })
      .catch((err) => {
        if (!cancelled) setError(String(err));
      });
    return () => {
      cancelled = true;
    };
  }, [incident, timestamps, stepIdx]);

  useEffect(() => {
    if (!playing || timestamps.length === 0) return;
    const timer = window.setInterval(() => {
      setStepIdx((prev) => {
        if (prev >= timestamps.length - 1) {
          setPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 850);
    return () => window.clearInterval(timer);
  }, [playing, timestamps.length]);

  // Initialize Cytoscape instance once container mounts
  useEffect(() => {
    if (!containerRef.current) return;
    const cy = cytoscape({
      container: containerRef.current,
      elements: [],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "background-color": "data(color)",
            "border-color": "#cbd5e1",
            "border-width": 1,
            shape: "data(shape)" as unknown as "ellipse",
            width: 34,
            height: 34,
            color: "#e6ecf2",
            "font-size": 10,
            "font-family": "JetBrains Mono, Consolas, monospace",
            "text-valign": "bottom",
            "text-margin-y": 5,
            "text-background-color": "#0b0f16",
            "text-background-opacity": 0.85,
            "text-background-padding": "2px",
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 3,
            "border-color": "#f8fafc",
          },
        },
        {
          selector: "edge",
          style: {
            label: "data(relation)",
            width: 1.8,
            "line-color": "#475569",
            "target-arrow-color": "#94a3b8",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            "font-size": 9,
            "font-family": "JetBrains Mono, Consolas, monospace",
            color: "#94a3b8",
            "text-rotation": "autorotate",
            "text-background-color": "#0b0f16",
            "text-background-opacity": 0.88,
            "text-background-padding": "1px",
          },
        },
        {
          selector: "edge[mitre_tactic = 'Exfiltration']",
          style: {
            "line-color": "#dc2626",
            "target-arrow-color": "#dc2626",
            width: 2.3,
          },
        },
        {
          selector: "edge[mitre_tactic = 'Privilege Escalation']",
          style: {
            "line-color": "#d97706",
            "target-arrow-color": "#d97706",
          },
        },
        {
          selector: "edge[mitre_tactic = 'Lateral Movement']",
          style: {
            "line-color": "#3b82f6",
            "target-arrow-color": "#3b82f6",
          },
        },
        {
          selector: "edge:selected",
          style: {
            width: 3,
            "line-color": "#f8fafc",
            "target-arrow-color": "#f8fafc",
          },
        },
      ],
      minZoom: 0.35,
      maxZoom: 2.5,
      wheelSensitivity: 0.25,
    });

    cy.on("tap", "node", (evt) => {
      const data = evt.target.data("raw") as GraphNode;
      setSelectedNode(data);
      setSelectedEdge(null);
    });

    cy.on("tap", "edge", (evt) => {
      const data = evt.target.data("raw") as GraphEdge;
      setSelectedEdge(data);
      setSelectedNode(null);
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        setSelectedNode(null);
        setSelectedEdge(null);
      }
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, []);

  // Sync elements when replay snapshot changes
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.elements().remove();
    if (!snapshot) return;

    const elements = [
      ...snapshot.nodes.map((n) => ({
        group: "nodes" as const,
        data: {
          id: n.id,
          label: n.label,
          color: NODE_COLORS[n.type] || "#64748b",
          shape: NODE_SHAPES[n.type] || "ellipse",
          raw: n,
        },
      })),
      ...snapshot.edges.map((e) => ({
        group: "edges" as const,
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          relation: e.relation,
          mitre_tactic: e.mitre_tactic,
          raw: e,
        },
      })),
    ];

    cy.add(elements);
    const layout = cy.layout({
      name: "breadthfirst",
      directed: true,
      padding: 40,
      spacingFactor: 1.35,
      animate: false,
    });
    layout.run();
    cy.fit(undefined, 36);
  }, [snapshot]);

  if (!incident) {
    return (
      <div className="panel">
        <div className="empty-state">Select an incident from the Incident Queue to inspect its attack graph.</div>
      </div>
    );
  }

  const currentTs = timestamps[Math.min(stepIdx, Math.max(0, timestamps.length - 1))] || incident.last_seen;

  return (
    <div className="stack">
      {error && <div className="notice-bar notice-error">{error}</div>}
      <div className="graph-layout">
        <div className="panel graph-main">
          <div className="panel-header">
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <span className="panel-title">Attack Graph &amp; Replay</span>
              <span className="mono tag">{incident.incident_id}</span>
              <span className="mono" style={{ color: "var(--text-secondary)", fontSize: 11 }}>
                {snapshot ? `${snapshot.node_count} nodes / ${snapshot.edge_count} edges / ${snapshot.alert_count} alerts` : ""}
              </span>
            </div>
            <div className="legend-row">
              {Object.entries(NODE_COLORS).map(([kind, color]) => (
                <span key={kind} className="legend-item">
                  <span className="swatch" style={{ background: color }} />
                  {kind}
                </span>
              ))}
            </div>
          </div>

          <div ref={containerRef} className="cy-container" />

          <div className="replay-bar">
            <button
              className="btn btn-sm btn-primary"
              onClick={() => {
                if (playing) {
                  setPlaying(false);
                } else {
                  if (stepIdx >= timestamps.length - 1) setStepIdx(0);
                  setPlaying(true);
                }
              }}
              disabled={timestamps.length <= 1}
            >
              {playing ? "Pause" : "Replay"}
            </button>
            <button
              className="btn btn-sm"
              onClick={() => {
                setPlaying(false);
                setStepIdx(Math.max(0, stepIdx - 1));
              }}
              disabled={stepIdx <= 0}
            >
              Prev
            </button>
            <input
              type="range"
              className="replay-slider"
              min={0}
              max={Math.max(0, timestamps.length - 1)}
              step={1}
              value={Math.min(stepIdx, Math.max(0, timestamps.length - 1))}
              onChange={(e) => {
                setPlaying(false);
                setStepIdx(Number(e.target.value));
              }}
            />
            <button
              className="btn btn-sm"
              onClick={() => {
                setPlaying(false);
                setStepIdx(Math.min(timestamps.length - 1, stepIdx + 1));
              }}
              disabled={stepIdx >= timestamps.length - 1}
            >
              Next
            </button>
            <span className="mono" style={{ fontSize: 11, minWidth: 162, textAlign: "right" }}>
              {currentTs.replace("T", " ").replace("Z", "")} UTC
            </span>
          </div>
        </div>

        <div className="panel drawer">
          <div className="panel-header">
            <span className="panel-title">
              {selectedNode ? "Node Inspector" : selectedEdge ? "Edge Inspector" : "Snapshot Summary"}
            </span>
          </div>
          <div className="panel-body stack">
            {selectedNode ? (
              <div className="kv-list">
                <span className="kv-key">Entity ID</span>
                <span className="kv-val mono">{selectedNode.id}</span>
                <span className="kv-key">Type</span>
                <span className="kv-val">{selectedNode.type}</span>
                <span className="kv-key">Label</span>
                <span className="kv-val mono">{selectedNode.label}</span>
                <span className="kv-key">Alert Count</span>
                <span className="kv-val mono">{selectedNode.alert_count}</span>
                <span className="kv-key">Sources</span>
                <span className="kv-val mono">{selectedNode.sources.join(", ")}</span>
                <span className="kv-key">First Seen</span>
                <span className="kv-val mono">{selectedNode.first_seen}</span>
                <span className="kv-key">Last Seen</span>
                <span className="kv-val mono">{selectedNode.last_seen}</span>
              </div>
            ) : selectedEdge ? (
              <div className="kv-list">
                <span className="kv-key">Relation</span>
                <span className="kv-val mono">{selectedEdge.relation}</span>
                <span className="kv-key">Source</span>
                <span className="kv-val mono">{selectedEdge.source}</span>
                <span className="kv-key">Target</span>
                <span className="kv-val mono">{selectedEdge.target}</span>
                <span className="kv-key">Tactic</span>
                <span className="kv-val">{selectedEdge.mitre_tactic}</span>
                <span className="kv-key">Event ID</span>
                <span className="kv-val mono">{selectedEdge.event_id}</span>
                <span className="kv-key">Alert ID</span>
                <span className="kv-val mono">{selectedEdge.alert_id}</span>
                <span className="kv-key">Telemetry</span>
                <span className="kv-val mono">{selectedEdge.telemetry_source}</span>
                <span className="kv-key">Score</span>
                <span className="kv-val mono">{selectedEdge.score.toFixed(2)}</span>
                <span className="kv-key">Timestamp</span>
                <span className="kv-val mono">{selectedEdge.timestamp}</span>
              </div>
            ) : (
              <>
                <div className="kv-list">
                  <span className="kv-key">Step</span>
                  <span className="kv-val mono">
                    {timestamps.length > 0 ? `${stepIdx + 1} / ${timestamps.length}` : "-"}
                  </span>
                  <span className="kv-key">Cutoff</span>
                  <span className="kv-val mono">{currentTs}</span>
                  <span className="kv-key">Tactics</span>
                  <span className="kv-val">
                    {snapshot?.tactics_observed.length
                      ? snapshot.tactics_observed.join(" -> ")
                      : "None"}
                  </span>
                </div>
                <div style={{ borderTop: "1px solid var(--border)", paddingTop: 10 }}>
                  <div className="kpi-label" style={{ marginBottom: 6 }}>
                    Alerts Included At Cutoff
                  </div>
                  <div className="stack" style={{ gap: 6 }}>
                    {(snapshot?.alerts || []).map((a) => (
                      <div
                        key={a.alert_id}
                        style={{
                          padding: "6px 8px",
                          background: "var(--bg-canvas)",
                          border: "1px solid var(--border)",
                        }}
                      >
                        <div className="row-between">
                          <span style={{ fontWeight: 500, fontSize: 12 }}>{a.title}</span>
                          <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                            {a.score.toFixed(2)}
                          </span>
                        </div>
                        <div className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                          {a.mitre_tactic} | {a.evidence_refs.join(", ")}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Click any node or edge in the canvas to inspect canonical entity keys and event evidence.
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
