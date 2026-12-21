import React, { useCallback, useEffect, useState } from "react";
import {
  createStreamSocket,
  fetchIncident,
  fetchIncidents,
  fetchMetrics,
} from "./api";
import { IncidentQueueView } from "./components/IncidentQueueView";
import { AttackGraphView } from "./components/AttackGraphView";
import { IncidentDetailView } from "./components/IncidentDetailView";
import { HistoryFeedbackView } from "./components/HistoryFeedbackView";
import { EvaluationView } from "./components/EvaluationView";
import { Incident, MetricsResponse, ViewTab } from "./types";

const TABS: Array<{ key: ViewTab; label: string }> = [
  { key: "queue", label: "Incident Queue" },
  { key: "graph", label: "Attack Graph & Replay" },
  { key: "detail", label: "Incident Detail & Timeline" },
  { key: "history", label: "Investigation History & Feedback" },
  { key: "evaluation", label: "Evaluation" },
];

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<ViewTab>("queue");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [totalEvents, setTotalEvents] = useState<number>(0);
  const [totalAlerts, setTotalAlerts] = useState<number>(0);
  const [droppedEvents, setDroppedEvents] = useState<number>(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [filters, setFilters] = useState({ minRisk: 0, status: "", tactic: "" });
  const [error, setError] = useState<string | null>(null);

  const loadQueue = useCallback(async () => {
    try {
      const res = await fetchIncidents(filters);
      setIncidents(res.incidents);
      setTotalEvents(res.total_events);
      setTotalAlerts(res.total_alerts);
      setDroppedEvents(res.dropped_events);
      setSelectedId((prev) => {
        if (prev && res.incidents.some((i) => i.incident_id === prev)) return prev;
        return res.incidents[0]?.incident_id ?? null;
      });
      setError(null);
    } catch (err) {
      setError(`Failed to load incidents: ${String(err)}`);
    }
  }, [filters]);

  const loadSelected = useCallback(async (id: string | null) => {
    if (!id) {
      setSelectedIncident(null);
      return;
    }
    try {
      const detail = await fetchIncident(id);
      setSelectedIncident(detail);
    } catch (err) {
      setError(`Failed to load incident ${id}: ${String(err)}`);
    }
  }, []);

  const loadMetrics = useCallback(async () => {
    try {
      const m = await fetchMetrics();
      setMetrics(m);
    } catch (err) {
      setError(`Failed to load metrics: ${String(err)}`);
    }
  }, []);

  useEffect(() => {
    loadQueue();
  }, [loadQueue]);

  useEffect(() => {
    loadSelected(selectedId);
  }, [selectedId, loadSelected]);

  useEffect(() => {
    loadMetrics();
  }, [loadMetrics]);

  // WebSocket live delta subscription
  useEffect(() => {
    const ws = createStreamSocket((msg) => {
      if (
        msg.type === "batch_ingested" ||
        msg.type === "incident_updated" ||
        msg.type === "action_approved" ||
        msg.type === "risk_recalculated"
      ) {
        loadQueue();
        loadMetrics();
        if (msg.incident_id && msg.incident_id === selectedId) {
          loadSelected(msg.incident_id);
        }
      }
    });
    return () => {
      ws?.close();
    };
  }, [loadQueue, loadMetrics, loadSelected, selectedId]);

  const handleRefresh = useCallback(() => {
    loadQueue();
    loadSelected(selectedId);
    loadMetrics();
  }, [loadQueue, loadSelected, loadMetrics, selectedId]);

  const handleSelect = (id: string, openGraph = false) => {
    setSelectedId(id);
    if (openGraph) {
      setActiveTab("graph");
    }
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <svg
            className="brand-mark"
            viewBox="0 0 24 24"
            fill="none"
            stroke="#3b82f6"
            strokeWidth="2"
            aria-hidden="true"
          >
            <polygon points="12 2 21 7 21 17 12 22 3 17 3 7" />
            <circle cx="12" cy="12" r="3" />
          </svg>
          <span>SentinelGraph</span>
        </div>

        <nav className="nav-tabs" aria-label="Console Views">
          {TABS.map((t) => (
            <button
              key={t.key}
              className={`nav-tab${activeTab === t.key ? " active" : ""}`}
              onClick={() => setActiveTab(t.key)}
            >
              {t.label}
            </button>
          ))}
        </nav>

        <div className="compression-strip mono">
          <span>
            <strong>{totalEvents.toLocaleString()}</strong> events
          </span>
          <span className="sep">&rarr;</span>
          <span>
            <strong>{totalAlerts}</strong> alerts
          </span>
          <span className="sep">&rarr;</span>
          <span>
            <strong>{incidents.length}</strong> incidents
          </span>
        </div>
      </header>

      <main className="workspace">
        {error && (
          <div className="notice-bar notice-error">
            <span>{error}</span>
            <button className="btn btn-sm" onClick={handleRefresh}>
              Retry
            </button>
          </div>
        )}

        {activeTab === "queue" && (
          <IncidentQueueView
            incidents={incidents}
            totalEvents={totalEvents}
            totalAlerts={totalAlerts}
            droppedEvents={droppedEvents}
            selectedId={selectedId}
            filters={filters}
            onFiltersChange={setFilters}
            onSelect={handleSelect}
          />
        )}

        {activeTab === "graph" && <AttackGraphView incident={selectedIncident} />}

        {activeTab === "detail" && (
          <IncidentDetailView incident={selectedIncident} onRefresh={handleRefresh} />
        )}

        {activeTab === "history" && (
          <HistoryFeedbackView incident={selectedIncident} onRefresh={handleRefresh} />
        )}

        {activeTab === "evaluation" && <EvaluationView metrics={metrics} />}
      </main>
    </div>
  );
};

export default App;
