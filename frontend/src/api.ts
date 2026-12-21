import {
  Incident,
  IncidentListResponse,
  IncidentStatus,
  MetricsResponse,
  ReplaySnapshot,
} from "./types";

const BASE = "/api/v1";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!resp.ok) {
    const body = await resp.text();
    throw new Error(`${resp.status} ${resp.statusText}: ${body}`);
  }
  return resp.json() as Promise<T>;
}

export async function fetchIncidents(filters: {
  minRisk?: number;
  status?: string;
  tactic?: string;
}): Promise<IncidentListResponse> {
  const params = new URLSearchParams();
  if (filters.minRisk !== undefined && filters.minRisk > 0) {
    params.set("min_risk", String(filters.minRisk));
  }
  if (filters.status) {
    params.set("status", filters.status);
  }
  if (filters.tactic) {
    params.set("tactic", filters.tactic);
  }
  const qs = params.toString();
  return requestJson<IncidentListResponse>(`${BASE}/incidents${qs ? `?${qs}` : ""}`);
}

export async function fetchIncident(id: string): Promise<Incident> {
  return requestJson<Incident>(`${BASE}/incidents/${encodeURIComponent(id)}`);
}

export async function fetchReplay(id: string, ts: string): Promise<ReplaySnapshot> {
  const qs = new URLSearchParams({ ts });
  return requestJson<ReplaySnapshot>(
    `${BASE}/incidents/${encodeURIComponent(id)}/replay?${qs.toString()}`
  );
}

export async function postNote(
  id: string,
  payload: { author: string; content: string; status?: IncidentStatus }
): Promise<{ status: IncidentStatus }> {
  return requestJson(`${BASE}/incidents/${encodeURIComponent(id)}/notes`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function approvePlaybookAction(
  incidentId: string,
  actionId: string,
  payload: { approved_by: string; rationale: string }
): Promise<{ action: unknown }> {
  return requestJson(
    `${BASE}/incidents/${encodeURIComponent(incidentId)}/actions/${encodeURIComponent(
      actionId
    )}/approve`,
    {
      method: "POST",
      body: JSON.stringify(payload),
    }
  );
}

export async function submitFeedback(payload: {
  label: "TP" | "FP";
  analyst: string;
  incident_id?: string;
  alert_id?: string;
  entity_key?: string;
  rule_id?: string;
  comment?: string;
}): Promise<{
  updated_incident: Incident | null;
  local_weights: Record<string, number>;
}> {
  return requestJson(`${BASE}/feedback`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function fetchMetrics(): Promise<MetricsResponse> {
  return requestJson<MetricsResponse>(`${BASE}/metrics`);
}

export function createStreamSocket(
  onMessage: (msg: { type: string; incident_id?: string; risk_score?: number; status?: string }) => void
): WebSocket | null {
  try {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${protocol}//${window.location.host}/api/v1/stream`);
    ws.onmessage = (event) => {
      try {
        const parsed = JSON.parse(event.data);
        onMessage(parsed);
      } catch {
        // ignore malformed frames
      }
    };
    return ws;
  } catch {
    return null;
  }
}
