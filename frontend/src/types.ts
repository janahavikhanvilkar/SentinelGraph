export type IncidentStatus = "Open" | "Investigating" | "Contained" | "Closed";

export type ViewTab =
  | "queue"
  | "graph"
  | "detail"
  | "history"
  | "evaluation";

export interface FeatureAttribution {
  feature: string;
  value: string | number;
  baseline: string | number;
  delta: string;
  z_score?: number;
}

export interface AlertItem {
  alert_id: string;
  timestamp: string;
  score: number;
  detector_type: string;
  mitre_tactic: string;
  mitre_technique?: string | null;
  reason_codes: string[];
  explanation: string;
  evidence_refs: string[];
  entities: Record<string, string | null>;
  source: string;
  title: string;
  severity: string;
  rule_id?: string | null;
  feature_attributions: FeatureAttribution[];
}

export interface GraphNode {
  id: string;
  type: "user" | "host" | "ip" | "process" | "resource" | string;
  label: string;
  first_seen: string;
  last_seen: string;
  sources: string[];
  alert_count: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  timestamp: string;
  event_id: string;
  alert_id: string;
  mitre_tactic: string;
  telemetry_source: string;
  score: number;
}

export interface PlaybookAction {
  action_id: string;
  playbook_id: string;
  title: string;
  action_type: string;
  target_entity: string;
  matched_tactics: string[];
  approval_required: boolean;
  status: "pending_approval" | "approved";
  approved_by?: string | null;
  approved_at?: string | null;
  description: string;
  blast_radius: string;
  rollback_prerequisites: string[];
  estimated_disruption: string;
}

export interface SummaryVerification {
  mode: string;
  verified: boolean;
  kept_claim_count: number;
  rejected_claim_count: number;
  rejected_claims: Array<{ sentence: string; reason: string }>;
  valid_event_ids_cited: string[];
  total_valid_event_ids: number;
}

export interface NoteRecord {
  id: number;
  author: string;
  content: string;
  status_transition?: string | null;
  created_at: string;
}

export interface ApprovalRecord {
  id: number;
  action_id: string;
  playbook_id: string;
  target_entity: string;
  approved_by: string;
  rationale: string;
  approved_at: string;
}

export interface FeedbackRecord {
  id: number;
  alert_id?: string | null;
  entity_key?: string | null;
  rule_id?: string | null;
  label: "TP" | "FP";
  analyst: string;
  comment: string;
  weight_delta: number;
  created_at: string;
}

export interface IncidentHistory {
  notes: NoteRecord[];
  approvals: ApprovalRecord[];
  feedback: FeedbackRecord[];
}

export interface Incident {
  incident_id: string;
  title: string;
  risk_score: number;
  status: IncidentStatus;
  first_seen: string;
  last_seen: string;
  tactics: string[];
  tactic_progression_ratio: number;
  sources: string[];
  alert_count: number;
  event_ids: string[];
  primary_entities: Record<string, string | null>;
  risk_breakdown: {
    peak_anomaly: number;
    stage_progression: number;
    asset_criticality: number;
    source_corroboration: number;
    feedback_adjustment: number;
  };
  nodes: GraphNode[];
  edges: GraphEdge[];
  alerts: AlertItem[];
  summary: string;
  summary_verification: SummaryVerification;
  recommended_actions: PlaybookAction[];
  feedback_weight: number;
  history?: IncidentHistory;
}

export interface IncidentListResponse {
  count: number;
  total_events: number;
  total_alerts: number;
  dropped_events: number;
  incidents: Incident[];
}

export interface ReplaySnapshot {
  incident_id: string;
  replay_ts: string;
  first_seen: string;
  last_seen: string;
  available_timestamps: string[];
  nodes: GraphNode[];
  edges: GraphEdge[];
  alerts: AlertItem[];
  tactics_observed: string[];
  alert_count: number;
  edge_count: number;
  node_count: number;
}

export interface ProfileEvalMetrics {
  profile: string;
  seed: number;
  total_raw_events: number;
  normalized_events: number;
  dropped_malformed_events: number;
  attack_events: number;
  benign_events: number;
  alert_count: number;
  incident_count: number;
  compression_ratio: number;
  alert_compression_ratio: number;
  event_tp: number;
  event_fp: number;
  event_fn: number;
  event_tn: number;
  event_precision: number;
  event_recall: number;
  event_f1: number;
  event_fpr: number;
  incident_event_precision: number;
  incident_event_recall: number;
  incident_event_f1: number;
  incident_event_fpr: number;
  campaigns_total: number;
  campaigns_detected: number;
  campaign_recall: number;
  verified_summaries: number;
  rejected_summary_claims: number;
  detector_breakdown: {
    rule_only: number;
    anomaly_only: number;
    drift_only: number;
    multi_layer_corroborated: number;
  };
  campaigns: Array<{
    campaign_id: string;
    name: string;
    total_attack_events: number;
    alert_covered_events: number;
    incident_covered_events: number;
    event_recall: number;
    detected: boolean;
  }>;
}

export interface MetricsResponse {
  pipeline: {
    total_events: number;
    total_alerts: number;
    total_incidents: number;
    dropped_events: number;
    malformed_events: number;
    event_to_alert_ratio: number;
    event_to_incident_ratio: number;
    graph_stats: Record<string, number>;
  };
  compression_ratio: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  campaign_recall: number;
  stealth_delta: Record<string, number>;
  evaluation: {
    generated_at: string;
    standard: ProfileEvalMetrics;
    stealth: ProfileEvalMetrics;
    stealth_delta: Record<string, number>;
  } | null;
}

export const TACTIC_ORDER = [
  "Initial Access",
  "Execution",
  "Privilege Escalation",
  "Lateral Movement",
  "Exfiltration",
] as const;
