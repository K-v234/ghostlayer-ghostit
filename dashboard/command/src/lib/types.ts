export type Severity = "critical" | "high" | "alert";

export interface Me { username: string; tenant: string; role: "operator" | "tenant" }
export interface Alert {
  id: number; type: string; comm: string; score: number; reasons?: string[]; file?: string; received_at: number;
  host?: string; agent?: string; customer_id?: string; pid?: number;
}
export interface AlertPage { items: Alert[]; next_cursor: number | null }
export interface Stats {
  pipeline: { total?: number; alerts?: number; unique_pids?: number; unique_procs?: number; last_seen?: string | null };
  pipeline_restricted?: boolean;
  open_incidents: number; critical_incidents: number; active_sessions: number;
}
export interface Incident {
  incident_id: string; created_at: string; updated_at: string; host: string; severity: string; confidence: number;
  tactic_id?: string; tactic_name?: string; technique_id?: string; technique_name?: string; alert_count: number; sources: string[];
  summary: string; closed: boolean;
}
export interface Endpoint { comm: string; pid: number; event_count: number; alerts: number; max_score: number; last_seen: number | string; host: string }
export interface Chain {
  chain_id: string; started_at: number; duration_s: number; event_count: number; current_stage: string; severity: string;
  escalating: boolean; stages: string[]; tactics: string[]; techniques: string[];
}
export interface LiveEvent {
  v: number; seq: number; type: string; tenant: string; severity: Severity; ref: { alert_id: number; comm: string };
  title: string; score: number; ts: number; count: number;
}
export interface FlOverview {
  clients: { client_id: string; tenant_id: string; status: string; registered_at: string }[];
  models: { model_version: number; sha: string; reference_version: string; signer: string; round_id: number | null; created_at: string }[];
  rounds: { round_id: number; state: string; reason: string; base_version: number; opened_at: string; closed_at: string | null; min_clients: string; updates: number; new_version: string | null; privacy: string | null }[];
  attestations: { round_id: number; client_id: string; n_samples: number; trust: number | null; received_at: string; sig: string }[];
  privacy: { round_id: number; mode: string; epsilon: number; delta: number; cohort: number; cumulative_epsilon: number }[];
  refusals: { at: string; event: string; round_id: number | null; client_id: string | null; why: string | null }[];
}
export interface Recovery {
  recovery_id: string; tenant_id: string; resource: string; capsule_id: string | null; capsule_version: string | null; state: string; attempt: number;
  simulated: boolean; approved_by: string | null; reason: string; started_at: string; finished_at: string | null; time_to_recovery_s: number | null;
  stages: { name: string; ok?: boolean; detail?: unknown }[]; fingerprint: Record<string, unknown>;
}
export interface HealingOverview {
  recoveries: Recovery[]; awaiting_approval: Recovery[];
  breakers: { capsule_id: string; state: string; failures: number; opened_at: string | null }[];
  capsules: { capsule_id: string; version: string; signer: string; published_at: string; revoked: boolean }[];
}
export interface InventoryEndpoint { tenant_id: string; endpoint_id: string; hostname: string; platform: string; agent_version: string; status: string; first_seen: string; last_seen: string }
export interface Inventory { total: number; endpoints: InventoryEndpoint[] }
export interface GNode { id: string; kind: "process" | "network" | "file"; label: string; pid?: number; events: number; observed_events?: boolean; max_score?: number; focus?: boolean;
  first?: number | null; last?: number | null; more?: number; evidence?: { id: number; type: string; score: number; reason: string }[] }
export interface GEdge { id: string; source: string; target: string; kind: "spawn" | "connect" | "file"; observed: boolean; count: number; evidence_event_id: number }
export interface Graph { focus: { event_id: number; pid: number; comm: string; type: string; score: number; received_at: number; reason: string }; window_s: number;
  nodes: GNode[]; edges: GEdge[]; truncated_nodes: number; note: string }
export interface SourceEvent { id: number; received_at: number; pid: number; ppid: number; comm: string; type: string; kind: string; score: number; alert: boolean; reasons: string;
  file: string; daddr: string; dport: number; host: string; machine_id: string; customer_id: string; args: string }
export interface IncidentAlerts { total: number; alerts: { alert_id: string; source: string; severity: string; ts: string; pid: number; host: string; comm: string; reason: string; event_type: string; event_id: number | null }[] }

export interface TimelineEvent { id: number; received_at: number; pid: number; ppid: number; comm: string; type: string; kind: string; score: number; alert: boolean; reason: string; file: string; peer: string }
export interface Timeline { focus_id: number; window_s: number; truncated: boolean; events: TimelineEvent[] }

export interface Profile {
  has_telemetry: boolean; span_s: number; bucket_s?: number; last_event_at?: number; activity?: number[];
  processes?: { comm: string; events: number; pids: number }[]; peers?: { addr: string; port: number; events: number }[]; types?: { type: string; events: number }[];
  alerts?: { tagged: number; tagged_top_score: number; untagged: number; untagged_top_score: number };
  new_processes?: { comm: string; events: number }[]; drift_compared_s?: number; drift_known?: boolean;
}
export interface EndpointProfile { endpoint: InventoryEndpoint; profile: Profile }

export interface Consent { customer_id: string; entity: string; purpose: string; granted_at: string; expires_at: string | null; revoked_at: string | null; state: "active" | "revoked" | "expired" | "denied" }
export interface Breach { breach_id: string; incident_id: string; customer_id: string; dpo_email: string; severity: string; summary: string; detected_at: string; notification_due: string; notified_at: string | null; status: "notified" | "overdue" | "due_soon" | "pending"; seconds_left: number }
export interface StoreResult { status: string; rows?: number; alerts?: number; incidents?: number; consents?: number; reason?: string }
export interface ErasureDetail { postgres?: StoreResult; clickhouse?: StoreResult; legacy_events?: StoreResult; not_covered?: string[] }
export interface ErasureRec { erasure_id: string; customer_id: string; requested_at: string; completed_at: string | null; rows_deleted: number; status: string; detail?: ErasureDetail }
export interface ComplianceOverview { consents: Consent[]; breaches: Breach[]; breach_counts: Record<string, number>; erasures: ErasureRec[]; known_gaps: string[] }

export interface ProvenanceOverview {
  available: boolean; note?: string;
  root: { key_id: string; status: string; algorithms: string[] } | null;
  policy: { version: number; allowed_algs: string[]; require_hybrid: boolean; signed_by: string; signature_alg: string;
    signature_parts: { ed25519: boolean; ml_dsa_65: boolean }; digest: string;
    signers: { key_id: string; status: string; algorithms: string[] }[] } | null;
  models: { name: string; size: number; sha256: string; modified: string; signatures: { ed25519: boolean; hybrid: boolean; trust: boolean } }[] | null;
  command: { signers: { signer: string; algorithms: string[]; not_before: string | null; not_after: string | null; revoked: boolean; state: string }[];
    trust_file_signed: boolean; anchor: { present: boolean; algorithms: string[] } } | null;
  fl_models?: { version: number; signer: string; signature_chars: number; hybrid_by_length: boolean; params: string; round_id: number | null; created_at: string }[] | null;
  transport: { source: string; items: string[] };
  notes: string[];
}

export interface IncidentStory {
  incident_id: string; headline: string; severity: string; host: string; closed: boolean;
  narrative: string[]; gaps: string[];
  timeline: { at: string; what: string }[];
  response: { outcome: string; decision: string | null; decided_by: string | null; verdict: string | null; verdict_by: string | null; witnesses: string[] } | null;
  incident_verdict?: { verdict: string; verdict_by: string; verdict_at: string | null; verdict_note: string } | null;
}

export interface IsolationCase { outcome_id: string; outcome: string; why: string; verdict: string | null; verdict_by: string | null; verdict_note: string; history: { note?: string; advice?: string } | null }
export interface IsolationProposal {
  proposal_id: string; endpoint_id: string; incident_id: string | null; source: string; severity: string; reason: string; status: string; requested_by: string;
  created_at: string; expires_at: string; decided_by: string | null; decided_at: string | null; decision_note: string; case: IsolationCase | null;
}
