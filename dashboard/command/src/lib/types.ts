export type Severity = "critical" | "high" | "alert";

export interface Me { username: string; tenant: string; role: "operator" | "tenant" }
export interface Alert {
  id: number; type: string; comm: string; score: number; reasons?: string[]; file?: string; received_at: number;
  host?: string; agent?: string; customer_id?: string; pid?: number;
}
export interface AlertPage { items: Alert[]; next_cursor: number | null }
export interface Stats {
  pipeline: { total?: number; alerts?: number; unique_pids?: number; unique_procs?: number; last_seen?: string | null };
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
export interface Inventory { total: number; endpoints: { tenant_id: string; endpoint_id: string; hostname: string; platform: string; agent_version: string; status: string; first_seen: string; last_seen: string }[] }
