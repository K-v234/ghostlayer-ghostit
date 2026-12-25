/** Fixed API answers for the visual tests. The clock is frozen at NOW, so every "5m ago" is the same on every run. */
export const NOW = Date.parse("2026-12-24T18:00:00Z");
const iso = (ageS: number) => new Date(NOW - ageS * 1000).toISOString().replace(".000Z", "Z");
const epoch = (ageS: number) => Math.floor(NOW / 1000) - ageS;

const TACTICS = [["Credential Access", "T1110", "Brute Force"], ["Execution", "T1059", "Command and Scripting Interpreter"], ["Persistence", "T1053", "Scheduled Task"],
  ["Discovery", "T1082", "System Information Discovery"], ["Defense Evasion", "T1036", "Masquerading"], ["Command and Control", "T1071", "Web Protocols"]];
const incidents = Array.from({ length: 9 }, (_, i) => ({
  incident_id: `inc-${1040 - i}`, created_at: iso(3600 + i * 600), updated_at: iso(300 + i * 140), host: ["vm-test", "win-test-01", "orionx"][i % 3],
  severity: ["critical", "high", "high", "alert", "alert", "alert"][i % 6], confidence: [0.62, 0.67, 0.72, 0.77, 0.82, 0.87][i % 6],
  tactic_id: `TA00${i % 6 + 1}`, tactic_name: TACTICS[i % 6][0], technique_id: TACTICS[i % 6][1], technique_name: TACTICS[i % 6][2],
  alert_count: 3 + i * 2, sources: ["agent"], closed: i > 6,
  summary: ["Repeated failed SSH logins from one address, then a successful login", "PowerShell started by an Office process and connected out", "A new scheduled task runs a script from a temp folder",
    "Several system information commands in a short burst", "A binary renamed to look like a system tool", "Regular small outbound connections to one new address"][i % 6],
}));
const alerts = Array.from({ length: 60 }, (_, i) => ({
  id: 9000 + i, type: "process_exec", comm: ["sshd", "powershell.exe", "python3", "curl", "cmd.exe"][i % 5], score: [95, 82, 64, 91, 70, 58][i % 6],
  reasons: "Unusual parent process and outbound connection", received_at: epoch(60 + i * 95 + (i % 7) * 31), host: "vm-test",
}));
const ep = (id: string, host: string, platform: string, ver: string, age: number) => ({ tenant_id: "customer-test-001", endpoint_id: id, hostname: host, platform, agent_version: ver, status: "active", first_seen: iso(86400 * 20), last_seen: iso(age) });
const endpoints = [ep("vm-test", "keerthivahanan-VMware", "linux", "1.4.2", 9), ep("win-test-01", "ORIONX", "windows", "1.2.0", 31), ep("lab-old-02", "LAB-OLD-02", "windows", "1.1.0", 5400)];

const stage = (name: string, ok?: boolean) => ({ name, ok });
const recovery = (id: string, resource: string, state: string, extra: object = {}) => ({
  recovery_id: id, tenant_id: "customer-test-001", resource, capsule_id: "restart-collector", capsule_version: "3", state, attempt: 1, simulated: true, approved_by: null,
  reason: "service stopped reporting for 3 minutes", started_at: iso(1900), finished_at: iso(1860), time_to_recovery_s: 41.2,
  stages: [stage("detect", true), stage("plan", true), stage("approve", true), stage("act", true), stage("verify", true)], fingerprint: {}, ...extra,
});
const healing = {
  recoveries: [recovery("r-31", "vm-test/collector", "committed"), recovery("r-30", "win-test-01/sidecar", "rolled_back", { stages: [stage("detect", true), stage("plan", true), stage("act", false), stage("rollback", true)], time_to_recovery_s: null }),
    recovery("r-29", "vm-test/gateway", "aborted", { stages: [stage("detect", true), stage("plan", false)], time_to_recovery_s: null })],
  awaiting_approval: [recovery("r-32", "win-test-01/collector", "awaiting_approval", { stages: [stage("detect", true), stage("plan", true)], time_to_recovery_s: null, started_at: iso(240) })],
  breakers: [{ capsule_id: "restart-collector", state: "closed", failures: 0, opened_at: null }, { capsule_id: "isolate-network", state: "open", failures: 3, opened_at: iso(7200) }],
  capsules: [{ capsule_id: "restart-collector", version: "3", signer: "release-2026", published_at: iso(86400 * 3), revoked: false },
    { capsule_id: "isolate-network", version: "2", signer: "release-2026", published_at: iso(86400 * 9), revoked: false }, { capsule_id: "old-probe", version: "1", signer: "release-2025", published_at: iso(86400 * 90), revoked: true }],
};
const method = (key: string, name: string, a: number, b: number, f1: number, f2: number, runs: number, ms: number) => ({ key, name, auroc_vs_benign_controls: a, auroc_vs_ordinary: b, fpr_benign_controls: f1, fpr_ordinary: f2, runs_detected: runs, ms_per_bucket: ms });
const neuromorphic = {
  available: true, runtime: { wired: false, raises_alerts: false, note: "Not connected to the live pipeline: it evaluates recorded runs only and raises no alerts." },
  source: "Evaluation of 24 labelled runs, recorded 2026-12-10.", model: { version: "reservoir-0.4", sha256: "9f2c71ab03de5518c0a4", reservoir_neurons: 512, input_features: 18, promoted: false },
  runs: { adversarial: 12, benign_controls: 12 },
  methods: [method("res", "Spiking reservoir", 0.742, 0.811, 0.21, 0.14, 7, 0.9), method("iso", "Isolation forest", 0.903, 0.947, 0.06, 0.04, 11, 0.2), method("rule", "Fixed rules", 0.861, 0.902, 0.1, 0.05, 9, 0.05)],
  cost: { ms_per_bucket: 0.9, peak_rss_mb: 142, firing_rate: 0.07 },
  decision: { promote: false, rule: "Promote only if AUROC vs benign controls is at least 0.90 and false positives stay under 0.05.", reasons: ["AUROC vs benign controls is 0.742, below 0.90.", "False positive rate 0.21 is above 0.05."] },
  caveats: ["Only 24 runs: confidence intervals are wide.", "Adversarial runs were produced by the same team that tuned the model."],
  other_models: { source: "Same runs, scored by the production models.", rows: [{ name: "Isolation forest", auroc_vs_benign_controls: 0.903, auroc_vs_ordinary: 0.947, runs_detected: 11 }], note: "Higher is better; 0.5 is chance." },
  what_detects: { source: "Which signals actually fired on these runs.", items: ["Parent-child process rules caught 9 of 12.", "Outbound beacon timing caught 6 of 12."] },
};
const fl = {
  clients: [{ client_id: "client-a", tenant_id: "customer-test-001", status: "active", registered_at: iso(86400 * 30) }, { client_id: "client-b", tenant_id: "customer-test-002", status: "revoked", registered_at: iso(86400 * 40) }],
  models: [{ model_version: 3, sha: "a1b2c3d4e5f6", reference_version: "ref-2", signer: "release-2026", round_id: 4, created_at: iso(86400 * 2) }, { model_version: 2, sha: "0f9e8d7c6b5a", reference_version: "ref-1", signer: "release-2026", round_id: 3, created_at: iso(86400 * 9) },
    { model_version: 1, sha: "5566aabbccdd", reference_version: "ref-1", signer: "release-2026", round_id: null, created_at: iso(86400 * 30) }],
  rounds: [{ round_id: 4, state: "closed", reason: "", base_version: 2, opened_at: iso(86400 * 2 + 3600), closed_at: iso(86400 * 2), min_clients: "2", updates: 3, new_version: "3", privacy: "dp", },
    { round_id: 5, state: "open", reason: "", base_version: 3, opened_at: iso(7200), closed_at: null, min_clients: "2", updates: 1, new_version: null, privacy: "dp" },
    { round_id: 3, state: "failed", reason: "only 1 update arrived, at least 2 are needed", base_version: 1, opened_at: iso(86400 * 9 + 3600), closed_at: iso(86400 * 9), min_clients: "2", updates: 1, new_version: null, privacy: "dp" }],
  attestations: [{ round_id: 4, client_id: "client-a", n_samples: 1800, trust: 0.93, received_at: iso(86400 * 2 + 600), sig: "9a8b7c6d5e4f" }],
  privacy: [{ round_id: 4, mode: "dp", epsilon: 0.5, delta: 1e-5, cohort: 3, cumulative_epsilon: 1.5 }, { round_id: 3, mode: "dp", epsilon: 0.5, delta: 1e-5, cohort: 1, cumulative_epsilon: 1.0 }],
  refusals: [{ at: iso(86400 * 9), event: "update_refused", round_id: 3, client_id: "client-b", why: "client revoked" }],
};
const deception = {
  registry_readable: true, hits_error: null, note: null,
  components: [{ name: "Canary files", live: true, note: "12 decoy files watched with inotify" }, { name: "Honeypot listener", live: true, note: "ports 2222 and 8081, egress filtered" }, { name: "Decoy credentials", live: false, note: "disabled until the vault is configured" }],
  assets: [{ asset_id: "a1", kind: "file", description: "passwords_backup.xlsx", target: "/srv/share/finance", state: "armed", created_at: iso(86400 * 12), hit_count: 2, last_hit: iso(3600) },
    { asset_id: "a2", kind: "service", description: "Fake SSH on 2222", target: "vm-test:2222", state: "armed", created_at: iso(86400 * 20), hit_count: 0, last_hit: null }],
  interactions: [{ event_id: 501233, at: "2026-12-24 17:01:12", asset: "passwords_backup.xlsx", source: "10.0.4.17", comm: "python3", method: "read" }, { event_id: 501101, at: "2026-12-24 16:40:55", asset: "passwords_backup.xlsx", source: "10.0.4.17", comm: "python3", method: "open" }],
};
const prov = {
  available: true, root: { key_id: "root-2026-a", status: "active", algorithms: ["ed25519", "ml-dsa-65"] },
  policy: { version: 7, allowed_algs: ["ed25519", "ml-dsa-65"], require_hybrid: true, signed_by: "root-2026-a", signature_alg: "hybrid", signature_parts: { ed25519: true, ml_dsa_65: true }, digest: "ab12cd34", signers: [{ key_id: "release-2026", status: "active", algorithms: ["ed25519", "ml-dsa-65"] }] },
  models: [{ name: "isolation_forest.onnx", size: 2411520, sha256: "9f2c71ab03de", modified: "2026-12-10T08:00:00Z", signatures: { ed25519: true, hybrid: true, trust: true } }, { name: "gnn_small.onnx", size: 801792, sha256: "77aa12ef90bc", modified: "2026-11-30T08:00:00Z", signatures: { ed25519: true, hybrid: false, trust: true } }],
  command: { signers: [{ signer: "ops-keerthi", algorithms: ["ed25519", "ml-dsa-65"], not_before: "2026-12-01", not_after: "2027-06-01", revoked: false, state: "valid" }], trust_file_signed: true, anchor: { present: true, algorithms: ["ed25519"] } },
  fl_models: [{ version: 3, signer: "release-2026", signature_chars: 6600, hybrid_by_length: true, params: "18,432", round_id: 4, created_at: "2026-12-22T10:00:00Z" }],
  transport: { source: "Seen on the live gateway, 23 Dec 2026", items: ["TLS 1.3 with X25519MLKEM768 key exchange", "Classical-only clients still connect"] }, notes: ["The prototype post-quantum crate is not used by any service."],
};
const compliance = {
  consents: [{ customer_id: "customer-test-001", entity: "endpoint-telemetry", purpose: "threat detection", granted_at: "2026-11-01T09:00:00Z", expires_at: null, revoked_at: null, state: "active" }, { customer_id: "customer-test-001", entity: "model-training", purpose: "federated learning", granted_at: "2026-11-01T09:00:00Z", expires_at: null, revoked_at: "2026-12-01T09:00:00Z", state: "revoked" }],
  breaches: [{ breach_id: "b-7", incident_id: "inc-1040", customer_id: "customer-test-001", dpo_email: "dpo@example.test", severity: "high", summary: "Confirmed credential theft on one workstation", detected_at: iso(86400), notification_due: iso(-71 * 3600), notified_at: null, status: "due_soon", seconds_left: 71 * 3600 }],
  breach_counts: { due_soon: 1, notified: 2 }, known_gaps: ["Backups are not covered by erasure; they expire on the normal schedule."],
  erasures: [{ erasure_id: "e-12", customer_id: "customer-test-001", requested_at: iso(86400 * 5), completed_at: iso(86400 * 5 - 900), rows_deleted: 18420, status: "complete", detail: { postgres: { status: "done", rows: 120 }, clickhouse: { status: "done", rows: 18300 }, not_covered: ["Backups"] } }],
};
const proposals = [
  { proposal_id: "p-9", endpoint_id: "win-test-01", incident_id: "inc-1041", source: "gcrf", severity: "critical", reason: "Credential theft followed by outbound beaconing", status: "pending", requested_by: "gcrf-auto", created_at: iso(420), expires_at: iso(-3180), decided_by: null, decided_at: null, decision_note: "",
    case: { outcome_id: "o-9", outcome: "pending", why: "Two critical alerts in 6 minutes on this machine, then a connection to a first-seen address.", verdict: null, verdict_by: null, verdict_note: "", history: { note: "2 earlier cases for this technique: 2 real attacks." } } },
  { proposal_id: "p-8", endpoint_id: "vm-test", incident_id: "inc-1030", source: "operator", severity: "high", reason: "Suspicious cron persistence", status: "simulated", requested_by: "test-requester", created_at: iso(86400), expires_at: iso(86400 - 3600), decided_by: "keerthitenant01", decided_at: iso(86000), decision_note: "", case: { outcome_id: "o-8", outcome: "simulated", why: "GCRF (simulation) would isolate the endpoint on this approval.", verdict: null, verdict_by: null, verdict_note: "", history: null } },
  { proposal_id: "p-7", endpoint_id: "orionx", incident_id: null, source: "gcrf", severity: "high", reason: "Noisy but benign scan", status: "denied", requested_by: "gcrf-auto", created_at: iso(86400 * 3), expires_at: iso(86400 * 3 - 3600), decided_by: "keerthi", decided_at: iso(86400 * 3 - 300), decision_note: "known admin scan", case: { outcome_id: "o-7", outcome: "denied", why: "Denied by keerthi: known admin scan.", verdict: "false_positive", verdict_by: "keerthi", verdict_note: "", history: null } },
];
const customers = { total_customers: 3, customers: [{ customer_id: "customer-test-001", name: "Lab tenant", alert_count_24h: 412, critical_alerts: 3 }, { customer_id: "customer-test-002", name: "Second lab tenant", alert_count_24h: 38, critical_alerts: 0 }, { customer_id: "msp-demo", name: "Demo MSP", alert_count_24h: 0, critical_alerts: 0 }] };

export type Role = "tenant" | "operator";
export function answer(path: string, role: Role): unknown {
  if (path.startsWith("/api/v2/me")) return role === "operator" ? { username: "ops.keerthi", tenant: null, role: "operator" } : { username: "keerthi.t", tenant: "customer-test-001", role: "tenant" };
  if (path.startsWith("/api/stats")) return { pipeline: { total: 1843022, alerts: 412, unique_pids: 3321, unique_procs: 288, last_seen: epoch(4) }, open_incidents: 7, critical_incidents: 1, active_sessions: 2 };
  if (path.startsWith("/api/incidents")) return { total: incidents.length, incidents };
  if (path.startsWith("/api/v2/alerts")) return { items: alerts, next_cursor: null };
  if (path.startsWith("/api/v2/endpoints")) return { total: endpoints.length, endpoints };
  if (path.startsWith("/api/v2/deception")) return deception;
  if (path.startsWith("/api/v2/healing")) return healing;
  if (path.startsWith("/api/v2/neuromorphic")) return neuromorphic;
  if (path.startsWith("/api/v2/fl")) return fl;
  if (path.startsWith("/api/v2/provenance")) return prov;
  if (path.startsWith("/api/v2/compliance")) return compliance;
  if (path.startsWith("/api/isolation/proposals")) return { total: proposals.length, proposals };
  if (path.startsWith("/api/msp/customers")) return customers;
  if (path.startsWith("/api/compliance/erasure/pending")) return { total: 1, pending: [{ approval_id: "ap-3", customer_id: "customer-test-002", requested_by: "ops.alice", requested_at: iso(5400), expires_at: iso(-80000) }] };
  return {};
}
