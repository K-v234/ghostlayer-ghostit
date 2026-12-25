import { sevFromScore } from "./format";
import type { Alert, Incident } from "./types";

export const RANK: Record<string, number> = { critical: 0, high: 1, alert: 2, medium: 2 };
/** Minutes without a check-in after which an endpoint is shown as quiet instead of reporting. Default 10; set VITE_ENDPOINT_FRESH_MINUTES at build time to change it (1 to 1440). */
export const freshMinutes = (raw: unknown = (import.meta as { env?: Record<string, unknown> }).env?.VITE_ENDPOINT_FRESH_MINUTES): number => {
  const n = Number(raw);
  return Number.isFinite(n) && n >= 1 && n <= 1440 ? Math.round(n) : 10;
};
export const FRESH_MINUTES = freshMinutes();
export const FRESH_S = FRESH_MINUTES * 60;

/** Alerts per bucket across the span of the stored alerts we were given. Only counts what the API returned; nothing is extrapolated. */
export function bucketAlerts(alerts: Pick<Alert, "received_at" | "score">[], buckets = 24) {
  if (!alerts.length) return { counts: [] as number[], crit: [] as number[], from: 0, to: 0 };
  const ts = alerts.map((a) => a.received_at);
  const from = Math.min(...ts), to = Math.max(...ts), span = Math.max(1, to - from);
  const counts = new Array(buckets).fill(0), crit = new Array(buckets).fill(0);
  for (const a of alerts) {
    const i = Math.min(buckets - 1, Math.floor(((a.received_at - from) / span) * buckets));
    counts[i]++; if (sevFromScore(a.score) === "critical") crit[i]++;
  }
  return { counts, crit, from, to };
}

export function severityMix(incidents: Pick<Incident, "severity" | "closed">[]) {
  const mix = { critical: 0, high: 0, alert: 0 };
  for (const i of incidents) { if (i.closed) continue; const k = i.severity === "critical" ? "critical" : i.severity === "high" ? "high" : "alert"; mix[k]++; }
  return mix;
}

export const endpointsReporting = (eps: { status: string; last_seen: string }[], now = Date.now()) =>
  eps.filter((e) => e.status === "active" && now - Date.parse(e.last_seen) < FRESH_S * 1000).length;

