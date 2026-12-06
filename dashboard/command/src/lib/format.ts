export const num = (n: number | undefined | null) => (n == null ? "–" : n.toLocaleString("en-IN"));
export function ago(t: number | string | null | undefined, now = Date.now()): string {
  if (t == null || t === "") return "–";
  const ms = typeof t === "number" ? (t < 1e12 ? t * 1000 : t) : Date.parse(t);
  if (Number.isNaN(ms)) return "–";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : `${Math.floor(s / 86400)}d ago`;
}
export const sevClass = (s: string) => (s === "critical" ? "sev-critical" : s === "high" ? "sev-high" : "sev-alert");
export const sevFromScore = (n: number) => (n >= 90 ? "critical" : n >= 70 ? "high" : "alert");

/** The kernel names a process after the file it was executed from. runc and systemd start helpers through a file descriptor
 *  (/proc/self/fd/9), so their name is a number such as "9": say so instead of showing a bare number. */
export const commLabel = (comm: string): string => (/^\d+$/.test(comm) ? `${comm} (started from a file descriptor)` : comm);
