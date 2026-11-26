export type RoundTone = "ok" | "bad" | "warn" | "neutral";

/** A round that failed with no update at all is idle (nobody trained), not a failure. A failure with updates keeps the red label. */
export function roundState(r: { state: string; updates?: number }): { label: string; tone: RoundTone } {
  if (r.state === "failed" && r.updates === 0) return { label: "skipped", tone: "neutral" };
  return { label: r.state, tone: r.state === "closed" ? "ok" : r.state === "failed" ? "bad" : "warn" };
}
