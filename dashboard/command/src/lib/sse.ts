import { API_BASE } from "./api";
import type { LiveEvent } from "./types";
import type { StreamStatus } from "../stores/session";

export interface Frame { id?: string; event: string; data: string }

/** Parses as many complete SSE frames as the buffer holds; returns the frames and the unparsed rest. */
export function parseSse(buffer: string): { frames: Frame[]; rest: string } {
  const frames: Frame[] = [];
  const parts = buffer.replace(/\r\n/g, "\n").split("\n\n");
  const rest = parts.pop() ?? "";
  for (const p of parts) {
    let id: string | undefined, event = "message"; const data: string[] = [];
    for (const line of p.split("\n")) {
      if (line.startsWith(":") || !line) continue;
      const i = line.indexOf(":");
      const k = i < 0 ? line : line.slice(0, i); const v = i < 0 ? "" : line.slice(i + 1).replace(/^ /, "");
      if (k === "id") id = v; else if (k === "event") event = v; else if (k === "data") data.push(v);
    }
    if (data.length || id) frames.push({ id, event, data: data.join("\n") });
  }
  return { frames, rest };
}

export interface StreamOptions {
  token: () => string | null;
  lastSeq: () => number;
  onEvent: (e: LiveEvent) => void;
  onStatus: (s: StreamStatus) => void;
  onAuthLost: () => void;
  fetchImpl?: typeof fetch;
  backoff?: (attempt: number) => number;
}
export const defaultBackoff = (n: number) => Math.min(30000, 1000 * 2 ** Math.min(n, 5)) * (0.75 + Math.random() * 0.5);

/** Authenticated SSE over fetch: the token travels in the Authorization header, reconnects are bounded, and each
 *  reconnect resumes from the last sequence the browser saw. Returns a function that closes the channel. */
export function openStream(o: StreamOptions): () => void {
  const f = o.fetchImpl ?? fetch;
  const backoff = o.backoff ?? defaultBackoff;
  let stop = false; let attempt = 0; let ctl: AbortController | null = null; let timer: ReturnType<typeof setTimeout> | null = null;

  const run = async () => {
    ctl = new AbortController();
    o.onStatus(attempt === 0 ? "connecting" : "reconnecting");
    try {
      const headers: Record<string, string> = { Accept: "text/event-stream" };
      const t = o.token(); if (t) headers.Authorization = `Bearer ${t}`;
      const last = o.lastSeq(); if (last) headers["Last-Event-ID"] = String(last);
      const res = await f(API_BASE + "/api/v2/stream", { headers, signal: ctl.signal });
      if (res.status === 401) { o.onAuthLost(); stop = true; return; }
      if (!res.ok || !res.body) throw new Error("stream refused: " + res.status);
      attempt = 0; o.onStatus("live");
      const reader = res.body.getReader(); const dec = new TextDecoder(); let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const { frames, rest } = parseSse(buf); buf = rest;
        for (const fr of frames) {
          if (fr.event === "sync" || !fr.data) continue;
          try { const e = JSON.parse(fr.data) as LiveEvent; if (e.v === 1) o.onEvent(e); } catch { /* ignore a malformed frame */ }
        }
      }
    } catch (err) {
      if (stop) return;
    }
    if (stop) return;
    attempt += 1; o.onStatus("reconnecting");
    timer = setTimeout(run, backoff(attempt));
  };
  void run();
  return () => { stop = true; ctl?.abort(); if (timer) clearTimeout(timer); o.onStatus("closed"); };
}
