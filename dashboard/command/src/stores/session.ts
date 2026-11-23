import { create } from "zustand";
import type { LiveEvent } from "../lib/types";

const KEY = "ghostcommand.token";
// sessionStorage (not localStorage): the token dies with the tab, and is never placed in a URL.
const read = (): string | null => { try { return sessionStorage.getItem(KEY); } catch { return null; } };
const write = (t: string | null) => { try { t ? sessionStorage.setItem(KEY, t) : sessionStorage.removeItem(KEY); } catch { /* storage unavailable: session lives in memory only */ } };

interface SessionState { token: string | null; setToken: (t: string | null) => void }
export const useSession = create<SessionState>((set) => ({
  token: read(),
  setToken: (t) => { write(t); set({ token: t }); },
}));

export type StreamStatus = "connecting" | "live" | "reconnecting" | "closed";
interface LiveState {
  status: StreamStatus; lastSeq: number; events: LiveEvent[];
  setStatus: (s: StreamStatus) => void; push: (e: LiveEvent) => void; reset: () => void;
}
export const LIVE_LIMIT = 100;
// Ephemeral UI state only; server state stays in the query cache.
export const useLive = create<LiveState>((set) => ({
  status: "closed", lastSeq: 0, events: [],
  setStatus: (status) => set({ status }),
  push: (e) => set((s) => ({ lastSeq: Math.max(s.lastSeq, e.seq), events: [e, ...s.events].slice(0, LIVE_LIMIT) })),
  reset: () => set({ status: "closed", lastSeq: 0, events: [] }),
}));
