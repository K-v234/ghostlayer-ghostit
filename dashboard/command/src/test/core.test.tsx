import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, cleanup, waitFor, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach } from "vitest";
import { parseSse, openStream } from "../lib/sse";
import { api } from "../lib/api";
import { LIVE_LIMIT, useLive, useSession } from "../stores/session";
import { VirtualTable } from "../components/VirtualTable";
import { Collective } from "../features/collective/Collective";
import { Login } from "../features/auth/Login";
import { ago } from "../lib/format";
import type { LiveEvent } from "../lib/types";

afterEach(cleanup);

const ev = (seq: number): LiveEvent => ({ v: 1, seq, type: "alert", tenant: "t", severity: "high", ref: { alert_id: seq, comm: "c" }, title: "x", score: 80, ts: 1, count: 1 });
const stream = (chunks: string[], hold = false) => {
  const enc = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(c) { chunks.forEach((x) => c.enqueue(enc.encode(x))); if (!hold) c.close(); },
  });
};
const frame = (e: LiveEvent) => `id: ${e.seq}\nevent: high\ndata: ${JSON.stringify(e)}\n\n`;

describe("sse parser", () => {
  it("parses frames across chunk boundaries and ignores comments", () => {
    const a = parseSse(": heartbeat 1\n\nid: 5\nevent: high\ndata: {\"a\":1}\n\nid: 6\nevent: hi");
    expect(a.frames).toEqual([{ id: "5", event: "high", data: "{\"a\":1}" }]);
    expect(a.rest).toBe("id: 6\nevent: hi");
    const b = parseSse(a.rest + "gh\ndata: {}\n\n");
    expect(b.frames[0]).toEqual({ id: "6", event: "high", data: "{}" });
  });
});

describe("live channel", () => {
  it("authenticates by header only, never in the URL, and delivers events", async () => {
    const got: number[] = []; const calls: [string, RequestInit][] = [];
    const f = vi.fn(async (url: string, init: RequestInit) => { calls.push([url, init]); return new Response(stream([": hb\n\n", frame(ev(7)).slice(0, 20), frame(ev(7)).slice(20), "id: 8\nevent: high\ndata: not json\n\n"], true), { status: 200 }); });
    const close = openStream({ token: () => "secret", lastSeq: () => 0, onEvent: (e) => got.push(e.seq), onStatus: () => {}, onAuthLost: () => {}, fetchImpl: f as unknown as typeof fetch });
    await waitFor(() => expect(got).toEqual([7]));
    close();
    expect(calls[0][0]).not.toContain("secret"); expect(calls[0][0]).not.toContain("token");
    expect((calls[0][1].headers as Record<string, string>).Authorization).toBe("Bearer secret");
  });

  it("reconnects with backoff and resumes from the last sequence it saw", async () => {
    let last = 0; const heads: Record<string, string>[] = []; let n = 0;
    const f = vi.fn(async (_u: string, init: RequestInit) => { heads.push(init.headers as Record<string, string>); n += 1; return new Response(stream(n === 1 ? [frame(ev(41))] : [frame(ev(42))], n > 1), { status: 200 }); });
    const status: string[] = [];
    const close = openStream({ token: () => "t", lastSeq: () => last, onEvent: (e) => { last = e.seq; }, onStatus: (s) => status.push(s), onAuthLost: () => {}, fetchImpl: f as unknown as typeof fetch, backoff: () => 5 });
    await waitFor(() => expect(heads.length).toBe(2));
    expect(heads[0]["Last-Event-ID"]).toBeUndefined();
    expect(heads[1]["Last-Event-ID"]).toBe("41");
    expect(status).toContain("reconnecting");
    close();
  });

  it("stops and reports when the server rejects the session", async () => {
    const lost = vi.fn(); const f = vi.fn(async () => new Response("", { status: 401 }));
    openStream({ token: () => "bad", lastSeq: () => 0, onEvent: () => {}, onStatus: () => {}, onAuthLost: lost, fetchImpl: f as unknown as typeof fetch, backoff: () => 1 });
    await waitFor(() => expect(lost).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 30));
    expect(f).toHaveBeenCalledTimes(1);
  });
});

describe("stores and api client", () => {
  beforeEach(() => { useLive.getState().reset(); useSession.getState().setToken(null); vi.restoreAllMocks(); });
  it("bounds the live feed and keeps the cursor monotonic", () => {
    for (let i = 1; i <= LIVE_LIMIT + 20; i++) useLive.getState().push(ev(i));
    useLive.getState().push(ev(3));
    expect(useLive.getState().events.length).toBe(LIVE_LIMIT);
    expect(useLive.getState().lastSeq).toBe(LIVE_LIMIT + 20);
  });
  it("sends the bearer token and drops the session on 401", async () => {
    useSession.getState().setToken("tok");
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 401 }));
    await expect(api("/api/stats")).rejects.toThrow("Session expired");
    expect((f.mock.calls[0][1]!.headers as Headers).get("Authorization")).toBe("Bearer tok");
    expect(useSession.getState().token).toBeNull();
  });
  it("surfaces the server's error message", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ detail: "no way" }), { status: 403 }));
    await expect(api("/api/v2/fl/overview")).rejects.toThrow("no way");
  });
});

describe("format", () => {
  it("renders relative time for seconds, ISO strings and epoch values", () => {
    const now = Date.UTC(2026, 10, 23, 5, 0, 0);
    expect(ago(now / 1000 - 30, now)).toBe("30s ago");
    expect(ago(new Date(now - 7200_000).toISOString(), now)).toBe("2h ago");
    expect(ago(null)).toBe("–");
  });
});

describe("virtual table", () => {
  it("keeps the DOM small however many rows there are", () => {
    Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, value: 420 });
    Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, value: 800 });
    Element.prototype.getBoundingClientRect = () => ({ width: 800, height: 420, top: 0, left: 0, right: 800, bottom: 420, x: 0, y: 0, toJSON() {} });
    const rows = Array.from({ length: 10000 }, (_, i) => ({ id: i, name: `row-${i}` }));
    render(<VirtualTable label="t" rows={rows} rowKey={(r) => r.id} columns={[{ key: "n", header: "Name", width: "1fr", cell: (r) => r.name }]} />);
    const shown = screen.getAllByRole("row").length;
    expect(shown).toBeGreaterThan(5); expect(shown).toBeLessThan(60);
    expect(screen.getByRole("table").getAttribute("aria-rowcount")).toBe("10000");
  });
});

const wrapQ = (ui: JSX.Element) => <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>;

describe("screens", () => {
  it("collective intelligence shows rounds, refusals and the privacy failure reason from the API", async () => {
    useSession.getState().setToken("t");
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({
      clients: [{ client_id: "fl-1", tenant_id: "tenant-1", status: "active", registered_at: "2026-11-23T05:00:00Z" }],
      models: [{ model_version: 2, sha: "abcd", reference_version: "bootstrap-1", signer: "s", round_id: 2, created_at: "2026-11-23T05:05:00Z" }],
      rounds: [{ round_id: 1, state: "failed", reason: "cohort of 5 is too small for epsilon <= 8", base_version: 1, opened_at: "2026-11-23T05:04:00Z", closed_at: null, min_clients: "3", updates: 5, new_version: null, privacy: null }],
      attestations: [{ round_id: 1, client_id: "fl-1", n_samples: 114, trust: null, received_at: "2026-11-23T05:04:30Z", sig: "ff00" }],
      privacy: [], refusals: [{ at: "2026-11-23T05:06:00Z", event: "update_refused", round_id: 1, client_id: "fl-9", why: "bad signature" }],
    }), { status: 200 }));
    render(wrapQ(<Collective />));
    await screen.findByText(/cohort of 5 is too small/);
    expect(screen.getByText("v2")).toBeTruthy();
    expect(screen.getByText(/bad signature/)).toBeTruthy();
    expect(screen.getByText(/114 windows/)).toBeTruthy();
  });

  it("login stores the token on success and shows an error on bad credentials", async () => {
    useSession.getState().setToken(null);
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("{}", { status: 401 })).mockResolvedValueOnce(new Response(JSON.stringify({ token: "abc" }), { status: 200 }));
    render(<Login />);
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByText("Invalid credentials");
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(useSession.getState().token).toBe("abc"));
    expect(f).toHaveBeenCalledTimes(2);
  });
});
