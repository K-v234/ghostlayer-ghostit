import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, cleanup, waitFor, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach } from "vitest";
import { parseSse, openStream } from "../lib/sse";
import { api } from "../lib/api";
import { LIVE_LIMIT, useLive, useSession } from "../stores/session";
import { VirtualTable } from "../components/VirtualTable";
import { Collective } from "../features/collective/Collective";
import { Defence } from "../features/defence/Defence";
import { ProfileView } from "../features/endpoints/Endpoints";
import { Trust } from "../features/trust/Trust";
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

  it("a repair decision needs a second confirmation, and tenants never see the buttons", async () => {
    const rec = { recovery_id: "r-1", tenant_id: "t", resource: "svc:agent", capsule_id: "c", capsule_version: "1", state: "awaiting_approval", attempt: 1, simulated: false, approved_by: null, reason: "blast radius", started_at: "2026-11-23T05:00:00Z", finished_at: null, time_to_recovery_s: null, stages: [], fingerprint: {} };
    const calls: [string, RequestInit | undefined][] = [];
    const respond = (role: string) => vi.spyOn(globalThis, "fetch").mockImplementation(async (u, init) => {
      calls.push([String(u), init]);
      const url = String(u);
      if (url.includes("/me")) return new Response(JSON.stringify({ username: "a", tenant: "x", role }), { status: 200 });
      if (url.includes("/decision")) return new Response("{}", { status: 200 });
      return new Response(JSON.stringify({ recoveries: [rec], breakers: [], capsules: [], awaiting_approval: [rec] }), { status: 200 });
    });
    respond("tenant"); render(wrapQ(<Defence />)); await screen.findAllByText("blast radius", { exact: false });
    await waitFor(() => expect(calls.some(([u]) => u.includes("/me"))).toBe(true));
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    cleanup(); vi.restoreAllMocks(); calls.length = 0;
    respond("operator"); render(wrapQ(<Defence />));
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(calls.some(([u]) => u.includes("/decision"))).toBe(false);          // one click only asks
    fireEvent.click(await screen.findByRole("button", { name: /Yes, approve/ }));
    await waitFor(() => expect(calls.some(([u, i]) => u.includes("/recoveries/r-1/decision") && i?.method === "POST" && String(i.body).includes("approve"))).toBe(true));
  });

  it("an endpoint profile shows counts, says when nothing can be compared, and never invents drift", async () => {
    const ep = { tenant_id: "acme", endpoint_id: "vm-a", hostname: "h", platform: "linux", agent_version: "1", status: "active", first_seen: "", last_seen: "" };
    const prof = (extra: object) => vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ endpoint: ep, profile: {
      has_telemetry: true, span_s: 3600, bucket_s: 300, last_event_at: 1795415661, activity: [1, 5, 2], processes: [{ comm: "nginx", events: 1200, pids: 3 }],
      peers: [], types: [{ type: "exec", events: 9 }], alerts: { tagged: 0, tagged_top_score: 0, untagged: 584, untagged_top_score: 91 }, new_processes: [], drift_compared_s: 21600, drift_known: false, ...extra } }), { status: 200 }));
    prof({}); render(wrapQ(<ProfileView ep={ep} />));
    await screen.findByText("nginx");
    expect(screen.getByText(/No earlier telemetry to compare against/)).toBeTruthy();          // no baseline: it must not claim "nothing is new"
    expect(screen.getByText(/584 not tagged to any machine/)).toBeTruthy();
    expect(screen.getByText(/none tagged to this endpoint/)).toBeTruthy();
    cleanup(); vi.restoreAllMocks();
    prof({ drift_known: true, new_processes: [{ comm: "newtool", events: 4 }] }); render(wrapQ(<ProfileView ep={ep} />));
    await screen.findByText("newtool");
  });

  it("compliance shows deadlines honestly, states the erasure gap, and offers no erase action", async () => {
    const compliance = JSON.stringify({
      consents: [{ customer_id: "acme", entity: "app", purpose: "analytics", granted_at: "2026-01-01T00:00:00Z", expires_at: null, revoked_at: "2026-03-01T00:00:00Z", state: "revoked" }],
      breaches: [{ breach_id: "b1", incident_id: "i1", customer_id: "acme", dpo_email: "dpo@acme.test", severity: "high", summary: "exfiltration", detected_at: "2026-11-20T00:00:00Z", notification_due: "2026-11-23T00:00:00Z", notified_at: null, status: "overdue", seconds_left: -7200 },
                 { breach_id: "b2", incident_id: "i2", customer_id: "acme", dpo_email: "dpo@acme.test", severity: "low", summary: "scan", detected_at: "2026-11-22T00:00:00Z", notification_due: "2026-11-25T00:00:00Z", notified_at: null, status: "pending", seconds_left: 172800 }],
      breach_counts: { overdue: 1, pending: 1 }, erasures: [{ erasure_id: "e1", customer_id: "acme", requested_at: "2026-11-01T00:00:00Z", completed_at: null, rows_deleted: 12, status: "failed",
        detail: { postgres: { status: "done" }, clickhouse: { status: "failed", reason: "not enough privileges" }, not_covered: ["Parquet archive"] } }],
      known_gaps: ["Telemetry stored in ClickHouse is not erased yet"] });
    const noProv = JSON.stringify({ available: false, note: "n/a", root: null, policy: null, models: null, command: null, transport: { source: "", items: [] }, notes: [] });
    vi.spyOn(globalThis, "fetch").mockImplementation(async (u) => new Response(String(u).includes("/provenance/") ? noProv : compliance, { status: 200 }));
    render(wrapQ(<Trust />));
    await screen.findByText(/exfiltration/);
    expect(screen.getByText(/2 hours overdue/)).toBeTruthy();
    expect(screen.getByText(/2 days left/)).toBeTruthy();
    expect(screen.getByText("revoked")).toBeTruthy();
    expect(screen.getByRole("note").textContent).toMatch(/not erased yet/);
    expect(screen.getByText(/ClickHouse: failed/)).toBeTruthy();                       // a failed store is shown, not hidden
    expect(screen.getByText(/not enough privileges/)).toBeTruthy();
    expect(screen.getByText("Parquet archive")).toBeTruthy();                          // what erasure cannot reach is listed
    expect(screen.queryByRole("button")).toBeNull();                                   // read-only: no erase, no notify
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
