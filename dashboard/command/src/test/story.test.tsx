import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { IncidentStory } from "../features/investigation/IncidentStory";
import { Investigation } from "../features/investigation/Investigation";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const wrap = (ui: JSX.Element) => render(<MemoryRouter><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider></MemoryRouter>);
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status });
const story = {
  incident_id: "inc-9", headline: "Critical on pc-1: Data Encrypted for Impact", severity: "critical", host: "pc-1", closed: false,
  narrative: ["Ghost IT raised a critical incident on pc-1.", "Response: approved by alice."],
  timeline: [{ at: "2026-12-14T03:46:27+00:00", what: "incident opened (critical)" }, { at: "2026-12-14T03:46:37+00:00", what: "approved by alice" }],
  gaps: ["no human verdict yet"], response: { outcome: "isolated", decision: "isolate", decided_by: "alice", verdict: null, verdict_by: null, witnesses: [] },
};

describe("incident story", () => {
  it("shows the narrative, the timeline and what is not known", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(json(story));
    wrap(<IncidentStory incidentId="inc-9" onClose={() => {}} />);
    await screen.findByText("Critical on pc-1: Data Encrypted for Impact");
    expect(screen.getByText("Response: approved by alice.")).toBeTruthy();
    expect(screen.getByLabelText("Timeline").querySelectorAll("li").length).toBe(2);
    expect(screen.getByLabelText("Gaps").textContent).toContain("no human verdict yet");
    expect(String(f.mock.calls[0][0])).toBe("/api/incidents/inc-9/explain");
  });
  it("records a verdict on the incident and shows who gave it", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) =>
      String(url).endsWith("/verdict") ? json({ ok: true }) : json({ ...story, incident_verdict: (f.mock.calls.some(c => String(c[0]).endsWith("/verdict")) ? { verdict: "false_positive", verdict_by: "alice", verdict_at: null, verdict_note: "" } : null) }));
    wrap(<IncidentStory incidentId="inc-9" onClose={() => {}} />);
    await screen.findByLabelText("Incident verdict");
    fireEvent.click(screen.getByText("False alarm"));
    await waitFor(() => expect(f.mock.calls.some(c => String(c[0]) === "/api/incidents/inc-9/verdict")).toBe(true));
    const call = f.mock.calls.find(c => String(c[0]).endsWith("/verdict"))!;
    expect(JSON.parse(String((call[1] as RequestInit).body))).toEqual({ verdict: "false_positive" });
    await screen.findByText("judged by alice");
  });
  it("says so plainly when the incident is not in the caller's tenant", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ detail: "no such incident" }, 404));
    wrap(<IncidentStory incidentId="x" onClose={() => {}} />);
    await screen.findByText("no such incident");
  });
  it("escapes the incident id in the URL", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(json(story));
    wrap(<IncidentStory incidentId="a/b ?c" onClose={() => {}} />);
    await waitFor(() => expect(f).toHaveBeenCalled());
    expect(String(f.mock.calls[0][0])).toBe("/api/incidents/a%2Fb%20%3Fc/explain");
  });
});

describe("investigation page", () => {
  const inc = { incident_id: "inc-9", created_at: "", updated_at: new Date().toISOString(), host: "pc-1", severity: "critical", confidence: 0.9, alert_count: 3, sources: [], summary: "s", closed: false };
  const routes = (role: string) => vi.spyOn(globalThis, "fetch").mockImplementation(async (u) => {
    const url = String(u);
    if (url.includes("/explain")) return json(story);
    if (url.includes("/api/v2/me")) return json({ username: "u", tenant: "t", role });
    if (url.includes("/api/incidents?")) return json({ total: 1, incidents: [inc] });
    if (url.includes("/api/pipeline/chains")) return json({ chains: [] });
    if (url.includes("/api/v2/alerts")) return json({ items: [], next_cursor: null });
    return json({});
  });
  it("opens the story from an incident's Explain button", async () => {
    routes("tenant");
    wrap(<Investigation />);
    fireEvent.click(await screen.findByText("Explain"));
    await screen.findByText("Critical on pc-1: Data Encrypted for Impact");
  });
  it("does not ask for the operator-only attack chains when a tenant user is signed in", async () => {
    const f = routes("tenant");
    wrap(<Investigation />);
    await screen.findByText("Explain");
    expect(f.mock.calls.some((c) => String(c[0]).includes("/api/pipeline/chains"))).toBe(false);
    expect(screen.queryByText("Attack chains")).toBeNull();
  });
});
