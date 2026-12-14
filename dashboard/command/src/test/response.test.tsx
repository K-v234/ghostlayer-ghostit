import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ResponseDesk } from "../features/response/Response";
import type { IsolationProposal } from "../lib/types";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status });
const base = { endpoint_id: "pc-1", incident_id: "inc-1", source: "incident", severity: "critical", reason: "r", requested_by: "gcrf-incident-bridge",
  created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3600_000).toISOString(), decided_by: null, decided_at: null, decision_note: "" };
const pending: IsolationProposal = { ...base, proposal_id: "p-1", status: "pending", case: { outcome_id: "o-1", outcome: "pending", why: "incident inc-1 on pc-1: T1486 (critical). Waiting for a decision.", verdict: null, verdict_by: null, verdict_note: "", history: { note: "this endpoint was isolated 1 time(s) in the last 30 days" } } };
const denied: IsolationProposal = { ...base, proposal_id: "p-2", endpoint_id: "pc-2", status: "denied", decided_by: "alice", case: { outcome_id: "o-2", outcome: "denied", why: "denied by alice. Nothing was isolated.", verdict: null, verdict_by: null, verdict_note: "", history: null } };

const mount = (items: IsolationProposal[], onPost?: (u: string, b: unknown) => Response) => {
  const f = vi.spyOn(globalThis, "fetch").mockImplementation(async (u, init) => {
    if (init?.method === "POST") return onPost ? onPost(String(u), JSON.parse(String(init.body))) : json({});
    return json({ total: items.length, proposals: items });
  });
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><ResponseDesk /></QueryClientProvider>);
  return f;
};

describe("response desk", () => {
  it("shows what waits for a decision with its reason and history, and what is already decided", async () => {
    mount([pending, denied]);
    await screen.findByText(/incident inc-1 on pc-1/);
    expect(screen.getByText(/History: this endpoint was isolated 1 time/)).toBeTruthy();
    expect(screen.getByText(/expires in (59m|1h)/)).toBeTruthy();
    expect(screen.getByLabelText("Pending proposals").querySelectorAll("li").length).toBe(1);
    expect(screen.getByLabelText("Decided proposals").textContent).toContain("decided by alice");
  });
  it("approves with the note, posting to the proposal's own URL", async () => {
    const calls: [string, unknown][] = [];
    mount([pending], (u, b) => { calls.push([u, b]); return json({ status: "approved" }); });
    fireEvent.change(await screen.findByLabelText("Note for pc-1"), { target: { value: "owner confirmed" } });
    fireEvent.click(screen.getByText("Approve isolation"));
    await waitFor(() => expect(calls.length).toBe(1));
    expect(calls[0]).toEqual(["/api/isolation/proposals/p-1/approve", { note: "owner confirmed" }]);
  });
  it("shows the server's refusal, for example the requester approving their own proposal", async () => {
    mount([pending], () => json({ detail: "the requester of an isolation cannot approve it" }, 409));
    fireEvent.click(await screen.findByText("Approve isolation"));
    await screen.findByText("the requester of an isolation cannot approve it");
  });
  it("denies through the deny URL", async () => {
    const calls: string[] = [];
    mount([pending], (u) => { calls.push(u); return json({}); });
    fireEvent.click(await screen.findByText("Deny"));
    await waitFor(() => expect(calls).toEqual(["/api/isolation/proposals/p-1/deny"]));
  });
  it("offers the verdict only for a finished case that has none, and posts it", async () => {
    const calls: [string, unknown][] = [];
    mount([denied], (u, b) => { calls.push([u, b]); return json({}); });
    fireEvent.click(await screen.findByText("False alarm"));
    await waitFor(() => expect(calls.length).toBe(1));
    expect(calls[0]).toEqual(["/api/isolation/outcomes/o-2/verdict", { verdict: "false_positive" }]);
  });
  it("does not offer a verdict for an open case or one that already has one", async () => {
    const labelled = { ...denied, proposal_id: "p-3", case: { ...denied.case!, verdict: "false_positive", verdict_by: "alice" } };
    mount([pending, labelled]);
    await screen.findByText(/incident inc-1 on pc-1/);
    expect(screen.queryByText("False alarm")).toBeNull();
    expect(screen.getByText("false positive")).toBeTruthy();
  });
  it("says so when nothing is waiting", async () => {
    mount([]);
    await screen.findByText(/Nothing is waiting/);
  });
});
