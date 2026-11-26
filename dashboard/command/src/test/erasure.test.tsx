import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, waitFor, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactElement } from "react";
import { api, ApiError } from "../lib/api";
import { ErasureApprovals } from "../features/operator/ErasureApprovals";

vi.mock("../lib/api", async (orig) => ({ ...(await orig<typeof import("../lib/api")>()), api: vi.fn() }));
const apiMock = vi.mocked(api);
const calls: string[] = [];
afterEach(cleanup);
beforeEach(() => { apiMock.mockReset(); calls.length = 0; });

function route(map: Record<string, unknown>) {
  apiMock.mockImplementation(((path: string, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${path}`;
    calls.push(key);
    if (!(key in map)) return Promise.reject(new Error("unexpected " + key));
    const v = map[key];
    return v instanceof Error ? Promise.reject(v) : Promise.resolve(v);
  }) as unknown as typeof api);
}
const wrap = (ui: ReactElement) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>);
const ROW = { approval_id: "a1", customer_id: "acme", requested_by: "keerthi", requested_at: "2026-11-26T04:00:00", expires_at: "2026-11-27T04:00:00" };
const PENDING = { total: 1, pending: [ROW] };
const GET_PENDING = "GET /api/compliance/erasure/pending";
const APPROVE = "POST /api/compliance/erasure/approvals/a1/approve";

describe("erasure approvals", () => {
  it("lists pending requests with who asked and states the two-operator rule", async () => {
    route({ [GET_PENDING]: PENDING });
    wrap(<ErasureApprovals customers={["acme"]} />);
    expect(await screen.findByText("acme", { selector: "strong" })).toBeTruthy();
    expect(screen.getByText(/requested by keerthi/)).toBeTruthy();
    expect(screen.getByText(/different platform operator must/)).toBeTruthy();
  });
  it("shows an empty state", async () => {
    route({ [GET_PENDING]: { total: 0, pending: [] } });
    wrap(<ErasureApprovals customers={[]} />);
    expect(await screen.findByText("No pending erasure requests.")).toBeTruthy();
  });
  it("approving needs a second click, then starts and tracks the erasure", async () => {
    route({ [GET_PENDING]: PENDING, [APPROVE]: { erasure_id: "e1", customer_id: "acme", status: "running" },
      "GET /api/compliance/erasure/status/e1": { erasure_id: "e1", customer_id: "acme", status: "complete", rows_deleted: 1234 } });
    wrap(<ErasureApprovals customers={["acme"]} />);
    fireEvent.click(await screen.findByText("Approve"));
    expect(calls.some((c) => c.startsWith("POST"))).toBe(false);
    fireEvent.click(screen.getByText("Confirm erasure"));
    await waitFor(() => expect(calls).toContain(APPROVE));
    expect(await screen.findByText("complete")).toBeTruthy();
    expect(screen.getByText(/1,234 rows deleted/)).toBeTruthy();
  });
  it("shows the server's refusal instead of hiding it", async () => {
    route({ [GET_PENDING]: PENDING, [APPROVE]: new ApiError(409, "approver must be a different operator") });
    wrap(<ErasureApprovals customers={["acme"]} />);
    fireEvent.click(await screen.findByText("Approve"));
    fireEvent.click(screen.getByText("Confirm erasure"));
    expect(await screen.findByText("approver must be a different operator")).toBeTruthy();
  });
  it("reject and withdraw call their own endpoints with no confirmation step", async () => {
    route({ [GET_PENDING]: PENDING,
      "POST /api/compliance/erasure/approvals/a1/reject": { approval_id: "a1", status: "rejected" },
      "POST /api/compliance/erasure/approvals/a1/cancel": { approval_id: "a1", status: "cancelled" } });
    wrap(<ErasureApprovals customers={["acme"]} />);
    fireEvent.click(await screen.findByText("Reject"));
    await waitFor(() => expect(calls).toContain("POST /api/compliance/erasure/approvals/a1/reject"));
    fireEvent.click(await screen.findByText("Withdraw"));
    await waitFor(() => expect(calls).toContain("POST /api/compliance/erasure/approvals/a1/cancel"));
    expect(calls).not.toContain(APPROVE);
  });
  it("a new request needs the customer id typed exactly", async () => {
    route({ [GET_PENDING]: { total: 0, pending: [] },
      "POST /api/compliance/erasure/acme": { approval_id: "a9", customer_id: "acme", status: "awaiting_second_approver" } });
    wrap(<ErasureApprovals customers={["acme", "globex"]} />);
    const btn = (await screen.findByText("Request erasure")) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    const input = screen.getByLabelText(/type the customer id/i);
    fireEvent.change(input, { target: { value: "acm" } });
    expect(btn.disabled).toBe(true);
    fireEvent.change(input, { target: { value: "acme" } });
    expect(btn.disabled).toBe(false);
    fireEvent.click(btn);
    await waitFor(() => expect(calls).toContain("POST /api/compliance/erasure/acme"));
    expect(await screen.findByText(/Request opened/)).toBeTruthy();
  });
});
