import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { api } from "../lib/api";
import { Deception } from "../features/deception/Deception";

vi.mock("../lib/api", async (orig) => ({ ...(await orig<typeof import("../lib/api")>()), api: vi.fn() }));
const apiMock = vi.mocked(api);
afterEach(cleanup);
beforeEach(() => apiMock.mockReset());
const wrap = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><Deception /></QueryClientProvider>);
const COMPONENTS = [
  { name: "File canaries", live: true, note: "fake credential files watched for access" },
  { name: "Honeypots", live: false, note: "no honeypot is deployed" },
];

describe("deception operations", () => {
  it("shows running and not-running components honestly, assets and hits", async () => {
    apiMock.mockResolvedValue({
      assets: [{ asset_id: "a1", kind: "file", description: "fake .env file", target: "/var/x/.env", state: "armed", created_at: "2026-11-26T07:00:00+00:00", hit_count: 1, last_hit: "2026-11-26T08:00:00+00:00" }],
      components: COMPONENTS,
      interactions: [{ event_id: 5, at: "2026-11-26 08:00:00", asset: "fake .env file", source: "local_process", comm: "cat", method: "file_open" }],
      registry_readable: true, hits_error: null, note: null,
    });
    wrap();
    expect((await screen.findAllByText("fake .env file", { selector: "strong" })).length).toBe(2);   // once as an asset, once in the history
    expect(screen.getAllByText("not running").length).toBe(1);
    expect(screen.getByText("running")).toBeTruthy();
    expect(screen.getByText("file_open")).toBeTruthy();
    expect(screen.getByText(/1 hit,/)).toBeTruthy();
  });
  it("tells a tenant with no deployment that nothing is deployed for it", async () => {
    apiMock.mockResolvedValue({ assets: [], components: COMPONENTS, interactions: [], registry_readable: true, hits_error: null, note: "no deception assets are deployed for your tenant" });
    wrap();
    expect(await screen.findByText("no deception assets are deployed for your tenant")).toBeTruthy();
    expect(screen.getByText("No one has touched a decoy in this period.")).toBeTruthy();
  });
  it("says so when the registry or the history cannot be read", async () => {
    apiMock.mockResolvedValue({ assets: [], components: COMPONENTS, interactions: [], registry_readable: false, hits_error: "interaction history is temporarily unavailable", note: null });
    wrap();
    expect(await screen.findByText("The canary registry cannot be read right now.")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain("temporarily unavailable");
  });
});
