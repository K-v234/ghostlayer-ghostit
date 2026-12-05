import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { api } from "../lib/api";
import { Neuromorphic } from "../features/neuromorphic/Neuromorphic";

vi.mock("../lib/api", async (orig) => ({ ...(await orig<typeof import("../lib/api")>()), api: vi.fn() }));
const apiMock = vi.mocked(api);
afterEach(cleanup);
beforeEach(() => apiMock.mockReset());
const wrap = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><Neuromorphic /></QueryClientProvider>);
const RUNTIME = { wired: false, raises_alerts: false, note: "The SNN runs only in shadow evaluation: it is not wired into any service and raises no alerts." };

describe("neuromorphic workspace", () => {
  it("shows the measured evidence and the not-promoted decision", async () => {
    apiMock.mockResolvedValue({
      available: true, runtime: RUNTIME, source: "shadow evaluation",
      model: { version: "snn-1", sha256: "abcdef0123456789", reservoir_neurons: 256, input_features: 23, promoted: false },
      runs: { adversarial: 6, benign_controls: 8 },
      methods: [
        { key: "snn", name: "Spiking reservoir (SNN)", auroc_vs_benign_controls: 0.802, auroc_vs_ordinary: 0.96, fpr_benign_controls: 0, fpr_ordinary: 0, runs_detected: 0, ms_per_bucket: 0.2497 },
        { key: "mahalanobis", name: "Mahalanobis distance", auroc_vs_benign_controls: 0.741, auroc_vs_ordinary: 0.988, fpr_benign_controls: 0, fpr_ordinary: 0, runs_detected: 2, ms_per_bucket: 0.002 },
      ],
      cost: { ms_per_bucket: 0.2497, peak_rss_mb: 142.5, firing_rate: 0.468 },
      decision: { promote: false, rule: "Set before the run: promote only if better by 0.03 AUROC.", reasons: ["not better than the best baseline"] },
      caveats: ["Few runs, one machine."],
      other_models: { source: "4 Dec replay", rows: [{ name: "Isolation Forest", auroc_vs_benign_controls: 0.408, auroc_vs_ordinary: 0.483, runs_detected: 0 }], note: "0.5 is chance" },
      what_detects: { source: "4 Dec", items: ["Scan runs: the deception layer raised canary-hit alerts."] },
    });
    wrap();
    expect(await screen.findByText("not promoted")).toBeTruthy();
    expect(screen.getByText(RUNTIME.note)).toBeTruthy();
    expect(screen.getByText("Spiking reservoir (SNN)")).toBeTruthy();
    expect(screen.getByText("0.802")).toBeTruthy();
    expect(screen.getByText("2 of 6")).toBeTruthy();
    expect(screen.getByText("do not promote")).toBeTruthy();
    expect(screen.getByText("Few runs, one machine.")).toBeTruthy();
  });
  it("says so when the evidence cannot be read", async () => {
    apiMock.mockResolvedValue({ available: false, note: "x", runtime: RUNTIME });
    wrap();
    expect(await screen.findByText("The evaluation evidence cannot be read right now.")).toBeTruthy();
    expect(screen.queryByText("not promoted")).toBeNull();
  });
});
