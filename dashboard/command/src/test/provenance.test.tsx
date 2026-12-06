import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { api } from "../lib/api";
import { Provenance } from "../features/trust/Provenance";

vi.mock("../lib/api", async (orig) => ({ ...(await orig<typeof import("../lib/api")>()), api: vi.fn() }));
const apiMock = vi.mocked(api);
afterEach(cleanup);
beforeEach(() => apiMock.mockReset());
const wrap = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><Provenance /></QueryClientProvider>);

const DATA = {
  available: true,
  root: { key_id: "6d34c4fe32559f6f", status: "active", algorithms: ["Ed25519", "ML-DSA-65"] },
  policy: { version: 1, allowed_algs: ["Ed25519+ML-DSA-65"], require_hybrid: true, signed_by: "6d34c4fe32559f6f", signature_alg: "Ed25519+ML-DSA-65",
    signature_parts: { ed25519: true, ml_dsa_65: true }, digest: "0123456789abcdef",
    signers: [{ key_id: "e3d98e0f5526e7c6", status: "active", algorithms: ["Ed25519", "ML-DSA-65"] }] },
  models: [{ name: "isolation_forest_v2.onnx", size: 123456, sha256: "aabbccddeeff0011", modified: "2026-12-04T10:38:00+00:00",
    signatures: { ed25519: true, hybrid: true, trust: false } }],
  command: { signers: [
    { signer: "ghost-command-key-1", algorithms: ["Ed25519"], not_before: null, not_after: "2026-11-26T17:14:38Z", revoked: false, state: "expired" },
    { signer: "ghost-command-key-2", algorithms: ["Ed25519", "ML-DSA-65"], not_before: null, not_after: null, revoked: false, state: "valid" }],
    trust_file_signed: true, anchor: { present: true, algorithms: ["Ed25519", "ML-DSA-65"] } },
  fl_models: [{ version: 2, signer: "ghost-fl-model-key-2", signature_chars: 6746, hybrid_by_length: true, params: "d0b40e2bbf537218", round_id: 2, created_at: "2026-11-23T05:05:18+00:00" }],
  transport: { source: "tests of 4 Dec 2026", items: ["Offered by the agent clients."] },
  notes: ["Signatures are shown as present, not re-verified here."],
};

describe("provenance panel", () => {
  it("shows the root, models, command signers and the honest notes", async () => {
    apiMock.mockResolvedValue(DATA);
    wrap();
    expect(await screen.findByText("isolation_forest_v2.onnx")).toBeTruthy();
    expect(screen.getByText("ghost-command-key-1")).toBeTruthy();
    expect(screen.getByText("expired")).toBeTruthy();
    expect(screen.getByText("trust signature missing")).toBeTruthy();
    expect(screen.getByText("hybrid signature present")).toBeTruthy();
    expect(screen.getByText("hybrid-size signature (6746 characters)")).toBeTruthy();
    expect(screen.getByText("Signatures are shown as present, not re-verified here.")).toBeTruthy();
    expect(screen.getByText("Offered by the agent clients.")).toBeTruthy();
  });
  it("says so when nothing can be read", async () => {
    apiMock.mockResolvedValue({ available: false, note: "The public trust files cannot be read right now.", root: null, policy: null, models: null, command: null, transport: DATA.transport, notes: [] });
    wrap();
    expect(await screen.findByText("The public trust files cannot be read right now.")).toBeTruthy();
    expect(screen.queryByText("Root of trust")).toBeNull();
  });
});
