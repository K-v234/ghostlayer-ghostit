import { describe, expect, it } from "vitest";
import { roundState } from "../lib/rounds";

describe("round state label", () => {
  it("a failed round with no updates is skipped, not failed", () => {
    expect(roundState({ state: "failed", updates: 0 })).toEqual({ label: "skipped", tone: "neutral" });
  });
  it("a failed round that had updates stays a red failure", () => {
    expect(roundState({ state: "failed", updates: 4 })).toEqual({ label: "failed", tone: "bad" });
  });
  it("an unknown update count is never hidden as skipped", () => {
    expect(roundState({ state: "failed" })).toEqual({ label: "failed", tone: "bad" });
  });
  it("closed is ok and open is a warning", () => {
    expect(roundState({ state: "closed", updates: 5 })).toEqual({ label: "closed", tone: "ok" });
    expect(roundState({ state: "open", updates: 1 })).toEqual({ label: "open", tone: "warn" });
  });
});
