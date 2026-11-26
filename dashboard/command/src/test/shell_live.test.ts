import { describe, expect, it } from "vitest";
import { liveLabel, wantsTenantStream } from "../app/Shell";

describe("live feed for operators and tenants", () => {
  it("opens the tenant stream only for a known tenant user", () => {
    expect(wantsTenantStream(undefined)).toBe(false);
    expect(wantsTenantStream("operator")).toBe(false);
    expect(wantsTenantStream("analyst")).toBe(true);
  });
  it("an operator never sees Reconnecting", () => {
    expect(liveLabel("reconnecting", true)).toEqual({ dot: "closed", text: "Operator view" });
    expect(liveLabel("connecting", true).text).toBe("Operator view");
  });
  it("tenant users keep the real status", () => {
    expect(liveLabel("live", false).text).toBe("Live");
    expect(liveLabel("reconnecting", false)).toEqual({ dot: "reconnecting", text: "Reconnecting" });
    expect(liveLabel("closed", false).text).toBe("Offline");
  });
});
