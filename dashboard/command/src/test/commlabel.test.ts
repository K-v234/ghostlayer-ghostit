import { describe, expect, it } from "vitest";
import { commLabel } from "../lib/format";

describe("commLabel", () => {
  it("explains a numeric process name", () => {
    expect(commLabel("9")).toBe("9 (started from a file descriptor)");
    expect(commLabel("16")).toBe("16 (started from a file descriptor)");
  });
  it("leaves real names and blanks alone", () => {
    expect(commLabel("bash")).toBe("bash");
    expect(commLabel("python3")).toBe("python3");
    expect(commLabel("pool-50")).toBe("pool-50");
    expect(commLabel("")).toBe("");
  });
});
