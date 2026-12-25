import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";

afterEach(cleanup);
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { bucketAlerts, endpointsReporting, freshMinutes, severityMix } from "../lib/overview";
import { applyTheme, nextTheme } from "../lib/theme";
import { Palette, type Dest } from "../components/Palette";

describe("overview figures", () => {
  it("buckets only the alerts it is given and counts score >= 90 as critical", () => {
    const r = bucketAlerts([{ received_at: 0, score: 95 }, { received_at: 50, score: 70 }, { received_at: 100, score: 91 }], 4);
    expect(r.counts.reduce((a, b) => a + b, 0)).toBe(3);
    expect(r.counts).toEqual([1, 0, 1, 1]);
    expect(r.crit).toEqual([1, 0, 0, 1]);
    expect(bucketAlerts([], 4).counts).toEqual([]);
    expect(bucketAlerts([{ received_at: 7, score: 10 }], 4).counts.reduce((a, b) => a + b, 0)).toBe(1);     // one alert: no division by zero
  });
  it("ignores closed incidents in the severity mix", () => {
    expect(severityMix([{ severity: "critical", closed: false }, { severity: "critical", closed: true }, { severity: "high", closed: false }, { severity: "medium", closed: false }])).toEqual({ critical: 1, high: 1, alert: 1 });
  });
  it("counts an endpoint as reporting only when active and seen in the last ten minutes", () => {
    const now = Date.parse("2026-12-24T18:00:00Z");
    const eps = [
      { status: "active", last_seen: "2026-12-24T17:55:00Z" },
      { status: "active", last_seen: "2026-12-24T17:40:00Z" },     // quiet
      { status: "revoked", last_seen: "2026-12-24T17:59:00Z" },
      { status: "active", last_seen: "garbage" },
    ];
    expect(endpointsReporting(eps, now)).toBe(1);
  });
});

describe("theme", () => {
  it("cycles system, light, dark and applies the attribute (system removes it)", () => {
    expect(nextTheme("system")).toBe("light"); expect(nextTheme("light")).toBe("dark"); expect(nextTheme("dark")).toBe("system");
    const el = document.createElement("div");
    applyTheme("dark", el); expect(el.getAttribute("data-theme")).toBe("dark");
    applyTheme("system", el); expect(el.hasAttribute("data-theme")).toBe(false);
  });
});

const dests: Dest[] = [
  { to: "/", label: "Command Centre", group: "Monitor", icon: "command" },
  { to: "/investigation", label: "Investigation Studio", group: "Monitor", icon: "investigate" },
  { to: "/trust", label: "Trust and Quantum Security", group: "Trust", icon: "trust" },
];
function Where() { return <div data-testid="where">{useLocation().pathname}</div>; }
const mount = (onClose = vi.fn()) => render(
  <MemoryRouter initialEntries={["/"]}><Palette dests={dests} open onClose={onClose} /><Routes><Route path="*" element={<Where />} /></Routes></MemoryRouter>);

describe("command palette", () => {
  it("filters, moves with the arrow keys and opens the chosen workspace with Enter", () => {
    const onClose = vi.fn();
    mount(onClose);
    const input = screen.getByRole("combobox");
    fireEvent.change(input, { target: { value: "quantum" } });
    expect(screen.getAllByRole("option")).toHaveLength(1);
    fireEvent.change(input, { target: { value: "" } });
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(screen.getByTestId("where").textContent).toBe("/investigation");
    expect(onClose).toHaveBeenCalled();
  });
  it("says so when nothing matches, and closes on Escape", () => {
    const onClose = vi.fn();
    mount(onClose);
    const input = screen.getByRole("combobox");
    fireEvent.change(input, { target: { value: "zzz" } });
    expect(screen.getByText(/No workspace matches/)).toBeTruthy();
    fireEvent.keyDown(input, { key: "Enter" });                      // nothing to open: stays put
    expect(screen.getByTestId("where").textContent).toBe("/");
    fireEvent.keyDown(input, { key: "Escape" });
    expect(onClose).toHaveBeenCalled();
  });
  it("renders nothing while closed", () => {
    render(<MemoryRouter><Palette dests={dests} open={false} onClose={() => {}} /></MemoryRouter>);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

import { ErrorBoundary } from "../components/ErrorBoundary";
describe("error boundary", () => {
  it("keeps the page alive, says what happened and lets the person retry", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    let boom = true;
    const Bad = () => { if (boom) throw new Error("data.map is not a function"); return <p>recovered</p>; };
    render(<ErrorBoundary><Bad /></ErrorBoundary>);
    expect(screen.getByRole("alert").textContent).toMatch(/could not be shown/);
    expect(screen.getByText(/data.map is not a function/)).toBeTruthy();
    boom = false;
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(screen.getByText("recovered")).toBeTruthy();
    vi.restoreAllMocks();
  });
});

describe("endpoint reporting threshold", () => {
  it("defaults to ten minutes and accepts a sane override only", () => {
    expect(freshMinutes(undefined)).toBe(10);
    expect(freshMinutes("30")).toBe(30);
    expect(freshMinutes("0")).toBe(10);
    expect(freshMinutes("abc")).toBe(10);
    expect(freshMinutes("99999")).toBe(10);
  });
});
