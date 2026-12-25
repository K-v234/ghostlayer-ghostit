import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { NOW, answer, type Role } from "./fixtures";

const AXE = readFileSync("node_modules/axe-core/axe.min.js", "utf8");
const PAGES: [Role, string][] = [["tenant", "/"], ["tenant", "/investigation"], ["tenant", "/response"], ["tenant", "/deception"], ["tenant", "/endpoints"], ["tenant", "/defence"],
  ["tenant", "/neuromorphic"], ["tenant", "/trust"], ["operator", "/operator"], ["operator", "/collective"]];

for (const scheme of ["light", "dark"] as const)
  for (const [role, hash] of PAGES)
    test(`no accessibility violations: ${role} ${hash} ${scheme}`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
      await page.clock.install({ time: NOW });
      await page.route("**/api/**", (r) => { const u = new URL(r.request().url()); return u.pathname.includes("/stream") ? r.abort() : r.fulfill({ contentType: "application/json", body: JSON.stringify(answer(u.pathname, role)) }); });
      await page.addInitScript(() => sessionStorage.setItem("ghostcommand.token", "t"));
      await page.goto("/#" + hash);
      await page.getByRole("main").waitFor();
      await page.waitForLoadState("networkidle");
      await page.evaluate(AXE);
      const res = await page.evaluate(() => (window as unknown as { axe: { run: () => Promise<{ violations: { id: string; nodes: { target: unknown[] }[] }[] }> } }).axe.run());
      expect(res.violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`)).toEqual([]);
    });
