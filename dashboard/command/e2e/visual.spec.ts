import { expect, test, type Page } from "@playwright/test";
import { NOW, answer, type Role } from "./fixtures";

const TENANT: [string, string][] = [["/", "command-centre"], ["/investigation", "investigation"], ["/response", "response-desk"], ["/deception", "deception"], ["/endpoints", "endpoints"],
  ["/defence", "defence"], ["/neuromorphic", "neuromorphic"], ["/trust", "trust"]];
const OPERATOR: [string, string][] = [["/operator", "operator"], ["/collective", "collective"], ["/defence", "defence-operator"]];

async function open(page: Page, role: Role, hash: string, scheme: "light" | "dark", width = 1440, height = 900) {
  await page.setViewportSize({ width, height });
  await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
  await page.clock.install({ time: NOW });
  await page.route("**/api/**", (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.includes("/stream")) return route.abort();                       // the live channel is not part of a still picture
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(answer(url.pathname, role)) });
  });
  await page.addInitScript(() => sessionStorage.setItem("ghostcommand.token", "visual-test"));
  await page.goto("/#" + hash);
  await page.getByRole("main").waitFor();
  await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(300);
}
const shot = (page: Page, name: string) => expect(page).toHaveScreenshot(name + ".png", { fullPage: true, mask: [page.locator(".live-chip")] });

for (const scheme of ["light", "dark"] as const) {
  test.describe(`tenant, ${scheme}`, () => {
    for (const [hash, name] of TENANT) test(name, async ({ page }) => { await open(page, "tenant", hash, scheme); await shot(page, `${name}-${scheme}`); });
  });
  test.describe(`operator, ${scheme}`, () => {
    for (const [hash, name] of OPERATOR) test(name, async ({ page }) => { await open(page, "operator", hash, scheme); await shot(page, `${name}-${scheme}`); });
  });
}
test("command centre on a phone", async ({ page }) => { await open(page, "tenant", "/", "light", 390, 800); await shot(page, "command-centre-phone"); });
test("response desk on a phone, dark", async ({ page }) => { await open(page, "tenant", "/response", "dark", 390, 800); await shot(page, "response-desk-phone-dark"); });
