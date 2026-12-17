import assert from "node:assert/strict";
import { chromium } from "playwright";
import { expect } from "@playwright/test";

const [origin, issuer, team] = process.argv.slice(2);
const dir = process.env.GATEWAY_VIDEO_DIR;
const browser = await chromium.launch();
const size = { width: 1280, height: 720 };
const context = await browser.newContext({
  ignoreHTTPSErrors: true,
  viewport: size,
  locale: "en-US",
  recordVideo: dir ? { dir, size } : undefined,
});
const unexpected = new Set();
const issuerOrigin = new URL(issuer).origin;
await context.route("**/*", (route) => {
  const url = new URL(route.request().url());
  const appPath =
    /^\/(?:$|assets\/|locales\/|spaces\/[a-f0-9-]+$|auth\/(?:session|login|callback|logout)$|v1\/tenants$|favicon\.(?:ico|svg)$)/;
  if (
    (url.origin === origin && appPath.test(url.pathname)) ||
    (url.origin === issuerOrigin && url.pathname === "/auth")
  )
    return route.continue();
  unexpected.add(url.origin === origin ? url.pathname : url.origin);
  return route.abort();
});
const page = await context.newPage();
const hold = async () => {
  if (dir) await page.waitForTimeout(1000);
};
try {
  await page.goto(origin);
  await page
    .getByTestId("gateway-session-expired")
    .getByRole("button")
    .click({ timeout: 10000 });
  await expect(page.getByTestId("gateway-space")).toBeVisible();
  const personal = page.url();
  assert.match(personal, /\/spaces\/[a-f0-9-]+$/);
  await hold();
  const other = await context.newPage();
  await other.goto(personal);
  await page.bringToFront();
  await page.getByRole("combobox").selectOption(team);
  await expect(page.getByRole("heading", { name: "Platform" })).toBeVisible();
  await hold();
  await Promise.all([page.reload(), other.reload()]);
  await expect(other.getByTestId("gateway-space")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Platform" })).toBeVisible();
  assert.equal(other.url(), personal);
  assert.equal(page.url(), origin + "/spaces/" + team);
  await hold();
  const session = await context.request.get(origin + "/auth/session");
  const { csrf_token } = await session.json();
  const leave = await context.request.post(
    origin + "/v1/tenants/" + team + "/leave",
    { headers: { Origin: origin, "X-CSRF-Token": csrf_token } },
  );
  assert.equal(leave.status(), 204);
  await page.reload();
  await expect(page.getByTestId("gateway-space-unavailable")).toBeVisible();
  await expect(page.locator("body")).not.toContainText("Platform");
  await other.reload();
  await expect(other.getByTestId("gateway-space")).toBeVisible();
  await expect(other.locator("body")).not.toContainText("Platform");
  assert.equal(other.url(), personal);
  await hold();
  await page.getByTestId("gateway-header").getByRole("button").click();
  await expect(page.getByTestId("gateway-signed-out")).toBeVisible();
  await hold();
  assert.deepEqual([...unexpected], []);
} finally {
  await context.close();
  await browser.close();
}
