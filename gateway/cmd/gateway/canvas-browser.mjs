import assert from "node:assert/strict";
import { chromium } from "playwright";
import { expect } from "@playwright/test";

const [origin, issuer, team, peer] = process.argv.slice(2);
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
    /^\/(?:$|assets\/|locales\/|spaces\/[a-f0-9-]+$|auth\/(?:session|login|callback|logout)$|v1\/(?:tenants(?:\/[a-f0-9-]+\/(?:members(?:\/[a-f0-9-]+)?|leave|ownership-transfer))?|groups(?:\/[a-f0-9-]+)?)$|favicon\.(?:ico|svg)$)/;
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
  const action = (name) => page.getByRole("button", { name, exact: true });
  const nameGroup = async (label, name) => {
    await action(label).click();
    const form = page.getByTestId("gateway-group-name-dialog");
    await form.getByRole("textbox").fill(name);
    await form.locator('[type="submit"]').click();
    await expect(
      page.getByRole("heading", { name, exact: true }),
    ).toBeVisible();
  };
  const confirm = async (button) => {
    await button.click();
    await page.getByTestId("confirm-button").click();
  };
  await nameGroup("Create a group", "Design");
  await nameGroup("Rename group", "Design review");
  const add = page.getByTestId("gateway-members-add-form");
  await add.getByRole("textbox").fill(peer);
  await add.getByRole("combobox").selectOption("member");
  await add.getByRole("button", { name: "Add" }).click();
  const row = page.getByTestId("gateway-member-row-" + peer);
  await expect(row).toBeVisible();
  const role = row.getByRole("combobox");
  await role.selectOption("admin");
  await page.getByTestId("confirm-button").click();
  await expect(role).toHaveValue("admin");
  await hold();
  const transfer = row.getByRole("button", { name: /Transfer ownership/ });
  await expect(transfer).toBeInViewport({ ratio: 1 });
  await confirm(transfer);
  await expect(action("Leave group")).toBeVisible();
  await expect(action("Archive group")).toHaveCount(0);
  await hold();
  await confirm(action("Leave group"));
  await expect(page).toHaveURL(personal);
  await expect(page.locator("body")).not.toContainText("Design review");
  await nameGroup("Create a group", "Temporary group");
  await confirm(action("Archive group"));
  await expect(page).toHaveURL(personal);
  await expect(page.locator("body")).not.toContainText("Temporary group");
  await hold();
  await nameGroup("Create a group", "First account only");
  await page.evaluate(() => {
    localStorage.setItem("openhands-active-backend", "private");
    localStorage.setItem("pinned-conversations", "private");
    localStorage.setItem("home-store", "private");
    localStorage.setItem("pending-task-draft-private", "private");
    sessionStorage.setItem("oh:home-prompt-draft", "private");
  });
  await action("Sign out").click();
  await expect(page.getByTestId("gateway-signed-out")).toBeVisible();
  await hold();
  assert.deepEqual(
    await page.evaluate(() => [
      localStorage.getItem("openhands-active-backend"),
      localStorage.getItem("pinned-conversations"),
      localStorage.getItem("home-store"),
      localStorage.getItem("pending-task-draft-private"),
      sessionStorage.getItem("oh:home-prompt-draft"),
    ]),
    [null, null, null, null, null],
  );
  const change = await context.request.post(origin + "/test-next-account");
  assert.equal(change.status(), 204);
  await page.getByTestId("gateway-signed-out").getByRole("button").click();
  await expect(page.getByTestId("gateway-space-unavailable")).toBeVisible();
  await expect(page.locator("body")).not.toContainText("First account only");
  await expect(action("Create a group")).toHaveCount(0);
  await hold();
  await other.goto(personal + "?backend=https%3A%2F%2Fcustom.invalid");
  await expect(other.getByTestId("gateway-space-unavailable")).toBeVisible();
  await expect(other.locator("body")).not.toContainText("First account only");
  const secondSession = await context.request.get(origin + "/auth/session");
  assert.equal((await secondSession.json()).subject, "user-2");
  assert.deepEqual([...unexpected], []);
} finally {
  await context.close();
  await browser.close();
}
