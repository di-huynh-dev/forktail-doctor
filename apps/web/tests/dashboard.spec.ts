import { expect, test } from "@playwright/test";
import { sandbox } from "./sandbox";

test("the embedded dashboard navigates saved evidence without external requests", async ({ page }) => {
  const { url, close } = await sandbox();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  page.on("request", (req) => {
    if (new URL(req.url()).origin !== url.origin) errors.push("Unexpected external request");
  });
  try {
    await page.goto(url.href);
    await expect(page.getByText("Open findings")).toBeVisible();
    await expect(page.getByText("1/2 usable")).toBeVisible();
    await expect(page.getByText(/Counted from Example, web, /)).toBeVisible();
    await expect(page.getByText(/Gaps: .*Source code \/ worker: Not scanned/)).toBeVisible();
    await page
      .getByRole("navigation")
      .getByRole("link", { name: /Fix Center/ })
      .click();
    await page.getByRole("button", { name: /Needs review/ }).click();
    await page.getByLabel("Search actions").fill("sample-3");
    await expect(page.getByText(/1 of 7 actions/)).toBeVisible();
    await page.getByRole("link", { name: /Review route permissions/ }).click();
    await expect(page.getByText("1 of 7 findings")).toBeVisible();
    await page.reload();
    await expect(page.getByText("1 of 7 findings")).toBeVisible();
    await page.getByRole("link", { name: "Overview", exact: true }).click();
    await page.getByRole("link", { name: "View findings" }).click();
    await expect(page.getByText("7 of 7 findings")).toBeVisible();
    await expect(page.getByText("<b>Sample markup</b>")).toBeVisible();
    await page.getByLabel("Search findings").fill("route permissions");
    await expect(page.getByText("1 of 7 findings")).toBeVisible();
    await page.reload();
    await page.getByRole("button", { name: /Review route permissions/ }).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer.getByText(/cannot be marked as fixed yet/)).toBeVisible();
    await expect(drawer.getByLabel("Decision").locator("option")).toHaveCount(3);
    await drawer.getByLabel("Decision").selectOption("accepted-risk");
    await expect(drawer.locator("code")).toContainText("--expires");
    await page.keyboard.press("Escape");
    await expect(drawer).toHaveCount(0);
    await page.getByRole("link", { name: "Coverage", exact: true }).click();
    await expect(page.getByText("Source code / worker")).toBeVisible();
    await page.getByRole("button", { name: "Use light theme" }).click();
    await page.keyboard.press("Control+k");
    await drawer.getByRole("textbox").fill("history");
    await page.keyboard.press("Enter");
    await expect(page.getByText("Check history")).toBeVisible();
    await expect(page.getByText("0 absent in a comparable report").first()).toBeVisible();
    await expect(page.getByText(/resolved/i)).toHaveCount(0);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByRole("link", { name: "Projects" }).click();
    await page.getByLabel("Reported severity").selectOption("missing");
    await expect(page.getByText("1 of 2")).toBeVisible();
    await expect(page.getByText(/Gaps: .*Dependencies \/ worker: Not scanned/)).toBeVisible();
    await page.getByRole("link", { name: /worker/ }).click();
    await expect(page.getByText("0/1 usable")).toBeVisible();
    await expect(page.getByText("No evidence")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    expect(errors).toEqual([]);
  } finally {
    await close();
  }
});
