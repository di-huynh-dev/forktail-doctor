import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { sandbox } from "./sandbox";

const problem = (id: string, version: string) => ({
  id,
  aliases: [`CVE-2099-${id.slice(-4)}`],
  summary: `Synthetic problem ${id}`,
  database_specific: { severity: "HIGH" },
  affected: [
    {
      package: { ecosystem: "npm", name: "left" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: version }] }],
    },
  ],
});
const shared = problem("GHSA-aaaa-bbbb-0001", "2.0.0");
const extra = problem("GHSA-aaaa-bbbb-0002", "1.0.0");
const groups = [shared, extra].map(({ id, aliases }) => ({ ids: [id], aliases, max_severity: "" }));

test("a problem found by two tools is shown once and their differences are explained", async ({
  page,
}) => {
  const { url, close } = await sandbox((run, root) => {
    const shop = join(root, "shop");
    const file = (name: string) => join(root, name);
    const write = (name: string, value: unknown) => writeFileSync(file(name), JSON.stringify(value));
    const common = ["--data-dir", join(root, "data"), "--project", shop];
    const place = ["--scope", "web", "--revision", "a".repeat(40)];
    mkdirSync(shop);
    writeFileSync(join(shop, "yarn.lock"), '# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version "1.5.0"\n');
    write("shop/package.json", { dependencies: { left: "^1.0.0" } });
    const records = [shared, extra];
    const sha256 = createHash("sha256").update(JSON.stringify(records)).digest("hex");
    const published_at = new Date(Date.now() - 3600000).toISOString();
    write("set.json", records);
    const info = { schema_version: 1, source: "local", format: "osv-json", ecosystem: "npm" };
    write("info.json", { ...info, sha256, complete: true, published_at });
    const lock = ["--lockfile", join(shop, "yarn.lock"), "--advisories", file("set.json")];
    try {
      run("assess", "--save", ...place, ...lock, "--info", file("info.json"), ...common);
    } catch (error) {
      if ((error as { status?: number }).status !== 3) throw error;
    }
    const found = { package: { name: "left", version: "1.5.0", ecosystem: "npm" }, groups };
    const source = { path: "yarn.lock", type: "lockfile" };
    write("osv.json", { results: [{ source, packages: [{ ...found, vulnerabilities: records }] }] });
    const ended = { schema_version: 1, tool_version: "2.8.1", exit_code: 1, ecosystems: ["npm"] };
    write("run.json", { ...ended, lists_all_packages: true });
    const acquired_at = new Date(Date.now() - 1000).toISOString();
    write("data.json", { source: "local", revision: `sha256:${sha256}`, published_at, acquired_at });
    const report = ["--format", "osv-scanner", "--input", file("osv.json"), "--confirm-complete"];
    const stated = ["--run-info", file("run.json"), "--data-info", file("data.json")];
    run("import", ...report, ...stated, ...place, ...common);
  });
  try {
    await page.goto(url.href);
    await page.getByRole("link", { name: "Projects" }).click();
    await page.getByRole("link", { name: /^web · Fresh · 1 affected/ }).click();
    const check = page.getByRole("article", { name: "Comparison for web" });
    await expect(check.getByText("Same inputs")).toBeVisible();
    await expect(check.getByText("Findings · 1 in both · 0 only from Doctor · 1 only")).toBeVisible();
    await expect(check.getByText(/Advisory interpretation: Doctor read the affected/)).toBeVisible();
    await expect(check.getByText("Exit code 1 · Findings reported")).toBeVisible();
    await expect(page.getByRole("link", { name: "Findings 2", exact: true })).toBeVisible();
    await page.getByRole("link", { name: "See the affected packages" }).click();
    await expect(page.getByRole("row", { name: /left/ })).toHaveCount(2);
    const row = page.getByRole("button", { name: /Forktail Doctor \+ OSV-Scanner/ });
    await expect(row).toHaveCount(1);
    await row.click();
    await expect(page.getByRole("heading", { name: "Also reported by" })).toBeVisible();
    await expect(page.getByText("Advisory database")).toBeVisible();
    await page.getByRole("button", { name: /^OSV-Scanner/ }).click();
    await expect(page.getByRole("button", { name: /^Forktail Doctor/ })).toBeVisible();
    await page.keyboard.press("Escape");
    await page.getByRole("link", { name: "Fix Center" }).click();
    await expect(page.getByRole("link", { name: /^left 1.5.0 → 2.0.0 .* 2 findings$/ })).toHaveCount(1);
    await page.getByRole("link", { name: "Overview" }).click();
    await expect(page.getByText("0 set aside · 2 findings in latest reports")).toBeVisible();
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  } finally {
    await close();
  }
});
