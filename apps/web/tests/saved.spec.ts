import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { sandbox } from "./sandbox";

const advisory = {
  id: "GHSA-aaaa-bbbb-0001",
  aliases: ["CVE-2099-0001"],
  summary: "Synthetic problem",
  database_specific: { severity: "HIGH" },
  affected: [
    {
      package: { ecosystem: "npm", name: "left" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }],
    },
  ],
};

test("saved assessments show their data, gaps and changes", async ({ page }) => {
  const { url, close } = await sandbox((run, root) => {
    const shop = join(root, "shop");
    const file = (name: string) => join(root, name);
    const common = ["--data-dir", join(root, "data"), "--project", shop];
    mkdirSync(shop);
    writeFileSync(
      join(shop, "yarn.lock"),
      '# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version "1.5.0"\n\nright@^1.0.0:\n  resolved "https://example.com/right.tgz"\n\n"left@file:../left":\n  version "1.5.0"\n',
    );
    writeFileSync(
      join(shop, "package.json"),
      JSON.stringify({ dependencies: { left: "^1.0.0", right: "^1.0.0" } }),
    );
    const parts = ["dependencies=web", "dependencies=admin"];
    run(
      "scope",
      "set",
      ...parts.flatMap((part) => ["--unit", part, "--allow-assessment", part]),
      ...common,
    );
    const save = (records: unknown[], hours: number) => {
      const text = JSON.stringify(records);
      writeFileSync(file("set.json"), text);
      const info = {
        schema_version: 1,
        source: "local",
        format: "osv-json",
        ecosystem: "npm",
        sha256: createHash("sha256").update(text).digest("hex"),
        complete: true,
        published_at: new Date(Date.now() - hours * 3600000).toISOString(),
      };
      writeFileSync(file("info.json"), JSON.stringify(info));
      const words = ["assess", "--save", "--scope", "web", "--lockfile", join(shop, "yarn.lock")];
      try {
        run(...words, "--advisories", file("set.json"), "--info", file("info.json"), ...common);
      } catch (error) {
        const code = (error as { status?: number }).status;
        if (code !== 3 && code !== 4) throw error;
      }
    };
    save([advisory], 3);
    save([{ ...advisory, withdrawn: "2026-01-01T00:00:00Z" }], 2);
    run("monitor", "add-assessment", "--source", "local", ...common);
  });
  try {
    await page.goto(url.href);
    await page.getByRole("link", { name: "Projects" }).click();
    await expect(page.getByText("admin · Not assessed · No result")).toBeVisible();
    await page.getByRole("link", { name: "web · Partly checked · 0 affected" }).click();
    const saved = page.getByRole("article", { name: "Saved assessment of web" });
    await expect(saved).toHaveAttribute("aria-current", "true");
    await expect(
      saved.getByText("1 of 3 packages compared · 0 affected · 1 not affected · 2 not compared"),
    ).toBeVisible();
    await expect(saved.getByText(/right unknown version · Not compared/)).toBeVisible();
    await expect(saved.getByText("The lockfile gives no version")).toBeVisible();
    await expect(saved.getByText("left 1.5.0 · Not compared")).toBeVisible();
    await expect(saved.getByText("Local file · lockfile line 10")).toBeVisible();
    await expect(saved.getByText(/Age 2 hours, limit 24 hours/)).toBeVisible();
    await expect(saved.getByText(/withdrawn. This is not a fix/)).toBeVisible();
    await expect(saved.getByText("Counts in the gate")).toBeVisible();
    const missing = page.getByRole("article", { name: "Saved assessment of admin" });
    await expect(missing.getByText(/This is not a zero result/)).toBeVisible();
    await expect(page.getByText("Not scheduled").first()).toBeVisible();
    await page.getByRole("link", { name: "Projects" }).click();
    await page.getByRole("link", { name: "0 reported in shop, see the evidence" }).click();
    await expect(saved).toBeVisible();
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  } finally {
    await close();
  }
});
