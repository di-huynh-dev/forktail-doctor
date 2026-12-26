import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "tests",
  workers: 1,
  use: { channel: process.env.DOCTOR_BROWSER || undefined, viewport: { width: 1360, height: 900 } },
});
