import { httpClient } from "@doctor/api-client";
import type { CoverageRow } from "@doctor/types";
import { expect, it } from "vitest";
import { coverageLabel, gap, link } from "./model";

it("distinguishes advisory age from report age and scope exclusions", () => {
  const stale = { state: "incomplete", data_freshness: "stale", is_old: false } as CoverageRow;
  expect(coverageLabel(stale)).toBe("Advisory data expired");
  expect(coverageLabel({ ...stale, data_freshness: "unknown" })).toBe("Advisory age unknown");
  expect(coverageLabel({ ...stale, data_freshness: "current", is_old: true })).toBe("Report expired");
  expect(gap(stale)).toBe(true);
  expect(gap({ ...stale, scope_state: "excluded" })).toBe(false);
});
it("preserves reserved characters in finding links", () => {
  const hash = link("issues", "prj-abc", { q: "@a/b?x&y#z" });
  expect(new URLSearchParams(hash.split("?")[1]).get("q")).toBe("@a/b?x&y#z");
});
it("rejects malformed project IDs before fetching", async () => {
  await expect(httpClient.report("../")).rejects.toThrow("Invalid project");
});
it("delegates desktop report reads to the injected IPC transport", async () => {
  const { desktopClient } = await import("@doctor/api-client");
  const calls: unknown[] = [];
  const api = desktopClient(async <T>(name: string, args?: Record<string, unknown>) => {
    calls.push([name, args]);
    return {} as T;
  });
  await api.projects();
  await api.report("prj-123");
  expect(calls).toEqual([
    ["doctor_projects", undefined],
    ["doctor_report", { id: "prj-123" }],
  ]);
});
