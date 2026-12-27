import { httpClient } from "@doctor/api-client";
import type { CoverageRow, FindingRow, Step } from "@doctor/types";
import { expect, it } from "vitest";
import { actionKey, belongsToStep, coverageLabel, gap, link, severityOrder } from "./model";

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

it("selects only the exact open package action across versions and parents", () => {
  const step = {
    kind: "update_package",
    subject: "lib",
    installed: "1",
    brought_in_by: "parent",
    findings: ["a"],
  } as Step;
  const row = {
    is_open: true,
    category: "dependencies",
    package: "lib",
    installed: "1",
    brought_in_by: "parent",
    id: "a",
  } as FindingRow;
  expect(belongsToStep(row, step)).toBe(true);
  for (const change of [
    { package: "lib-utils" },
    { installed: "2" },
    { brought_in_by: "other" },
    { is_open: false },
    { id: "b" },
  ]) {
    expect(belongsToStep({ ...row, ...change }, step)).toBe(false);
  }
  expect(actionKey({ ...step, installed: "2" })).not.toBe(actionKey(step));
});
it("ranks reported severity before volume and keeps missing evidence distinct", () => {
  const zero = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  const critical = { ...zero, critical: 1 };
  const high = { ...zero, high: 50 };
  expect([null, zero, high, critical].sort(severityOrder)).toEqual([critical, high, zero, null]);
});
