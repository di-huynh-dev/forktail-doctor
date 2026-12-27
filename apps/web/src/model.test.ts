import { httpClient } from "@doctor/api-client";
import type { Changes, CoverageRow, FindingRow, Step } from "@doctor/types";
import { expect, it } from "vitest";
import {
  actionKey,
  basis,
  belongsToStep,
  changeText,
  coverageLabel,
  gap,
  link,
  severityOrder,
} from "./model";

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
it("names the reports behind a count and every area without a usable check", () => {
  const row = (values: Partial<CoverageRow>) =>
    ({ state: "checked", scope: "web", tool: null, at: null, is_old: false, ...values }) as CoverageRow;
  const at = "2026-01-02T00:00:00Z";
  const coverage = [
    row({ category: "dependencies", tool: "npm audit", at }),
    row({ category: "dependencies", scope: "worker", state: "not_scanned" }),
    row({ category: "secrets", tool: "Gitleaks", at, is_old: true }),
    row({ category: "container", state: "not_scanned", scope: null }),
    row({ category: "infrastructure", state: "excluded", scope_state: "excluded" }),
    row({ category: "source_security", tool: "Semgrep", at, state: "failed" }),
  ];
  const found = basis(coverage);
  expect(found.reports.map((r) => [r.tool, r.scope])).toEqual([
    ["npm audit", "web"],
    ["Gitleaks", "web"],
  ]);
  expect(found.gaps).toEqual([
    "Dependencies / worker: Not scanned",
    "Secrets / web: Report expired",
    "Containers: Not scanned",
    "Source code / web: Failed",
  ]);
  expect(basis([])).toEqual({ reports: [], gaps: [] });
});
it("never describes an absent finding as fixed or resolved", () => {
  const changes: Changes = {
    new: 1,
    reopened: 0,
    still_reported: 2,
    absent_in_comparable: 3,
    resolved: 3,
    no_longer_reported: 4,
  };
  expect(changeText(changes)).toBe(
    "1 new · 0 reopened · 2 still reported · 3 absent in a comparable report · 4 absent, not comparable",
  );
});
