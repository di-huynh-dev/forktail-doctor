import { httpClient } from "@doctor/api-client";
import type {
  Changes,
  CoverageRow,
  FindingRow,
  Outcome,
  SavedCheck,
  Step,
  Transition,
} from "@doctor/types";
import { expect, it } from "vitest";
import {
  actionKey,
  belongsToStep,
  causeText,
  changeText,
  coverageLabel,
  fixText,
  gap,
  gapRow,
  gapTexts,
  inputText,
  link,
  reportText,
  reviewRows,
  savedText,
  severityOrder,
  span,
  time,
  toolsOf,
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
it("names every report behind a count, also one that did not finish", () => {
  const at = "2026-01-02T00:00:00Z";
  const report = { run_id: "run-1", tool: "Semgrep", scope: "web", at };
  expect(reportText({ ...report, state: "checked" })).toBe(`Semgrep, web, ${time(at)}`);
  expect(reportText({ ...report, state: "failed" })).toBe(`Semgrep, web, ${time(at)}, Failed`);
  expect(reportText({ ...report, state: "incomplete" })).toBe(
    `Semgrep, web, ${time(at)}, Partly checked`,
  );
});
it("names every area without a usable check", () => {
  const row = (values: Partial<CoverageRow>) =>
    ({ state: "checked", scope: "web", is_old: false, ...values }) as CoverageRow;
  const coverage = [
    row({ category: "dependencies" }),
    row({ category: "dependencies", scope: "worker", state: "not_scanned" }),
    row({ category: "secrets", is_old: true }),
    row({ category: "container", state: "not_scanned", scope: null }),
    row({ category: "infrastructure", state: "excluded", scope_state: "excluded" }),
    row({ category: "source_security", state: "failed" }),
  ];
  expect(gapTexts(coverage)).toEqual([
    "Dependencies / worker: Not scanned",
    "Secrets / web: Report expired",
    "Containers: Not scanned",
    "Source code / web: Failed",
  ]);
});
it("never describes an absent finding as fixed or resolved", () => {
  const changes: Changes = {
    new: 1,
    reopened: 0,
    still_reported: 2,
    absent_in_comparable: 3,
    resolved: 3,
    no_longer_reported: 4,
    data_changed: 0,
  };
  expect(changeText(changes)).toBe(
    "1 new · 0 reopened · 2 still reported · 3 absent in a comparable report · 4 absent, not comparable",
  );
});
it("says when advisory data and not a fix made a finding go away", () => {
  const changes = { new: 0, reopened: 0, still_reported: 0, absent_in_comparable: 0, resolved: 0 };
  expect(changeText({ ...changes, no_longer_reported: 3, data_changed: 2 })).toMatch(
    /1 absent, not comparable · 2 gone because advisory data changed$/,
  );
  const change = { change: "no_longer_matched", causes: ["advisory_data"] } as Transition;
  expect(causeText({ ...change, data_event: "withdrawn" })).toContain("not a fix");
  expect(causeText({ ...change, data_event: "omitted" })).toContain("not a fix");
  expect(causeText({ ...change, causes: ["inventory"], data_event: null })).toBe("Changed by inventory");
});
it("keeps a missing assessment apart from a zero result and unknown times apart from zero", () => {
  const check = { scope: "web", state: "unavailable", details: null } as SavedCheck;
  expect(savedText(check)).toBe("web · Not assessed · No result");
  const details = { counts: { affected: 0 } } as SavedCheck["details"];
  expect(savedText({ ...check, state: "stale", details })).toBe("web · Stale · 0 affected");
  expect([null, 0, 3600, 7200 * 2].map(span)).toEqual(["unknown", "0 min", "60 min", "4 hours"]);
});
it("shows a known problem together with what could not be checked", () => {
  const row = {
    name: "left",
    version: "1.0.0",
    raw_version: "1.0.0",
    state: "affected",
    gap: "advisory_unreadable",
    gaps: ["advisory_unreadable"],
    source: "registry",
    source_host: null,
    entries: [{ pattern: "left@^1", line: 4 }],
    unread: [{ ids: ["GHSA-1"], reason: "range_invalid" }],
  } as unknown as Outcome;
  const shown = gapRow(row);
  expect(shown.title).toBe("left 1.0.0 · Affected, check not complete");
  expect(shown.reasons).toEqual([
    "An advisory for it could not be read",
    "GHSA-1: a version range is invalid",
  ]);
  expect(shown.origin).toBe("Registry · lockfile line 4");
  const raw = { ...row, version: null, raw_version: "1.02.3", state: "unresolved" } as Outcome;
  expect(gapRow(raw).title).toBe('left "1.02.3" · Not compared');
  const old = { ...raw, raw_version: null, source: null, gaps: [], entries: [], unread: [] } as Outcome;
  expect(gapRow(old)).toEqual({
    title: "left unknown version · Not compared",
    reasons: ["An advisory for it could not be read"],
    origin: "Source unknown",
  });
});
it("tells a missing fix apart from an unknown one", () => {
  const row = { fixes: [], fix: null } as unknown as FindingRow;
  expect(fixText(row)).toBeNull();
  expect(fixText({ ...row, fix: "unavailable" })).toBe("The advisory lists no fixed version");
  expect(fixText({ ...row, fixes: ["2.0.0"], fix: "available" })).toBe("2.0.0");
});
it("shows one problem once and keeps the finding of each tool", () => {
  const row = (id: string, review_key: string, tool: string, is_open = true) =>
    ({ id, review_key, tool, is_open }) as FindingRow;
  const rows = reviewRows([row("a", "k", "One", false), row("b", "k", "Two"), row("c", "c", "One")]);
  expect(rows.map((each) => [each.id, each.twins.map((twin) => twin.id), toolsOf(each)])).toEqual([
    ["b", ["a"], "Two + One"],
    ["c", [], "One"],
  ]);
});
it("keeps an unknown input apart from a different one", () => {
  const input = { input: "advisory_data", doctor: null, other: null } as const;
  expect([true, false, null].map((is_same) => inputText({ ...input, is_same }))).toEqual([
    "Advisory data same",
    "Advisory data different",
    "Advisory data unknown",
  ]);
});
