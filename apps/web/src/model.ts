import type {
  AssessmentState,
  Category,
  Changes,
  CountedReport,
  Counts,
  CoverageRow,
  Crosscheck,
  FindingRow,
  Outcome,
  OutcomeCounts,
  PackageSource,
  SavedCheck,
  Severity,
  Step,
  Transition,
} from "@doctor/types";
export const levels: Severity[] = ["critical", "high", "medium", "low", "info", "unknown"];
export const categories: Record<Category, string> = {
  dependencies: "Dependencies",
  source_security: "Source code",
  secrets: "Secrets",
  container: "Containers",
  infrastructure: "Infrastructure",
  unknown: "Other",
  code_quality: "Code quality",
};
const labels: Record<string, string> = {
  ...categories,
  unknown: "Unrated",
  verified_fixed: "Verified fixed",
  ignored_by_tool: "Ignored by tool",
  development: "Development only",
  unconfirmed: "Checked, not confirmed",
  incomplete: "Partly checked",
  not_evaluated: "Outside policy",
  unknown_age: "Unknown data age",
  unavailable: "Not assessed",
};
export function label(value: string) {
  const known = Object.hasOwn(labels, value) ? labels[value] : undefined;
  return known ?? value.charAt(0).toUpperCase() + value.slice(1).replaceAll("_", " ");
}
export const time = (at?: string | null) =>
  at
    ? new Date(at).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" })
    : "No checks yet";
export const total = (counts?: Counts | null) =>
  levels.reduce((sum, key) => sum + (counts?.[key] ?? 0), 0);
export function coverageLabel(row: CoverageRow) {
  if (row.scope_state) return label(row.scope_state);
  if (row.state === "failed") return "Failed";
  if (row.data_freshness === "stale") return "Advisory data expired";
  if (row.data_freshness === "unknown") return "Advisory age unknown";
  if (row.is_old) return "Report expired";
  return label(row.state);
}
export function gap(row: CoverageRow) {
  return (
    !row.scope_state &&
    (row.is_old || ["not_scanned", "failed", "incomplete", "unconfirmed"].includes(row.state))
  );
}
export const gapTexts = (coverage: CoverageRow[]) =>
  coverage
    .filter(gap)
    .map(
      (row) => `${categories[row.category]}${row.scope ? ` / ${row.scope}` : ""}: ${coverageLabel(row)}`,
    );
export const reportText = (report: CountedReport) =>
  [report.tool, report.scope, time(report.at), report.state !== "checked" && label(report.state)]
    .filter(Boolean)
    .join(", ");
export function shorten(values: string[], limit = 3) {
  const rest = values.length - limit;
  return values.slice(0, limit).join(" · ") + (rest > 0 ? ` · and ${rest} more` : "");
}
export const changeText = (changes: Changes) =>
  [
    `${changes.new} new`,
    `${changes.reopened} reopened`,
    `${changes.still_reported} still reported`,
    `${changes.absent_in_comparable} absent in a comparable report`,
    `${changes.no_longer_reported - changes.data_changed} absent, not comparable`,
    changes.data_changed > 0 && `${changes.data_changed} gone because advisory data changed`,
  ]
    .filter(Boolean)
    .join(" · ");
export const timeOr = (at: string | null) => (at ? time(at) : "unknown");
export const hours = (value: number | null) =>
  value === null ? "unknown" : `${value} ${value === 1 ? "hour" : "hours"}`;
export function span(seconds: number | null) {
  if (seconds === null) return "unknown";
  const minutes = Math.round(seconds / 60);
  return minutes < 120 ? `${minutes} min` : hours(Math.round(minutes / 60));
}
export const outcomeText = (counts: OutcomeCounts) =>
  [
    `${counts.assessed} of ${counts.components} packages compared`,
    `${counts.affected} affected`,
    `${counts.not_affected} not affected`,
    `${counts.unresolved} not compared`,
    counts.incomplete > counts.unresolved &&
      `${counts.incomplete - counts.unresolved} affected with unread advisories`,
  ]
    .filter(Boolean)
    .join(" · ");
const gapNames: Record<string, string> = {
  name_unreadable: "The package name could not be read",
  other_source: "It does not come from the registry, so registry advisories do not apply",
  version_missing: "The lockfile gives no version",
  version_unreadable: "The version is not valid SemVer",
  advisory_unreadable: "An advisory for it could not be read",
};
const unreadNames: Record<string, string> = {
  range_invalid: "a version range is invalid",
  range_type_unknown: "the range type is not supported",
  version_list_invalid: "the version list is invalid",
  no_versions: "it names no versions",
};
const sources: Record<PackageSource, string> = {
  registry: "Registry",
  git: "Git",
  url: "Web address",
  file: "Local file",
  link: "Local link",
  other: "Another source",
};
export const severitySources: Record<string, string> = {
  advisory_database: "Advisory database",
  cvss_vector: "Calculated from the CVSS vector",
  tool: "The reporting tool",
};
export function gapRow(row: Outcome) {
  const version = row.version ?? (row.raw_version ? `"${row.raw_version}"` : "unknown version");
  const lines = [...new Set(row.entries.map((entry) => entry.line))];
  const gaps = row.gaps.length ? row.gaps : row.gap ? [row.gap] : [];
  return {
    title: [
      `${row.name ?? "Unknown package"} ${version}`,
      row.state === "affected" ? "Affected, check not complete" : "Not compared",
    ].join(" · "),
    reasons: [
      ...gaps.map((gap) => gapNames[gap] ?? label(gap)),
      ...row.unread.map(
        (unread) => `${unread.ids.join(", ")}: ${unreadNames[unread.reason] ?? label(unread.reason)}`,
      ),
    ],
    origin: [
      row.source
        ? `${sources[row.source] ?? label(row.source)}${row.source_host ? ` (${row.source_host})` : ""}`
        : "Source unknown",
      lines.length > 0 && `lockfile line ${shorten(lines.map(String), 5)}`,
    ]
      .filter(Boolean)
      .join(" · "),
  };
}
const inputs: Record<Crosscheck["alignment"][number]["input"], string> = {
  revision: "Revision",
  scope: "Scope",
  advisory_data: "Advisory data",
  lockfile: "Lockfile",
};
export const inputText = ({ input, is_same }: Crosscheck["alignment"][number]) =>
  `${inputs[input]} ${is_same === null ? "unknown" : is_same ? "same" : "different"}`;
export type ReviewRow = FindingRow & { twins: FindingRow[] };
export function reviewRows(rows: FindingRow[]): ReviewRow[] {
  const groups = new Map<string, FindingRow[]>();
  for (const row of rows) groups.set(row.review_key, [...(groups.get(row.review_key) ?? []), row]);
  return [...groups.values()].flatMap((group) => {
    const main = group.find((row) => row.is_open) ?? group[0];
    return main ? [{ ...main, twins: group.filter((row) => row !== main) }] : [];
  });
}
export const problemKeys = (rows: FindingRow[]) => new Map(rows.map((row) => [row.id, row.review_key]));
export const problemsIn = (step: Step, keys: ReturnType<typeof problemKeys>) =>
  new Set(step.findings.map((id) => keys.get(id) ?? id)).size;
export const toolsOf = (row: ReviewRow) =>
  [...new Set([row, ...row.twins].map((each) => each.tool))].join(" + ");
export const fixText = (row: FindingRow) =>
  row.fixes.length
    ? row.fixes.join(", ")
    : row.fix === "unavailable"
      ? "The advisory lists no fixed version"
      : null;
export const savedTone = (state: AssessmentState) =>
  state === "fresh" ? "ok" : state === "unavailable" ? "muted" : "medium";
export const savedText = (check: SavedCheck) =>
  [
    check.scope,
    label(check.state),
    check.details ? `${check.details.counts.affected} affected` : "No result",
  ].join(" · ");
const dataEvents = {
  added: "The advisory is new in the data",
  corrected: "The advisory was corrected in the data",
  withdrawn: "The advisory was withdrawn. This is not a fix",
  omitted: "The advisory is missing from the newer data. This is not a fix",
};
const changeNames: Record<string, string> = {
  no_longer_matched: "No longer matched",
  absent_from_comparable: "Package no longer affected",
  unverified: "Not confirmed",
};
export const transitionText = (change: Transition) =>
  [
    changeNames[change.change] ?? label(change.change),
    [change.package?.text, change.version?.text].filter(Boolean).join(" "),
    change.title.text,
  ].join(" · ");
export function causeText(change: Transition) {
  if (change.data_event) return dataEvents[change.data_event];
  const names = change.causes.map((cause) => label(cause).toLowerCase());
  return names.length ? `Changed by ${names.join(" and ")}` : "";
}
export function stepTitle(step: Step) {
  const subject = [step.subject, step.installed].filter(Boolean).join(" ");
  if (step.kind === "update_package") {
    if (!step.target) return `Replace or review ${subject}`;
    return (
      "Update " +
      subject +
      " to " +
      (step.target.version
        ? `${step.target.version} or later`
        : `a version later than ${step.target.later_than}`)
    );
  }
  if (step.kind === "remove_secret") return `Revoke and remove the secret reported by ${subject}`;
  if (step.kind === "check_public_key") return `Check the public key reported by ${subject}`;
  return `Review ${subject}`;
}
export function stepNotes(step: Step) {
  return [
    step.dependency_use !== "unknown" && label(step.dependency_use),
    step.brought_in_by && step.brought_in_by !== step.subject && `Via ${step.brought_in_by}`,
    step.exposed_at && `${step.exposed_at} opens the development server to the network`,
    step.target?.is_major && "May include breaking changes",
    step.target?.source === "outside_affected_range" &&
      "Inferred from the affected range. Confirm release availability.",
    step.kind === "update_package" &&
      step.without_target > 0 &&
      `No reported fix for ${step.without_target} result(s)`,
    step.kind === "check_public_key" &&
      "Check the provider's restrictions before revoking a public key.",
    ...step.advisories.slice(0, 3),
    ...step.places.slice(0, 3),
  ]
    .filter(Boolean)
    .join(" · ");
}
export const filters = ["severity", "category", "status", "change", "use"] as const;
export function matches(row: FindingRow, params: URLSearchParams) {
  if (params.get("active") === "1" && !row.is_open) return false;
  if (filters.some((key) => params.get(key) && row[key] !== params.get(key))) return false;
  const q = params.get("q")?.trim().toLowerCase();
  return (
    !q ||
    [
      row.title,
      row.package,
      row.rule,
      row.place,
      row.installed,
      row.brought_in_by,
      row.scope,
      row.tool,
      ...row.advisories,
    ]
      .join("\n")
      .toLowerCase()
      .includes(q)
  );
}
export function link(view: string, project: string, values: Record<string, string> = {}) {
  const params = new URLSearchParams(values);
  if (project) params.set("project", project);
  return `#${view}${params.size ? `?${params}` : ""}`;
}

// Identify a saved action by the SDK grouping fields, never by a fuzzy package search.
export function actionKey(s: Step) {
  return JSON.stringify([s.kind, s.subject, s.installed, s.brought_in_by]);
}
export function actionLink(project: string, s: Step) {
  return link("issues", project, { action: actionKey(s), active: "1" });
}
export function belongsToStep(row: FindingRow, s: Step) {
  if (!row.is_open || !s.findings.includes(row.id)) return false;
  if (s.kind === "update_package")
    return (
      row.category === "dependencies" &&
      row.package === s.subject &&
      row.installed === s.installed &&
      (row.brought_in_by === null || row.brought_in_by === s.brought_in_by)
    );
  return row.rule === s.subject;
}
export function severityOrder(a: Counts | null, b: Counts | null) {
  if (!a || !b) return Number(!!b) - Number(!!a);
  for (const k of levels) if (a[k] !== b[k]) return b[k] - a[k];
  return 0;
}
