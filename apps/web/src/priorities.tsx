import type { ProjectSummary, Report, Step } from "@doctor/types";
import { Badge, Panel } from "@doctor/ui";
import {
  ArrowRight,
  ChevronRight,
  FolderGit2,
  GitBranch,
  PackageOpen,
  ShieldQuestion,
  TriangleAlert,
} from "lucide-react";
import { useState } from "react";
import { Basis } from "./basis";
import {
  actionKey,
  actionLink,
  categories,
  label,
  levels,
  link,
  problemKeys,
  problemsIn,
  savedText,
  savedTone,
  severityOrder,
  stepTitle,
  time,
  total,
} from "./model";

export function Projects({ projects }: { projects: ProjectSummary[] }) {
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState("severity");
  const [filter, setFilter] = useState("");
  const rows = projects.filter(
    (p) =>
      [p.name, p.id].join(" ").toLowerCase().includes(search.trim().toLowerCase()) &&
      (!filter ||
        (filter === "missing" ? !p.reported : levels.some((k) => k === filter && p.reported?.[k]))),
  );
  if (sort === "severity") rows.sort((a, b) => severityOrder(a.reported, b.reported));
  if (sort === "name") rows.sort((a, b) => a.name.localeCompare(b.name));
  return (
    <div className="stack">
      <div className="filters">
        <input
          className="grow"
          aria-label="Filter projects"
          placeholder="Find a project by name or ID"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="Reported severity"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          <option value="">All reports</option>
          {levels.map((k) => (
            <option key={k} value={k}>
              {label(k)}
            </option>
          ))}
          <option value="missing">No evidence</option>
        </select>
        <select aria-label="Project order" value={sort} onChange={(e) => setSort(e.target.value)}>
          <option value="severity">Highest severity</option>
          <option value="recent">Last checked</option>
          <option value="name">Project name</option>
        </select>
      </div>
      <Panel
        title="Local projects"
        action={
          <span className="muted">
            {rows.length} of {projects.length}
          </span>
        }
      >
        {rows.map((p) => (
          <div key={p.id} className="row project-entry">
            <a className="grow" href={link("overview", p.id)}>
              <FolderGit2 />
              <div>
                <strong>{p.name}</strong>
                <small>
                  {time(p.checked_at)} · {p.id}
                </small>
                <Basis counted={p.counted} coverage={p.coverage} />
              </div>
            </a>
            <div className="flex flex-wrap items-center gap-2">
              {!p.reported ? (
                <Badge>No evidence</Badge>
              ) : !total(p.reported) ? (
                <a
                  href={link("coverage", p.id)}
                  aria-label={`0 reported in ${p.name}, see the evidence`}
                >
                  <Badge>0 reported</Badge>
                </a>
              ) : (
                levels.map((k) =>
                  p.reported?.[k] ? (
                    <a key={k} href={link("issues", p.id, { severity: k })}>
                      <Badge tone={k}>
                        {label(k)} {p.reported[k]}
                      </Badge>
                    </a>
                  ) : null,
                )
              )}
              {!!p.set_aside && <Badge>{p.set_aside} set aside</Badge>}
              {p.saved.map((check) => (
                <a
                  key={check.scope}
                  href={link("coverage", p.id, {
                    category: "dependencies",
                    ...(check.details && { run: check.details.run_id }),
                  })}
                >
                  <Badge tone={savedTone(check.state)}>{savedText(check)}</Badge>
                </a>
              ))}
            </div>
            <a className="action" href={link("fixes", p.id)}>
              Fix Center <ArrowRight />
            </a>
          </div>
        ))}
        {!rows.length && <p className="empty">No matching projects.</p>}
        <footer>
          Counts add up the latest report of each tool and scope, including set-aside findings. The same
          issue reported by two tools counts twice. A zero says nothing about the listed gaps.
        </footer>
      </Panel>
    </div>
  );
}

function targetLabel(step: Step) {
  if (!step.target) return "Review manually";
  return step.target.source === "reported_fix" ? "Reported fix" : "Inferred version";
}

export function FixCenter({ report }: { report: Report }) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("All actions");
  const [sort, setSort] = useState("priority");
  const [group, setGroup] = useState(false);
  const steps = report.steps;
  const keys = problemKeys(report.findings);
  const filters: Record<string, (s: Step) => boolean> = {
    "All actions": () => true,
    "Reported fix": (s) => s.target?.source === "reported_fix",
    "Inferred version": (s) => s.target?.source === "outside_affected_range",
    "Breaking risk": (s) => !!s.target?.is_major,
    "Needs review": (s) => !s.target || s.without_target > 0,
  };
  const rows = steps.filter(
    (s) =>
      filters[filter]?.(s) &&
      [s.subject, s.brought_in_by, s.installed, s.target?.version, ...s.advisories, ...s.places]
        .join(" ")
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  );
  if (sort === "impact") rows.sort((a, b) => problemsIn(b, keys) - problemsIn(a, keys));
  if (sort === "severity") rows.sort((a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity));
  const groups = new Map<string, Step[]>();
  for (const step of rows) {
    const key = !group
      ? "Prioritized actions"
      : step.kind === "update_package"
        ? step.brought_in_by || "Unattributed packages"
        : categories[step.category];
    const bucket = groups.get(key) ?? [];
    bucket.push(step);
    groups.set(key, bucket);
  }
  const titles = new Map(report.findings.map((f) => [f.id, f.title]));
  return (
    <>
      <div className="fix-metrics">
        {Object.entries(filters).map(([name, test]) => (
          <button
            type="button"
            key={name}
            aria-pressed={filter === name}
            onClick={() => setFilter(name)}
          >
            <span>{name}</span>
            <strong>{steps.filter(test).length}</strong>
          </button>
        ))}
      </div>
      <div className="filters">
        <input
          className="grow"
          aria-label="Search actions"
          value={search}
          placeholder="Package, parent, advisory or path…"
          onChange={(e) => setSearch(e.target.value)}
        />
        <select aria-label="Action order" value={sort} onChange={(e) => setSort(e.target.value)}>
          <option value="priority">Doctor priority</option>
          <option value="impact">Most findings</option>
          <option value="severity">Highest severity</option>
        </select>
        <button type="button" className="button" aria-pressed={group} onClick={() => setGroup(!group)}>
          <GitBranch />
          Group by parent
        </button>
      </div>
      <div className="fix-caption">
        <span>
          {rows.length} of {steps.length} actions · Filters overlap. Suggested versions need
          compatibility checks.
        </span>
        <a className="action" href={link("coverage", report.project.id)}>
          Review coverage <ArrowRight />
        </a>
      </div>
      {!rows.length && (
        <div className="welcome">
          {!steps.length
            ? "No open actions in the available reports."
            : "No actions match these filters."}
          {!!steps.length && (
            <button
              type="button"
              className="button"
              onClick={() => {
                setSearch("");
                setFilter("All actions");
              }}
            >
              Clear filters
            </button>
          )}
        </div>
      )}
      {Array.from(groups, ([name, items]) => (
        <Panel
          key={name}
          title={name}
          action={
            <span className="muted">
              {items.length} {items.length === 1 ? "action" : "actions"}
            </span>
          }
        >
          {items.map((s) => {
            const pkg = s.kind === "update_package";
            const parent = s.brought_in_by !== s.subject && s.brought_in_by;
            const Icon = pkg ? PackageOpen : ShieldQuestion;
            const title = pkg
              ? s.subject
              : s.kind === "review_result" && s.findings.length === 1 && s.findings[0]
                ? titles.get(s.findings[0]) || stepTitle(s)
                : stepTitle(s);
            return (
              <a key={actionKey(s)} className="row fix-row" href={actionLink(report.project.id, s)}>
                <Icon />
                <div className="grow">
                  <div className="flex flex-wrap items-center gap-2">
                    <strong>{title}</strong>
                    {pkg && (
                      <code>
                        {s.installed ?? "Unknown"}
                        {s.target && <> → {s.target.version || `later than ${s.target.later_than}`}</>}
                      </code>
                    )}
                    {s.target?.is_major && (
                      <span className="warn flex items-center gap-1">
                        <TriangleAlert />
                        Breaking risk
                      </span>
                    )}
                  </div>
                  <small>
                    {pkg
                      ? [
                          targetLabel(s),
                          parent ? `Via ${parent}` : s.brought_in_by ? "Direct" : "Parent unknown",
                          s.dependency_use !== "unknown" && label(s.dependency_use),
                        ]
                          .filter(Boolean)
                          .join(" · ")
                      : categories[s.category]}
                    {s.without_target > 0 && ` · ${s.without_target} without a suggested fix`}
                  </small>
                </div>
                <div className="fix-impact">
                  <Badge tone={s.severity}>{label(s.severity)}</Badge>
                  <small>
                    {problemsIn(s, keys)} {problemsIn(s, keys) === 1 ? "finding" : "findings"}
                  </small>
                </div>
                <ChevronRight />
              </a>
            );
          })}
        </Panel>
      ))}
    </>
  );
}
