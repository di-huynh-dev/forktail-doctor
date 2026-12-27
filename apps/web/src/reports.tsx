import type { Category, CheckEvent, Report } from "@doctor/types";
import { Badge, Panel } from "@doctor/ui";
import {
  ArrowRight,
  Boxes,
  Braces,
  ChevronRight,
  Container,
  FileCode2,
  KeyRound,
  Layers,
  Server,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Basis } from "./basis";
import { Crosschecks } from "./crosscheck";
import {
  actionKey,
  actionLink,
  categories,
  changeText,
  coverageLabel,
  gap,
  label,
  levels,
  link,
  problemKeys,
  problemsIn,
  reportText,
  reviewRows,
  shorten,
  stepNotes,
  stepTitle,
  time,
  total,
} from "./model";
import { MonitoringPanel, SavedAssessments } from "./saved";

const icons = {
  dependencies: Boxes,
  container: Container,
  source_security: Braces,
  secrets: KeyRound,
  infrastructure: Server,
  code_quality: FileCode2,
  unknown: Layers,
};
type Props = { report: Report };
function Distribution({ report }: Props) {
  const counts = report.summary.total;
  const n = total(counts);
  const hasEvidence = Object.entries(report.summary).some(([key, value]) => key !== "total" && value);
  const id = report.project.id;
  return (
    <Panel
      title="Open findings"
      action={
        <a className="action" href={link("issues", id, { active: "1" })}>
          View findings <ArrowRight />
        </a>
      }
    >
      <div className="distribution">
        <div className="severity-ring">
          <svg aria-hidden="true" viewBox="0 0 120 120" fill="none" strokeWidth="11">
            <circle cx="60" cy="60" r="52" stroke="var(--raised)" />
            {n > 0 &&
              levels.map((level, i) => {
                const size = ((counts?.[level] ?? 0) * 100) / n;
                const before = levels.slice(0, i).reduce((sum, key) => sum + (counts?.[key] ?? 0), 0);
                return (
                  size > 0 && (
                    <circle
                      key={level}
                      cx="60"
                      cy="60"
                      r="52"
                      pathLength="100"
                      stroke={`var(--${level})`}
                      strokeDasharray={`${size === 100 ? 100 : Math.max(size - 0.8, size * 0.6)} 100`}
                      strokeDashoffset={(-100 * before) / n}
                      transform="rotate(-90 60 60)"
                    />
                  )
                );
              })}
          </svg>
          <div>
            <strong>{hasEvidence ? n : "—"}</strong>
            <small>{hasEvidence ? "Open" : "No evidence"}</small>
          </div>
        </div>
        <div className="legend">
          {levels.map((level) => (
            <a key={level} data-tone={level} href={link("issues", id, { severity: level, active: "1" })}>
              <i />
              {label(level)}
              <b>{hasEvidence ? counts?.[level] : "—"}</b>
            </a>
          ))}
        </div>
      </div>
      <footer>
        {report.set_aside} set aside · {reviewRows(report.findings).length} findings in latest reports
        <Basis counted={report.counted} coverage={report.coverage} project={report.project.id} />
      </footer>
    </Panel>
  );
}

function Areas({ report }: Props) {
  const { assessment, coverage, project } = report;
  const areas = [...new Set(coverage.map((r) => r.category))];
  return (
    <Panel
      title="Coverage by area"
      action={
        <a className="action" href={link("coverage", project.id)}>
          Details <ArrowRight />
        </a>
      }
    >
      <div className="areas">
        {areas.map((category) => {
          const Icon = icons[category];
          const rows = coverage.filter((r) => r.category === category);
          const counts = assessment.totals[category];
          const issue = rows.find(gap);
          const first = issue ?? rows[0];
          if (!first) return null;
          const state = counts?.expected
            ? `${counts.usable}/${counts.expected} usable`
            : coverageLabel(first);
          const good = counts?.expected
            ? counts.usable === counts.expected
            : first.state === "checked" && !first.scope_state && !issue;
          return (
            <a key={category} className="area" href={link("coverage", project.id, { category })}>
              <Icon />
              <span>{categories[category]}</span>
              <Badge
                tone={
                  good
                    ? "ok"
                    : counts?.expected || (issue && first.state !== "not_scanned")
                      ? "medium"
                      : "muted"
                }
              >
                {state}
              </Badge>
              <ChevronRight />
            </a>
          );
        })}
      </div>
      <footer>
        {assessment.scope
          ? `Declared coverage · ${assessment.coverage}`
          : "Coverage unknown · No scope declared"}
      </footer>
    </Panel>
  );
}

function Trend({ events }: { events: CheckEvent[] }) {
  const values = events.slice(0, 24).reverse();
  const max = Math.max(1, ...values.map((e) => total(e.reported)));
  return (
    <div className="trend">
      <svg
        viewBox="0 0 600 100"
        preserveAspectRatio="none"
        role="img"
        aria-label="Reported findings over recent checks"
      >
        <title>Reported findings, oldest to newest</title>
        {[12, 50, 88].map((y) => (
          <line x1="0" x2="600" key={y} y1={y} y2={y} stroke="var(--stroke)" strokeDasharray="4 5" />
        ))}
        {values.map((event, i) => {
          const width = 600 / values.length;
          let y = 89;
          return (
            <g key={event.at}>
              <title>
                {time(event.at)} · {total(event.reported)} reported
              </title>
              {levels.map((level) => {
                const h = (event.reported[level] * 76) / max;
                y -= h;
                return (
                  <rect
                    key={level}
                    x={width * (i + 0.5) - Math.min(width * 0.32, 25)}
                    width={Math.min(width * 0.64, 50)}
                    y={y}
                    height={h}
                    rx="1"
                    fill={`var(--${level})`}
                  />
                );
              })}
            </g>
          );
        })}
      </svg>
      <small className="flex justify-between">
        <span>{time(values[0]?.at)}</span>
        {values.length > 1 && time(values.at(-1)?.at)}
      </small>
    </div>
  );
}

export function Overview({ report }: Props) {
  const [all, setAll] = useState(false);
  const id = report.project.id;
  const titles = new Map(report.findings.map((f) => [f.id, f.title]));
  const keys = problemKeys(report.findings);
  return (
    <>
      <div className="overview">
        <Distribution report={report} />
        <Areas report={report} />
      </div>
      <Panel
        title="What to do first"
        action={
          <a className="action" href={link("fixes", id)}>
            Fix Center · {report.steps.length} <ArrowRight />
          </a>
        }
      >
        {!report.steps.length && (
          <p className="empty">
            No open findings in saved reports.{" "}
            <a className="action" href={link("coverage", id)}>
              Check what was covered <ArrowRight />
            </a>
          </p>
        )}
        {report.steps.slice(0, all ? undefined : 6).map((step, i) => (
          <a className="row task" key={actionKey(step)} href={actionLink(id, step)}>
            <span className="order">{String(i + 1).padStart(2, "0")}</span>
            <div className="grow">
              <strong>
                {step.kind === "review_result" && step.findings.length === 1 && step.findings[0]
                  ? titles.get(step.findings[0]) || stepTitle(step)
                  : stepTitle(step)}
              </strong>
              <small>
                {categories[step.category]} · {problemsIn(step, keys)}{" "}
                {problemsIn(step, keys) === 1 ? "result" : "results"}{" "}
                {stepNotes(step) && ` · ${stepNotes(step)}`}
              </small>
            </div>
            <Badge tone={step.severity}>{label(step.severity)}</Badge>
            <ChevronRight />
          </a>
        ))}
        {report.steps.length > 6 && (
          <button type="button" className="expand" onClick={() => setAll(!all)}>
            {all ? "Show fewer" : "Show all actions"}
          </button>
        )}
      </Panel>
      {report.history.length > 1 && (
        <Panel
          title="Reported findings over time"
          action={
            <a className="action" href={link("history", id)}>
              History <ArrowRight />
            </a>
          }
        >
          <Trend events={report.history} />
        </Panel>
      )}
    </>
  );
}

export function Coverage({ report, query }: Props & { query?: string }) {
  const { assessment, gate, coverage_policy: policy } = report;
  const areas = [...new Set(report.coverage.map((r) => r.category))];
  const params = new URLSearchParams(query);
  const requested = params.get("category");
  const run = params.get("run");
  useEffect(() => {
    if (run) document.querySelector(".check[aria-current]")?.scrollIntoView({ block: "center" });
  }, [run]);
  const area = areas.find((a) => a === requested) ?? "";
  const rows = report.coverage.filter((r) => !area || area === r.category);
  return (
    <>
      <Panel
        title={
          assessment.scope
            ? `Declared coverage · ${assessment.coverage}`
            : "Coverage unknown · No scope declared"
        }
      >
        <div className="info">
          {Object.entries(assessment.totals).map(([key, t]) => (
            <strong key={key}>
              {categories[key as Category]} · {t.usable}/{t.expected} usable · {t.excluded} excluded
            </strong>
          ))}
          <p>
            {gate ? "Last gate" : "Default"} policy · {policy.name} · {policy.max_age_hours}h maximum age{" "}
            {policy.enforced && " · Verified reports required"}
          </p>
          {gate && (
            <p>
              Recorded decision · {gate.verdict} at {time(gate.evaluated_at)} ·{" "}
              {gate.revision.slice(0, 8)}
            </p>
          )}
          {assessment.scope &&
            policy.required_categories
              .filter((key) => !assessment.totals[key]?.expected)
              .map((key) => (
                <p key={key} className="warn">
                  {categories[key]} requires at least one declared, non-excluded scope.
                </p>
              ))}
        </div>
      </Panel>
      {(!area || area === "dependencies") && (
        <>
          <SavedAssessments checks={report.saved} run={run} project={report.project.id} />
          <Crosschecks checks={report.crosschecks} />
          <MonitoringPanel items={report.monitoring} />
        </>
      )}
      <Panel
        title="Checks"
        action={
          <select
            value={area}
            aria-label="Filter area"
            onChange={(e) => {
              location.hash = link(
                "coverage",
                report.project.id,
                e.target.value ? { category: e.target.value } : {},
              );
            }}
          >
            <option value="">All areas</option>
            {areas.map((a) => (
              <option key={a} value={a}>
                {categories[a]}
              </option>
            ))}
          </select>
        }
      >
        {rows.map((r) => {
          const details = [
            r.detail,
            r.scope_note,
            ...r.scope_reasons
              .filter((reason) => !r.data_gaps.includes(reason))
              .map((reason) => label(reason.toLowerCase())),
            ...r.next_actions,
          ];
          return (
            <article
              className="check"
              key={[r.category, r.scope, r.tool, r.at, r.state, r.origin].join(":")}
            >
              <div className="flex flex-wrap items-center gap-3">
                <strong>
                  {categories[r.category]}
                  {r.scope && ` / ${r.scope}`}
                </strong>
                <Badge
                  tone={gap(r) ? "medium" : r.state === "checked" && !r.scope_state ? "ok" : "muted"}
                >
                  {coverageLabel(r)}
                </Badge>
              </div>
              <small>
                {[
                  r.tool,
                  r.origin,
                  r.at && time(r.at),
                  r.is_old && "Outside age limit",
                  r.checked !== null && `${r.checked} checked`,
                  r.skipped !== null && `${r.skipped} skipped`,
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </small>
              {r.data && (
                <p>
                  Advisory data · {r.data.source.text} · {r.data.revision?.text || "Unknown revision"} ·{" "}
                  {r.data_freshness}
                  <br />
                  Published {r.data.published_at ? time(r.data.published_at) : "unknown"} · Acquired{" "}
                  {r.data.acquired_at ? time(r.data.acquired_at) : "unknown"}
                </p>
              )}
              {[...new Set(details.filter(Boolean))].map((d) => (
                <p key={d}>{d}</p>
              ))}
            </article>
          );
        })}
      </Panel>
    </>
  );
}

export function History({ report }: Props) {
  const events = report.history;
  return (
    <>
      {events.length > 1 && (
        <Panel
          title="Reported findings"
          action={<span className="muted">Last {Math.min(events.length, 24)} checks</span>}
        >
          <Trend events={events} />
        </Panel>
      )}
      <Panel title="Check history">
        <p className="info">
          Counts add up the latest report of each tool and scope at that time, including set-aside
          findings. Changes compare reports from the same tool and scope. An absent finding is not a
          confirmed fix.
          {report.history_is_shortened &&
            " Showing the latest 300 runs. Older reports still count and still mark a finding as reopened."}
        </p>
        {!events.length && <p className="empty">No saved checks yet.</p>}
        {events.map((e) => (
          <article className="check" key={e.at}>
            <div className="flex flex-wrap items-center gap-3">
              <strong>{time(e.at)}</strong>
              <Badge>{e.is_scan ? "Scan" : "Import"}</Badge>
              <span>{total(e.reported)} reported</span>
              {!!e.gaps && <Badge tone="medium">{e.gaps} gaps</Badge>}
            </div>
            <small>{[e.revision?.slice(0, 8), ...e.tools].filter(Boolean).join(" · ")}</small>
            <small>Counted from {shorten(e.counted.map(reportText))}</small>
            <div className="flex flex-wrap gap-2 mt-2">
              {levels
                .filter((l) => e.reported[l])
                .map((l) => (
                  <Badge key={l} tone={l}>
                    {label(l)} {e.reported[l]}
                  </Badge>
                ))}
            </div>
            <p>{e.changes ? changeText(e.changes) : "No comparable earlier report"}</p>
          </article>
        ))}
      </Panel>
    </>
  );
}
