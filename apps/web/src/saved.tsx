import type { Monitoring, SavedCheck } from "@doctor/types";
import { Badge, Panel } from "@doctor/ui";
import {
  causeText,
  gapRow,
  hours,
  label,
  link,
  outcomeText,
  savedTone,
  span,
  time,
  timeOr,
  transitionText,
} from "./model";

function Shown({ count, total }: { count: number; total: number }) {
  if (count >= total) return null;
  return (
    <p className="warn">
      Showing {count} of {total}. The assessment command lists all of them.
    </p>
  );
}

function Details({ check, project }: { check: SavedCheck; project: string }) {
  const found = check.details;
  if (!found) return <p>No saved assessment yet. This is not a zero result.</p>;
  const { age, delays, counts, excluded } = found;
  const leftOut = excluded.withdrawn + excluded.other_ecosystem;
  return (
    <>
      <p>
        {outcomeText(counts)}
        {counts.affected > 0 && (
          <>
            {" "}
            <a
              className="action"
              href={link("issues", project, { category: "dependencies", active: "1" })}
            >
              See the affected packages
            </a>
          </>
        )}
      </p>
      <p>
        Advisory data · {found.source} · {found.snapshot_id}
        {!found.is_current_snapshot && " · A newer file is available"}
        <br />
        Published {timeOr(found.published_at)} · Acquired {time(found.acquired_at)}
        <br />
        Age {hours(age.age_hours)}, limit {age.limit_hours} hours. {age.reason}
      </p>
      {found.metadata === "user_stated" && (
        <p>Source, publication time and completeness come from the description file.</p>
      )}
      {!found.is_complete_snapshot && <p className="warn">The file is described as incomplete.</p>}
      <p>
        Publication to acquisition {span(delays.publication_to_acquisition_seconds)} · Acquisition to
        assessment {span(delays.acquisition_to_assessment_seconds)}
      </p>
      {leftOut > 0 && (
        <p>
          Advisories left out · {excluded.withdrawn} withdrawn · {excluded.other_ecosystem} for other
          ecosystems
        </p>
      )}
      {found.unresolved.length > 0 && (
        <ul>
          {found.unresolved.map((row, place) => {
            const { title, reasons, origin } = gapRow(row);
            return (
              <li key={row.instance ?? `${row.name}@${row.version}:${place}`}>
                {title}
                {reasons.map((reason) => (
                  <small key={reason}>{reason}</small>
                ))}
                <small>{origin}</small>
              </li>
            );
          })}
        </ul>
      )}
      <Shown count={found.unresolved.length} total={found.unresolved_total} />
      {found.transitions.length > 0 && (
        <ul>
          {found.transitions.map((change) => (
            <li key={`${change.finding_id}:${change.version?.text}`}>
              {transitionText(change)}
              {causeText(change) && <small>{causeText(change)}</small>}
            </li>
          ))}
        </ul>
      )}
      <Shown count={found.transitions.length} total={found.transitions_total} />
      {found.last_failed_refresh && (
        <p className="warn">
          Last failed data refresh {time(found.last_failed_refresh.attempted_at)} ·{" "}
          {found.last_failed_refresh.reason}
        </p>
      )}
    </>
  );
}

export function SavedAssessments({
  checks,
  run,
  project,
}: {
  checks: SavedCheck[];
  run: string | null;
  project: string;
}) {
  if (!checks.length) return null;
  return (
    <Panel title="Saved assessments" action={<span className="muted">Preview · Yarn Classic</span>}>
      {checks.map((check) => {
        const found = check.details;
        const isCurrent = !!run && found?.run_id === run;
        return (
          <article
            className="check"
            key={check.scope}
            aria-label={`Saved assessment of ${check.scope}`}
            aria-current={isCurrent || undefined}
          >
            <div className="flex flex-wrap items-center gap-3">
              <strong>{check.scope}</strong>
              <Badge tone={savedTone(check.state)}>{label(check.state)}</Badge>
              <span className="muted">
                {check.is_enabled ? "Counts in the gate" : "Not enabled for the gate"}
              </span>
            </div>
            {found && (
              <small>
                {[
                  "Forktail Doctor",
                  found.matcher,
                  found.parser ?? "Parser unknown",
                  `${found.is_reassessment ? "Reassessed" : "Assessed"} ${time(found.assessed_at)}`,
                  found.revision ? found.revision.slice(0, 8) : "No revision",
                  found.run_id,
                ].join(" · ")}
              </small>
            )}
            <Details check={check} project={project} />
            {[...new Set(check.next_actions)].map((action) => (
              <p key={action} className="warn">
                {action}
              </p>
            ))}
          </article>
        );
      })}
    </Panel>
  );
}

export function MonitoringPanel({ items }: { items: Monitoring[] }) {
  if (!items.length) return null;
  return (
    <Panel title="Reassessment">
      {items.map((item) => (
        <article className="check" key={item.source_id}>
          <div className="flex flex-wrap items-center gap-3">
            <strong>{item.source}</strong>
            <Badge tone={item.is_overdue ? "medium" : item.is_scheduled ? "ok" : "muted"}>
              {item.is_overdue ? "Overdue" : item.is_scheduled ? "Scheduled" : "Not scheduled"}
            </Badge>
          </div>
          <dl className="times">
            {(
              [
                ["Last full scan", item.last_full_scan_at, "Never"],
                ["Last reassessment", item.last_reassessment_at, "Never"],
                ["Last completed run", item.last_completed_run_at, "Never"],
                ["Last data refresh", item.last_refresh_at, "Never"],
                ["Next due", item.next_due_at, "Not scheduled"],
              ] as const
            ).map(([name, at, none]) => (
              <div key={name}>
                <dt>{name}</dt>
                <dd>{at ? time(at) : none}</dd>
              </div>
            ))}
          </dl>
          {item.data_age && (
            <p>
              Data age {hours(item.data_age.age_hours)}, limit {item.data_age.limit_hours} hours.{" "}
              {item.data_age.reason}
            </p>
          )}
          {item.last_failed_run && (
            <p className="warn">
              Last failed run {time(item.last_failed_run.at)} · {item.last_failed_run.detail}
            </p>
          )}
          {item.last_failed_refresh && (
            <p className="warn">
              Last failed data refresh {time(item.last_failed_refresh.attempted_at)} ·{" "}
              {item.last_failed_refresh.reason}
            </p>
          )}
          {item.undelivered > 0 && <p className="warn">{item.undelivered} events wait for the inbox</p>}
          <p>Runs only when monitor run is started, by you, your system scheduler or CI.</p>
        </article>
      ))}
    </Panel>
  );
}
