import type { Crosscheck } from "@doctor/types";
import { Badge, Panel } from "@doctor/ui";
import { inputText, label } from "./model";

const SHOWN = 50;

function Side({ side }: { side: Crosscheck["doctor"] }) {
  return (
    <p>
      {[side.tool, side.version, label(side.status), side.run_id].filter(Boolean).join(" · ")}
      {side.reasons.map((reason) => (
        <small key={reason}>{reason}</small>
      ))}
    </p>
  );
}

export function Crosschecks({ checks }: { checks: Crosscheck[] }) {
  if (!checks.length) return null;
  return (
    <Panel title="Comparison of tools" action={<span className="muted">Preview</span>}>
      {checks.map((check) => {
        const { agreement, identities } = check;
        const open = check.packages.filter((row) => row.differences.length > 0);
        return (
          <article
            className="check"
            key={check.other.run_id}
            aria-label={`Comparison for ${check.scope}`}
          >
            <div className="flex flex-wrap items-center gap-3">
              <strong>{check.scope}</strong>
              <Badge tone={check.is_comparable ? "ok" : "medium"}>
                {check.is_comparable ? "Same inputs" : "Inputs differ or are unknown"}
              </Badge>
            </div>
            <p>{check.alignment.map(inputText).join(" · ")}</p>
            <p>
              {agreement
                ? `Findings · ${agreement.shared} in both · ${agreement.only_doctor} only from Doctor · ${agreement.only_other} only from ${check.other.tool}`
                : "Agreement is not counted, because the inputs are not known to be the same."}
            </p>
            <Side side={check.doctor} />
            <Side side={check.other} />
            {check.tool_run && (
              <p>
                Exit code {check.tool_run.exit_code ?? "unknown"} · {label(check.tool_run.outcome)}
              </p>
            )}
            <p>
              Packages · {identities.doctor} from Doctor · {identities.other} from {check.other.tool} ·{" "}
              {identities.shared} in both · {identities.out_of_scope} outside the npm registry
            </p>
            {open.length > 0 && (
              <ul>
                {open.slice(0, SHOWN).map((row) => (
                  <li key={JSON.stringify([row.name, row.version, row.source, row.doctor, row.other])}>
                    {row.name} {row.version ?? "unknown version"}
                    {row.differences.map((difference) => (
                      <small key={`${difference.detail}${difference.ids.join()}`}>
                        {label(difference.kind)}: {difference.detail}
                        {difference.ids.length > 0 && ` (${difference.ids.join(", ")})`}
                      </small>
                    ))}
                  </li>
                ))}
              </ul>
            )}
            {open.length > SHOWN && (
              <p className="warn">
                Showing {SHOWN} of {open.length}. The crosscheck command lists all of them.
              </p>
            )}
            <p>Neither tool is taken as right.</p>
          </article>
        );
      })}
    </Panel>
  );
}
