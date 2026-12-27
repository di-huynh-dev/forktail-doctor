import type { CountedReport, CoverageRow } from "@doctor/types";
import { gapTexts, link, reportText, shorten } from "./model";

export function Basis({
  counted,
  coverage,
  project,
}: {
  counted: CountedReport[];
  coverage: CoverageRow[];
  project?: string;
}) {
  const gaps = gapTexts(coverage);
  return (
    <>
      {counted.length > 0 && (
        <small>
          Counted from {shorten(counted.map(reportText))}
          {project && (
            <>
              {" · "}
              <a className="action" href={link("coverage", project)}>
                See the evidence
              </a>
            </>
          )}
        </small>
      )}
      {gaps.length > 0 && <small className="warn">Gaps: {shorten(gaps)}</small>}
    </>
  );
}
