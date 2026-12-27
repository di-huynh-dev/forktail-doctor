import type { CountedReport, CoverageRow } from "@doctor/types";
import { gapTexts, reportText, shorten } from "./model";

export function Basis({ counted, coverage }: { counted: CountedReport[]; coverage: CoverageRow[] }) {
  const gaps = gapTexts(coverage);
  return (
    <>
      {counted.length > 0 && <small>Counted from {shorten(counted.map(reportText))}</small>}
      {gaps.length > 0 && <small className="warn">Gaps: {shorten(gaps)}</small>}
    </>
  );
}
