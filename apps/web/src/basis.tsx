import type { CoverageRow } from "@doctor/types";
import { basis, reportText, shorten } from "./model";

export function Basis({ coverage }: { coverage: CoverageRow[] }) {
  const { reports, gaps } = basis(coverage);
  return (
    <>
      {reports.length > 0 && <small>Counted from {shorten(reports.map(reportText))}</small>}
      {gaps.length > 0 && <small className="warn">Gaps: {shorten(gaps)}</small>}
    </>
  );
}
