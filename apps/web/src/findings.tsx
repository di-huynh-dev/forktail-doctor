import type { FindingRow, Report } from "@doctor/types";
import { Badge, Panel, Sheet } from "@doctor/ui";
import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Copy, Search } from "lucide-react";
import { useMemo, useState } from "react";
import {
  actionKey,
  belongsToStep,
  categories,
  filters,
  fixText,
  label,
  levels,
  link,
  matches,
  type ReviewRow,
  reviewRows,
  severitySources,
  stepNotes,
  stepTitle,
  time,
  toolsOf,
} from "./model";

const subject = (f: FindingRow) => f.package || f.title || f.rule;
function Detail({
  report,
  finding: f,
  open,
  close,
}: {
  report: Report;
  finding: FindingRow;
  open: (row: FindingRow) => void;
  close: () => void;
}) {
  const [decision, setDecision] = useState("acknowledged");
  const [copied, setCopied] = useState("");
  const step = report.steps.find((s) => belongsToStep(f, s));
  const twins = report.findings.filter((row) => row.review_key === f.review_key && row.id !== f.id);
  const command = [
    `forktail-doctor decide --finding ${f.id} --disposition ${decision}`,
    decision !== "acknowledged" && '--reason "Say why"',
    decision === "accepted-risk" &&
      `--expires ${new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10)}T00:00:00Z`,
  ]
    .filter(Boolean)
    .join(" ");
  const rows = [
    ["Severity", label(f.severity)],
    ["Reported level", f.reported_level],
    [
      "Severity source",
      f.severity_source && (severitySources[f.severity_source] ?? label(f.severity_source)),
    ],
    ["Status", label(f.status)],
    [
      "Marked as fixed",
      f.marked_fixed_at && `${time(f.marked_fixed_at)}, but the latest report still lists it`,
    ],
    ["Reason", f.reason],
    ["Until", f.expires_at && time(f.expires_at)],
    ["Installed", f.installed],
    ["Affected", f.affected],
    ["Reported fix", fixText(f)],
    ["Usage", f.package && f.use],
    ["Brought in by", f.brought_in_by],
    ["Location", f.place],
    ["Advisories", f.advisories.join(", ")],
    ["Rule", f.rule],
    ["Tool", f.tool],
    ["Scope", f.scope],
    ["Change", f.change && label(f.change)],
    ["First reported", f.first_reported && time(f.first_reported)],
  ];
  return (
    <Sheet title={subject(f)} description={f.package ? f.title : categories[f.category]} onClose={close}>
      {step && (
        <div className="hint">
          <strong>{stepTitle(step)}</strong>
          <small>{stepNotes(step)}</small>
        </div>
      )}
      <dl>
        {rows.map(
          ([name, value]) =>
            value && (
              <div key={name}>
                <dt>{name}</dt>
                <dd>{value}</dd>
              </div>
            ),
        )}
      </dl>
      {f.reference && /^https?:\/\//i.test(f.reference) && (
        <a className="action" target="_blank" rel="noopener noreferrer" href={f.reference}>
          Open reference ↗
        </a>
      )}
      {twins.length > 0 && (
        <section>
          <h2>Also reported by</h2>
          <p>Each report keeps its own finding and needs its own decision.</p>
          <ul>
            {twins.map((row) => (
              <li key={row.id}>
                <button className="subject" type="button" onClick={() => open(row)}>
                  <strong>{row.tool}</strong>
                  <small>
                    {[label(row.severity), row.rule, fixText(row), label(row.status)]
                      .filter(Boolean)
                      .join(" · ")}
                  </small>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
      <section className="decision">
        <h2>Record a decision</h2>
        <p>Run the command in the project folder. This dashboard is read-only.</p>
        <p>
          The latest report lists this finding, so it cannot be marked as fixed yet. Fix it and check
          again.
        </p>
        <select
          aria-label="Decision"
          value={decision}
          onChange={(e) => {
            setDecision(e.target.value);
            setCopied("");
          }}
        >
          <option value="acknowledged">Acknowledge</option>
          <option value="false-positive">False positive</option>
          <option value="accepted-risk">Accept risk</option>
        </select>
        <code>{command}</code>
        <button
          className="button"
          type="button"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(command);
              setCopied("Copied");
            } catch {
              setCopied("Select the command to copy manually");
            }
          }}
        >
          <Copy />
          {copied || "Copy command"}
        </button>
      </section>
    </Sheet>
  );
}

export function Findings({
  report,
  query,
  onQuery,
}: {
  report: Report;
  query: string;
  onQuery: () => void;
}) {
  const [selected, select] = useState<FindingRow | null>(null);
  const params = new URLSearchParams(query);
  function update(key: string, value: string) {
    if (value) params.set(key, value);
    else params.delete(key);
    history.replaceState(null, "", `#issues?${params}`);
    onQuery();
  }
  const selectedKey = params.get("action");
  const action = report.steps.find((s) => actionKey(s) === selectedKey);
  const data = useMemo(() => {
    const p = new URLSearchParams(query);
    if (p.has("action") && !action) return [];
    return reviewRows(
      report.findings.filter((row) => (!action || belongsToStep(row, action)) && matches(row, p)),
    );
  }, [query, report.findings, action]);
  const columns = useMemo<ColumnDef<ReviewRow>[]>(
    () => [
      {
        header: "Severity",
        accessorFn: (f) => levels.indexOf(f.severity),
        sortDescFirst: false,
        cell: ({ row: { original: f } }) => <Badge tone={f.severity}>{label(f.severity)}</Badge>,
      },
      {
        header: "Finding",
        accessorFn: subject,
        cell: ({ row: { original: f } }) => (
          <button className="subject" type="button" onClick={() => select(f)}>
            <strong>{subject(f)}</strong>
            <small>
              {f.place || f.rule} · {toolsOf(f)}
            </small>
          </button>
        ),
      },
      { header: "Area", accessorFn: (f) => categories[f.category] },
      { header: "Status", accessorFn: (f) => label(f.status) },
      { header: "Change", accessorFn: (f) => (f.change ? label(f.change) : "—") },
    ],
    [],
  );
  const table = useReactTable({
    columns,
    data,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageIndex: 0, pageSize: 25 } },
  });
  const page = table.getState().pagination.pageIndex;
  const pages = table.getPageCount();
  return (
    <>
      {params.has("action") && (
        <div className="hint">
          <strong>
            {action ? stepTitle(action) : "Action no longer available in the latest report"}
          </strong>
          {action && <small>{stepNotes(action)}</small>}
          <a className="action" href={link("fixes", report.project.id)}>
            Open Fix Center
          </a>
        </div>
      )}
      <div className="filters">
        <label className="search">
          <Search />
          <input
            aria-label="Search findings"
            placeholder="Search findings, packages, paths…"
            value={params.get("q") || ""}
            onChange={(e) => update("q", e.target.value)}
          />
        </label>
        {filters.map((k) => (
          <select
            key={k}
            aria-label={label(k)}
            value={params.get(k) || ""}
            onChange={(e) => update(k, e.target.value)}
          >
            <option value="">{label(k)}</option>
            {[...new Set(report.findings.map((f) => f[k]))].map(
              (val) =>
                val && (
                  <option key={val} value={val}>
                    {val === "unknown" && k !== "severity"
                      ? k === "category"
                        ? "Other"
                        : "Unknown"
                      : label(val)}
                  </option>
                ),
            )}
          </select>
        ))}
        {!params.has("action") && (
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={params.get("active") === "1"}
              onChange={(e) => update("active", e.target.checked ? "1" : "")}
            />
            Open only
          </label>
        )}
        <button
          type="button"
          className="action"
          onClick={() => {
            history.replaceState(null, "", `#issues?project=${report.project.id}`);
            onQuery();
          }}
        >
          Reset
        </button>
      </div>
      <Panel
        title={`${data.length} of ${reviewRows(report.findings).length} findings`}
        action={<span className="muted">{report.set_aside} set aside</span>}
      >
        <div className="results">
          <table>
            <thead>
              {table.getHeaderGroups().map((group) => (
                <tr key={group.id}>
                  {group.headers.map((h) => {
                    const order = h.column.getIsSorted();
                    const Icon = order === "asc" ? ArrowUp : order === "desc" ? ArrowDown : ArrowUpDown;
                    return (
                      <th
                        key={h.id}
                        aria-sort={
                          order === "asc" ? "ascending" : order === "desc" ? "descending" : "none"
                        }
                      >
                        <button type="button" onClick={h.column.getToggleSortingHandler()}>
                          {h.id}
                          <Icon />
                        </button>
                      </th>
                    );
                  })}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((r) => (
                <tr key={r.id} onClick={() => select(r.original)}>
                  {r.getVisibleCells().map((c) => (
                    <td key={c.id}>{flexRender(c.column.columnDef.cell, c.getContext())}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!data.length && (
          <p className="empty">
            {report.findings.length
              ? "No matches. Try another filter."
              : "No findings reported. Review coverage before drawing conclusions."}
          </p>
        )}
        {pages > 1 && (
          <footer className="flex items-center justify-end gap-3">
            <button
              className="icon"
              type="button"
              aria-label="Previous page"
              disabled={!table.getCanPreviousPage()}
              onClick={() => table.previousPage()}
            >
              <ChevronLeft />
            </button>
            {page + 1} / {pages}
            <button
              className="icon"
              type="button"
              disabled={!table.getCanNextPage()}
              aria-label="Next page"
              onClick={() => table.nextPage()}
            >
              <ChevronRight />
            </button>
          </footer>
        )}
      </Panel>
      {selected && (
        <Detail
          key={selected.id}
          report={report}
          finding={selected}
          open={select}
          close={() => select(null)}
        />
      )}
    </>
  );
}
