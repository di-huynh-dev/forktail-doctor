import { type DoctorClient, httpClient } from "@doctor/api-client";
import type { ProjectSummary } from "@doctor/types";
import { Panel, Sheet } from "@doctor/ui";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { setNonce } from "get-nonce";
import {
  ArrowRight,
  ChevronsUpDown,
  History as Clock,
  FileSearch,
  FolderGit2,
  Folders,
  LayoutDashboard,
  LockKeyhole,
  Moon,
  RefreshCw,
  ScanLine,
  Search,
  Sun,
  Terminal,
} from "lucide-react";
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Findings } from "./findings";
import { link, time } from "./model";
import { Coverage, History, Overview } from "./reports";
import "./styles.css";

const nonce = document.querySelector<HTMLMetaElement>("meta[property=csp-nonce]")?.nonce;
if (nonce) setNonce(nonce);
const client = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: "always" } },
});
const views = [
  { id: "overview", name: "Overview", icon: LayoutDashboard },
  { id: "issues", name: "Findings", icon: FileSearch },
  { id: "coverage", name: "Coverage", icon: ScanLine },
  { id: "history", name: "History", icon: Clock },
  { id: "projects", name: "Projects", icon: Folders },
] as const;

function Projects({ projects }: { projects: ProjectSummary[] }) {
  const [search, setSearch] = useState("");
  const rows = projects.filter((p) => p.name.toLowerCase().includes(search.trim().toLowerCase()));
  return (
    <Panel
      title="Local projects"
      action={
        <input
          aria-label="Filter projects"
          placeholder="Filter projects"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      }
    >
      {rows.map((p) => (
        <a className="row" href={link("overview", p.id)} key={p.id}>
          <FolderGit2 />
          <div className="grow">
            <strong>{p.name}</strong>
            <small>{p.id}</small>
          </div>
          <span>{time(p.checked_at)}</span>
          <ArrowRight />
        </a>
      ))}
      {!rows.length && <p className="empty">No matching projects.</p>}
    </Panel>
  );
}

function App({ api }: { api: DoctorClient }) {
  const [hash, setHash] = useState(location.hash);
  const [palette, setPalette] = useState(false);
  const [text, setText] = useState("");
  const [light, setLight] = useState(() => localStorage.getItem("doctor-theme") === "light");
  const [view, query] = hash.slice(1).split("?");
  const params = new URLSearchParams(query);
  const current = views.find((v) => v.id === view) ?? views[0];
  const list = useQuery({
    queryKey: ["projects"],
    queryFn: ({ signal }) => api.projects(signal),
  });
  const projects = list.data?.projects ?? [];
  const project = params.get("project") || projects[0]?.id || "";
  const selected = projects.find((p) => p.id === project);
  const showReport = current.id !== "projects" && !!selected;
  const detail = useQuery({
    queryKey: ["report", project],
    queryFn: ({ signal }) => api.report(project, signal),
    enabled: showReport,
  });
  const report = showReport ? detail.data : undefined;
  const error = list.error || (showReport && detail.error);
  const loading = list.isFetching || detail.isFetching;
  const options = [
    ...views.map((v) => ({ name: v.name, href: link(v.id, project), icon: v.icon })),
    ...projects.map((p) => ({ name: p.name, href: link("overview", p.id), icon: FolderGit2 })),
  ].filter((v) => v.name.toLowerCase().includes(text.trim().toLowerCase()));
  useEffect(() => {
    document.documentElement.dataset.theme = light ? "light" : "dark";
    localStorage.setItem("doctor-theme", light ? "light" : "dark");
  }, [light]);
  useEffect(() => {
    function navigate() {
      setHash(location.hash);
      setPalette(false);
      window.scrollTo(0, 0);
    }
    function key(e: KeyboardEvent) {
      if (
        (e.metaKey || e.ctrlKey) &&
        e.key.toLowerCase() === "k" &&
        !document.querySelector(".drawer")
      ) {
        e.preventDefault();
        setText("");
        setPalette((o) => !o);
      }
    }
    window.addEventListener("hashchange", navigate);
    window.addEventListener("keydown", key);
    return () => {
      window.removeEventListener("hashchange", navigate);
      window.removeEventListener("keydown", key);
    };
  }, []);
  useEffect(() => {
    const params = new URLSearchParams(query);
    if (!params.get("project") && project) {
      params.set("project", project);
      history.replaceState(null, "", `#${current.id}?${params}`);
      setHash(location.hash);
    }
  }, [project, query, current.id]);
  return (
    <div className="shell">
      <aside>
        <a className="brand" href={link("overview", project)}>
          <img src="./icon.svg" alt="" width="38" height="38" />
          <span>
            Forktail <b>Doctor</b>
          </span>
        </a>
        <p className="eyebrow">Workspace</p>
        <nav aria-label="Workspace">
          {views.map((v) => (
            <a
              aria-current={v.id === current.id ? "page" : undefined}
              key={v.id}
              href={link(v.id, project)}
            >
              <v.icon />
              {v.name}
              {v.id === "issues" && report && <span className="counter">{report.findings.length}</span>}
            </a>
          ))}
        </nav>
        <div className="local">
          <LockKeyhole />
          <div>
            Local only<small>Read-only session</small>
          </div>
        </div>
      </aside>
      <div className="workspace">
        <header className="bar">
          <label className="picker">
            <FolderGit2 />
            <select
              aria-label="Current project"
              value={project}
              disabled={!projects.length}
              onChange={(e) => {
                location.hash = link(
                  current.id === "projects" ? "overview" : current.id,
                  e.target.value,
                );
              }}
            >
              {!selected && <option value={project}>Select project</option>}
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                  {projects.some((o) => o.id !== p.id && o.name === p.name)
                    ? ` · ${p.id.slice(-6)}`
                    : ""}
                </option>
              ))}
            </select>
            <ChevronsUpDown />
          </label>
          <div className="grow" />
          <button
            type="button"
            className="quick"
            aria-label="Quick jump"
            onClick={() => {
              setText("");
              setPalette(true);
            }}
          >
            <Search />
            <span>Jump to…</span>
            <kbd>⌘ K</kbd>
          </button>
          <button
            type="button"
            className="icon"
            aria-label={light ? "Use dark theme" : "Use light theme"}
            onClick={() => setLight(!light)}
          >
            {light ? <Moon /> : <Sun />}
          </button>
        </header>
        <main>
          <div className="heading">
            <div>
              <h1>{current.id === "overview" ? "Security overview" : current.name}</h1>
              <p>
                {current.id === "projects"
                  ? "Saved on this computer"
                  : report?.checked_at
                    ? `Last checked ${time(report.checked_at)}`
                    : "Local security reports"}
                {report?.revision && (
                  <>
                    {" "}
                    · <code>{report.revision.slice(0, 8)}</code>
                    {report.has_uncommitted_changes ? " + local changes" : ""}
                  </>
                )}
              </p>
            </div>
            <button
              type="button"
              className="button"
              disabled={loading}
              onClick={() => client.invalidateQueries()}
            >
              <RefreshCw className={loading ? "animate-spin" : ""} />
              Refresh
            </button>
          </div>
          {error && (
            <p role="alert" className="notice">
              {error.message}
              {report && " Showing the last loaded report."}
            </p>
          )}
          {list.isPending || (showReport && detail.isPending) ? (
            <p role="status">Loading local reports…</p>
          ) : current.id === "projects" && projects.length ? (
            <Projects projects={projects} />
          ) : report ? (
            <div className="stack" key={report.project.id}>
              {current.id === "overview" && <Overview report={report} />}
              {current.id === "issues" && (
                <Findings report={report} query={query ?? ""} onQuery={() => setHash(location.hash)} />
              )}
              {current.id === "coverage" && <Coverage report={report} query={query} />}
              {current.id === "history" && <History report={report} />}
            </div>
          ) : (
            !error && (
              <div className="welcome">
                <Terminal />
                <h2>No reports for this project yet</h2>
                <p>Import a saved report from the project folder, then refresh this page.</p>
                <code>forktail-doctor import --project . --format sarif --input report.sarif</code>
                {!!projects.length && (
                  <a className="action" href={link("projects", project)}>
                    Browse saved projects <ArrowRight />
                  </a>
                )}
              </div>
            )
          )}
        </main>
      </div>
      {palette && (
        <Sheet
          title="Quick jump"
          description="Switch views or open a saved project."
          mode="palette"
          onClose={() => setPalette(false)}
        >
          <input
            aria-label="Search views and projects"
            placeholder="Search views and projects…"
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && options[0]) {
                location.hash = options[0].href;
                setPalette(false);
              }
            }}
          />
          {options.map((o) => (
            <a key={o.href + o.name} className="row" href={o.href} onClick={() => setPalette(false)}>
              <o.icon />
              {o.name}
            </a>
          ))}
          {!options.length && <p>No matches.</p>}
        </Sheet>
      )}
    </div>
  );
}
const root = document.getElementById("root");
if (!root) throw new Error("Missing app container");
createRoot(root).render(
  <QueryClientProvider client={client}>
    <App api={httpClient} />
  </QueryClientProvider>,
);
