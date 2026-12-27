//! Runs the security tools installed on this computer and stores their results.
//! Nothing is sent over the network unless the caller passes the user's consent.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

mod packages;
mod registry;
mod snapshot;
mod tools;

use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    fmt,
    ops::RangeInclusive,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use doctor_core::{
    Error,
    context::{ProjectContext, exposed_server, is_public_key},
    evidence::Evidence,
    import::{DEFAULT_SCOPE, ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, read_report},
    installed::Installed,
    model::{Category, Origin, Project},
    scan::{ScanCheck as Check, ScanRecord, ScanState as State},
    store::Store,
    text::SafeText,
};
use jiff::Timestamp;

use crate::{
    packages::{Found, Manager, Refusal, Request, find_lockfiles},
    snapshot::Snapshot,
    tools::{Problem, Toolbox},
};

const WORKERS: usize = 4;
const REGISTRY_ADVISORIES: &str = "registry advisories";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);
pub const SCANNED: [Category; 3] = [
    Category::Dependencies,
    Category::SourceSecurity,
    Category::Secrets,
];
const SHOWN_FOLDERS: usize = 5;
const NOT_COVERED: [Category; 2] = [Category::Infrastructure, Category::Container];

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Offer {
    Packages { tool: &'static str, names: usize },
    SourceRules { tool: &'static str },
}

impl fmt::Display for Offer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packages { tool, names } => write!(
                f,
                "{tool} sends {names} package names and their versions to the npm registry, which answers with their known issues"
            ),
            Self::SourceRules { tool } => {
                write!(f, "{tool} downloads its default rules to check your source")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub timeout: Duration,
    pub search_path: Option<OsString>,
    pub is_embedded: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            search_path: None,
            is_embedded: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Progress {
    Started(&'static str),
    Finished(&'static str),
}

pub struct Watch<'a> {
    pub is_cancelled: &'a AtomicBool,
    pub on_progress: &'a (dyn Fn(Progress) + Sync),
}

pub struct Outcome {
    pub record: ScanRecord,
    pub runs: Vec<Evidence>,
    pub before: Vec<Evidence>,
    pub seen: HashSet<String>,
}

pub struct Scan {
    project: Project,
    snapshot: Snapshot,
    toolbox: Toolbox,
    timeout: Duration,
    has_rules: bool,
}

fn clean(text: &str) -> String {
    SafeText::new(text).to_string()
}

struct Tool {
    program: &'static str,
    name: &'static str,
    category: Category,
    format: ReportFormat,
    codes: RangeInclusive<i32>,
    is_complete_when_done: bool,
    note: Option<&'static str>,
}

static YARN: Tool = Tool {
    program: "yarn",
    name: "yarn audit",
    category: Category::Dependencies,
    format: ReportFormat::YarnAudit,
    codes: 0..=31,
    is_complete_when_done: false,
    note: None,
};
static BUN: Tool = Tool {
    program: "bun",
    name: "bun audit",
    category: Category::Dependencies,
    format: ReportFormat::BunAudit,
    codes: 0..=1,
    is_complete_when_done: false,
    note: None,
};
static NPM: Tool = Tool {
    program: "npm",
    name: "npm audit",
    category: Category::Dependencies,
    format: ReportFormat::NpmAudit,
    codes: 0..=1,
    is_complete_when_done: true,
    note: None,
};
static GITLEAKS: Tool = Tool {
    program: "gitleaks",
    name: "Gitleaks",
    category: Category::Secrets,
    format: ReportFormat::Sarif,
    codes: 0..=0,
    is_complete_when_done: true,
    note: Some(
        "Files ignored by Git and earlier commits were not scanned. A .gitleaks.toml in the project can leave out results",
    ),
};
static SEMGREP: Tool = Tool {
    program: "semgrep",
    name: "Semgrep",
    category: Category::SourceSecurity,
    format: ReportFormat::Sarif,
    codes: 0..=1,
    is_complete_when_done: false,
    note: Some(
        "Semgrep leaves out languages without rules, and test folders unless the project has a .semgrepignore",
    ),
};

struct Job {
    tool: &'static Tool,
    program: PathBuf,
    arguments: Vec<&'static str>,
    folder: PathBuf,
    output: PathBuf,
    scope: String,
    lockfile: Option<Installed>,
}

#[derive(Default)]
struct Work {
    jobs: Vec<Job>,
    checks: Vec<Check>,
    offers: Vec<Offer>,
    is_embedded: bool,
}

fn without_run(
    category: Category,
    tool: Option<&'static str>,
    scope: &str,
    state: State,
    detail: impl Into<String>,
) -> Check {
    Check {
        category,
        tool: tool.map(str::to_string),
        scope: clean(scope),
        state,
        detail: Some(clean(&detail.into())),
        checked: None,
        skipped: None,
        run_id: None,
    }
}

fn scope_of(folder: &Path) -> String {
    let parts: Vec<_> = folder.iter().map(|part| part.to_string_lossy()).collect();
    match parts.join("/") {
        name if name.is_empty() => DEFAULT_SCOPE.into(),
        name if name == DEFAULT_SCOPE => format!("./{name}"),
        name => name,
    }
}

fn missing(tool: &Tool) -> String {
    format!("{} is not installed on this computer", tool.program)
}

impl Work {
    fn hint(&self, in_terminal: &'static str, in_application: &'static str) -> &'static str {
        if self.is_embedded {
            in_application
        } else {
            in_terminal
        }
    }

    fn add(&mut self, tool: &'static Tool, scope: &str, state: State, detail: impl Into<String>) {
        self.checks.push(without_run(
            tool.category,
            Some(tool.name),
            scope,
            state,
            detail,
        ));
    }

    fn add_uncovered(&mut self, scope: &str, folders: &[PathBuf]) {
        if folders.is_empty() {
            return;
        }
        let mut names: Vec<_> = folders.iter().map(|folder| scope_of(folder)).collect();
        let hidden = names.len().saturating_sub(SHOWN_FOLDERS);
        names.truncate(SHOWN_FOLDERS);
        let more = match hidden {
            0 => String::new(),
            hidden => format!(" and {hidden} more"),
        };
        let detail = format!(
            "The lockfile does not cover every package.json that lists dependencies. Not covered: {}{more}",
            names.join(", ")
        );
        self.checks.push(without_run(
            Category::Dependencies,
            None,
            scope,
            State::NotScanned,
            detail,
        ));
    }

    fn add_dependencies(
        &mut self,
        snapshot: &Snapshot,
        project: &Path,
        toolbox: &Toolbox,
        is_online: bool,
    ) {
        let found = find_lockfiles(snapshot);
        if found.is_empty() {
            self.checks.push(without_run(
                Category::Dependencies,
                None,
                DEFAULT_SCOPE,
                State::NothingToCheck,
                "No lockfile and no package.json with dependencies was found",
            ));
        }
        for item in found {
            let (manager, folder) = match item {
                Found::Lockfile(manager, folder) => (manager, folder),
                Found::Unsupported(folder, reason) => {
                    self.checks.push(without_run(
                        Category::Dependencies,
                        None,
                        &scope_of(&folder),
                        State::NotScanned,
                        reason,
                    ));
                    continue;
                }
            };
            let tool = match manager {
                Manager::Yarn => &YARN,
                Manager::Bun => &BUN,
                Manager::Npm(_) | Manager::Pnpm => &NPM,
            };
            let scope = scope_of(&folder);
            let request = match Request::prepare(manager, snapshot, project, &folder) {
                Ok(request) => {
                    self.add_uncovered(&scope, &request.uncovered);
                    request
                }
                Err(Refusal::Empty(uncovered)) => {
                    self.add_uncovered(&scope, &uncovered);
                    self.add(
                        tool,
                        &scope,
                        State::NothingToCheck,
                        "The lockfile lists no packages",
                    );
                    continue;
                }
                Err(Refusal::Reason(reason)) => {
                    self.add(tool, &scope, State::NotScanned, reason);
                    continue;
                }
            };
            let Some(program) = toolbox.find(tool.program) else {
                self.add(tool, &scope, State::NotScanned, missing(tool));
                continue;
            };
            if !is_online {
                let offer = Offer::Packages {
                    tool: tool.name,
                    names: request.names,
                };
                let detail = format!(
                    "{offer}. Your source is not sent. {}",
                    self.hint(
                        "Add --online to allow it",
                        "This was not allowed for this check",
                    )
                );
                self.add(tool, &scope, State::NotScanned, detail);
                self.offers.push(offer);
                continue;
            }
            let number = self.jobs.len();
            let work = snapshot.path(&format!("packages-{number}"));
            if request.write(&work).is_err() {
                self.add(
                    tool,
                    &scope,
                    State::Failed,
                    "The files for the check could not be written",
                );
                continue;
            }
            self.jobs.push(Job {
                tool,
                program,
                arguments: match manager {
                    Manager::Npm(_) | Manager::Pnpm => npm_arguments(),
                    Manager::Yarn | Manager::Bun => vec!["audit", "--json"],
                },
                folder: work,
                output: snapshot.path(&format!("report-{number}")),
                scope,
                lockfile: request.lock,
            });
        }
    }

    fn add_source_tool(
        &mut self,
        tool: &'static Tool,
        snapshot: &Snapshot,
        toolbox: &Toolbox,
        arguments: Result<Vec<&'static str>, &'static str>,
    ) {
        if snapshot.files.is_empty() {
            self.add(
                tool,
                DEFAULT_SCOPE,
                State::NothingToCheck,
                "The project has no files",
            );
            return;
        }
        let Some(program) = toolbox.find(tool.program) else {
            self.add(tool, DEFAULT_SCOPE, State::NotScanned, missing(tool));
            return;
        };
        match arguments {
            Err(reason) => {
                let reason = self.hint(
                    reason,
                    "Semgrep needs rules, and downloading them was not allowed for this check",
                );
                self.add(tool, DEFAULT_SCOPE, State::NotScanned, reason);
            }
            Ok(arguments) => self.jobs.push(Job {
                tool,
                program,
                arguments,
                folder: snapshot.source(),
                output: snapshot.path(&format!("report-{}", self.jobs.len())),
                scope: DEFAULT_SCOPE.into(),
                lockfile: None,
            }),
        }
    }
}

fn read_context(snapshot: &Snapshot, runs: &[Evidence]) -> ProjectContext {
    let servers = snapshot.files.iter().filter_map(|file| {
        let name = file.file_name()?.to_str()?;
        let is_config = name == "package.json" || name.contains(".config.");
        let text = is_config.then(|| snapshot.text(file)).flatten()?;
        let parts: Vec<_> = file.iter().map(|part| part.to_string_lossy()).collect();
        exposed_server(&parts.join("/"), &text)
    });
    let secrets = runs
        .iter()
        .flat_map(Evidence::findings)
        .filter(|finding| finding.category == Category::Secrets);
    let keys = secrets.filter(|finding| {
        let line = finding.location.as_ref().and_then(|location| {
            let text = snapshot.text(Path::new(location.path.as_str()))?;
            let index = usize::try_from(location.line?).ok()?.checked_sub(1)?;
            text.lines().nth(index).map(is_public_key)
        });
        line == Some(true)
    });
    ProjectContext {
        exposed_servers: servers.collect(),
        public_keys: keys.map(|finding| finding.id.clone()).collect(),
    }
}

fn npm_arguments() -> Vec<&'static str> {
    vec![
        "audit",
        "--json",
        "--package-lock-only",
        "--package-lock=true",
        "--ignore-scripts",
        "--registry=https://registry.npmjs.org/",
        "--audit=true",
        "--offline=false",
        "--global=false",
        "--include=dev",
        "--include=optional",
        "--include=peer",
        "--update-notifier=false",
        "--logs-max=0",
    ]
}

fn gitleaks_arguments() -> Vec<&'static str> {
    vec![
        "dir",
        ".",
        "--report-format",
        "sarif",
        "--report-path",
        "-",
        "--redact=100",
        "--no-banner",
        "--no-color",
        "--exit-code",
        "0",
    ]
}

fn semgrep_arguments(has_rules: bool, is_online: bool) -> Result<Vec<&'static str>, &'static str> {
    let config = match (has_rules, is_online) {
        (true, _) => "../rules",
        (false, true) => "p/default",
        (false, false) => {
            return Err(
                "Semgrep needs rules. Give your own with --rules, or add --online to download its default rules",
            );
        }
    };
    Ok(vec![
        "scan",
        "--sarif",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--config",
        config,
        ".",
    ])
}

type Finished = (Job, Result<i32, Problem>);

fn run_jobs(
    jobs: Vec<Job>,
    toolbox: &Toolbox,
    limit: Duration,
    watch: &Watch<'_>,
) -> Vec<Finished> {
    let workers = jobs.len().min(WORKERS);
    let queue = Mutex::new(jobs.into_iter().enumerate());
    let done = Mutex::new(BTreeMap::new());
    let next = || queue.lock().ok()?.next();
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some((index, job)) = next() {
                    (watch.on_progress)(Progress::Started(job.tool.name));
                    let result = toolbox.run(
                        &job.program,
                        &job.arguments,
                        &job.folder,
                        &job.output,
                        limit,
                        watch.is_cancelled,
                    );
                    (watch.on_progress)(Progress::Finished(job.tool.name));
                    if let Ok(mut done) = done.lock() {
                        done.insert(index, (job, result));
                    }
                }
            });
        }
    });
    done.into_inner()
        .unwrap_or_default()
        .into_values()
        .collect()
}

fn explain(
    tool: &Tool,
    result: &Result<i32, Problem>,
    limit: Duration,
    is_embedded: bool,
) -> Option<String> {
    let name = tool.name;
    match result {
        Ok(code) if tool.codes.contains(code) => None,
        Ok(code) => Some(format!("{name} stopped with exit code {code}")),
        Err(Problem::NotStarted) => Some(format!("{name} could not be started")),
        Err(Problem::Stopped | Problem::Cancelled) => {
            Some(format!("{name} was stopped before it finished"))
        }
        Err(Problem::TimedOut) => Some(format!(
            "{name} took longer than {} seconds and was stopped{}",
            limit.as_secs(),
            if is_embedded {
                ""
            } else {
                ". Allow more time with --timeout"
            }
        )),
    }
}

fn check_of(tool: &Tool, evidence: &Evidence) -> Check {
    let row = evidence.coverage().first();
    let state = State::of(evidence);
    let mut detail: Vec<_> = match state {
        State::Checked => Vec::new(),
        _ => row
            .into_iter()
            .flat_map(|row| &row.reasons)
            .map(|reason| reason.to_string())
            .filter(|reason| !reason.starts_with("The category was stated"))
            .collect(),
    };
    detail.extend(tool.note.map(str::to_string));
    Check {
        category: tool.category,
        tool: Some(tool.name.into()),
        scope: evidence.run().scope.to_string(),
        state,
        detail: (!detail.is_empty()).then(|| detail.join(". ")),
        checked: row.and_then(|row| row.checked),
        skipped: row.and_then(|row| row.skipped),
        run_id: Some(evidence.run().id.clone()),
    }
}

struct Results {
    checks: Vec<Check>,
    runs: Vec<Evidence>,
}

fn keep_results(
    store: &mut Store,
    project: &Project,
    now: Timestamp,
    snapshot: &Snapshot,
    finished: Vec<Finished>,
    limit: Duration,
    is_embedded: bool,
) -> Result<Results, Error> {
    let mut results = Results {
        checks: Vec::new(),
        runs: Vec::new(),
    };
    let revision = (snapshot.has_changes == Some(false))
        .then(|| snapshot.revision.clone())
        .flatten();
    for (job, result) in finished {
        let tool = job.tool;
        let failed = |reason| {
            without_run(
                tool.category,
                Some(tool.name),
                &job.scope,
                State::Failed,
                reason,
            )
        };
        if let Some(reason) = explain(tool, &result, limit, is_embedded) {
            results.checks.push(failed(reason));
            continue;
        }
        let reads_source = tool.category != Category::Dependencies;
        let options = ImportOptions {
            category: Some(tool.category),
            scope: Some(job.scope.clone()),
            revision: revision.clone(),
            observed_at: Some(now),
            skipped: (reads_source && snapshot.skipped > 0).then_some(snapshot.skipped),
            ruleset: (!reads_source).then(|| REGISTRY_ADVISORIES.into()),
            confirm_complete: tool.is_complete_when_done,
            lockfile: job.lockfile,
            origin: Origin::Provider,
            ..ImportOptions::default()
        };
        let context = ImportContext {
            root: &project.approved_root,
            project_id: project.id.clone(),
            imported_at: now,
            options,
        };
        let batch = read_report(&job.output, &Limits::DEFAULT)
            .and_then(|bytes| import_report(&bytes, tool.format, &context, &Limits::DEFAULT));
        let batch = match batch {
            Ok(batch) => batch,
            Err(error) => {
                let reason = format!("The result of {} was not usable: {error}", tool.name);
                results.checks.push(failed(reason));
                continue;
            }
        };
        store.save_import(project, &batch)?;
        for run in batch.runs {
            results.checks.push(check_of(tool, &run));
            results.runs.push(run);
        }
    }
    Ok(results)
}

impl Scan {
    pub fn prepare(store: &Store, project: &Project, options: &Options) -> Result<Self, Error> {
        let root = &project.approved_root;
        let toolbox = Toolbox::outside(root, options.search_path.as_deref(), options.is_embedded);
        let data = store.path().parent().unwrap_or(Path::new("."));
        if data.canonicalize()?.starts_with(root) {
            return Err(Error::InvalidRecord(
                "the data folder is inside the project. Choose another folder",
            ));
        }
        let snapshot = Snapshot::take(root, data, &toolbox)?;
        Ok(Self {
            project: project.clone(),
            snapshot,
            toolbox,
            timeout: options.timeout,
            has_rules: false,
        })
    }

    pub fn add_rules(&mut self, rules: &Path) -> Result<(), Error> {
        self.snapshot.add_rules(rules)?;
        self.has_rules = true;
        Ok(())
    }

    pub fn offers(&self) -> Vec<Offer> {
        self.work(false).offers
    }

    pub fn tools(&self, is_online: bool) -> Vec<&'static str> {
        let jobs = self.work(is_online).jobs;
        jobs.iter().map(|job| job.tool.name).collect()
    }

    pub fn gaps(&self, is_online: bool) -> Vec<Check> {
        self.work(is_online).checks
    }

    fn work(&self, is_online: bool) -> Work {
        let (snapshot, toolbox) = (&self.snapshot, &self.toolbox);
        let mut work = Work {
            is_embedded: self.toolbox.is_embedded,
            ..Work::default()
        };
        work.add_dependencies(snapshot, &self.project.approved_root, toolbox, is_online);
        let has_semgrep = toolbox.find(SEMGREP.program).is_some() && !snapshot.files.is_empty();
        if has_semgrep && !self.has_rules && !is_online {
            work.offers.push(Offer::SourceRules { tool: SEMGREP.name });
        }
        work.add_source_tool(
            &SEMGREP,
            snapshot,
            toolbox,
            semgrep_arguments(self.has_rules, is_online),
        );
        work.add_source_tool(&GITLEAKS, snapshot, toolbox, Ok(gitleaks_arguments()));
        work
    }

    pub fn run(
        self,
        store: &mut Store,
        is_online: bool,
        watch: &Watch<'_>,
    ) -> Result<Outcome, Error> {
        let project = &self.project;
        let now = Timestamp::now();
        let mut before = Vec::new();
        for id in store.latest_runs(&project.id)? {
            let run = store.load_run(&project.id, &id)?;
            if run.run().origin == Origin::Provider {
                before.push(run);
            }
        }
        let seen = store.reported_keys(&project.id)?;
        let work = self.work(is_online);
        let finished = run_jobs(work.jobs, &self.toolbox, self.timeout, watch);
        if watch.is_cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let results = keep_results(
            store,
            project,
            now,
            &self.snapshot,
            finished,
            self.timeout,
            self.toolbox.is_embedded,
        )?;
        let mut checks = work.checks;
        checks.extend(results.checks);
        checks.extend(NOT_COVERED.map(|category| {
            without_run(
                category,
                None,
                DEFAULT_SCOPE,
                State::NotScanned,
                "Not covered yet",
            )
        }));
        checks.sort_by_cached_key(|check| {
            let place = SCANNED
                .iter()
                .position(|category| *category == check.category);
            (
                place.unwrap_or(SCANNED.len()),
                check.category,
                check.scope.clone(),
            )
        });
        let record = ScanRecord {
            scanned_at: now,
            revision: self.snapshot.revision.clone(),
            has_changes: self.snapshot.has_changes,
            checks,
            context: read_context(&self.snapshot, &results.runs),
        };
        store.save_scan(project, &record)?;
        Ok(Outcome {
            record,
            runs: results.runs,
            before,
            seen,
        })
    }
}
