use std::{
    collections::BTreeMap,
    fmt::Write,
    io::{self, BufRead, IsTerminal},
    ops::RangeInclusive,
    path::{Path, PathBuf},
    sync::Mutex,
    thread,
    time::Duration,
};

use doctor_core::{
    context::{ProjectContext, exposed_server, is_public_key},
    evidence::{Counts, Evidence},
    import::{DEFAULT_SCOPE, ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, read_report},
    model::{Category, DependencyUse, Finding, Origin, Revision, Severity},
    plan::{Step, StepKind, TargetSource, plan},
    review::{Change, diff, open_findings},
    scan::{ScanCheck as Check, ScanRecord, ScanState as State},
    schema::SCHEMA_VERSION,
    yarn_lock::YarnLock,
};
use serde::Serialize;
use serde_json::json;

use crate::{
    args::Args,
    desk::Desk,
    evidence::{describe_counts, label, wants_json},
    output::{Failure, Outcome, plain},
    packages::{Found, Manager, Refusal, Request, find_lockfiles},
    snapshot::Snapshot,
    tools::{Problem, Toolbox},
};

const WORKERS: usize = 4;
const DEFAULT_TIMEOUT_SECONDS: u64 = 600;
const SHOWN_STEPS: usize = 10;
const SHOWN_PLACES: usize = 3;
pub const SCANNED: [Category; 3] = [
    Category::Dependencies,
    Category::SourceSecurity,
    Category::Secrets,
];
const NOT_COVERED: [Category; 2] = [Category::Infrastructure, Category::Container];
const NO_PACKAGES_NOTE: &str =
    "Dependencies were not scanned, so known issues in your packages are missing from this result.";
const LIMITS_NOTE: &str = "This does not show that the project is free of problems.";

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

#[derive(Default, Serialize)]
struct Changes {
    new: usize,
    still_reported: usize,
    resolved: usize,
    no_longer_reported: usize,
}

struct Job {
    tool: &'static Tool,
    program: PathBuf,
    arguments: Vec<&'static str>,
    folder: PathBuf,
    output: PathBuf,
    scope: String,
    lockfile: Option<YarnLock>,
}

#[derive(Default)]
struct Work {
    jobs: Vec<Job>,
    checks: Vec<Check>,
    offers: Vec<String>,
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
        scope: plain(scope),
        state,
        detail: Some(plain(&detail.into())),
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
    fn add(&mut self, tool: &'static Tool, scope: &str, state: State, detail: impl Into<String>) {
        self.checks.push(without_run(
            tool.category,
            Some(tool.name),
            scope,
            state,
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
            };
            let scope = scope_of(&folder);
            let request = match Request::prepare(manager, &snapshot.source(), project, &folder) {
                Ok(request) => request,
                Err(Refusal::Empty) => {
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
                let offer = format!(
                    "{} sends {} package names and their versions to the npm registry, which answers with their known issues",
                    tool.name, request.names
                );
                let detail = format!("{offer}. Your source is not sent. Add --online to allow it");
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
                arguments: vec!["audit", "--json"],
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
            Err(reason) => self.add(tool, DEFAULT_SCOPE, State::NotScanned, reason),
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

fn prepare(
    snapshot: &Snapshot,
    project: &Path,
    toolbox: &Toolbox,
    has_rules: bool,
    is_online: bool,
) -> Work {
    let mut work = Work::default();
    work.add_dependencies(snapshot, project, toolbox, is_online);
    let has_semgrep = toolbox.find(SEMGREP.program).is_some() && !snapshot.files.is_empty();
    if has_semgrep && !has_rules && !is_online {
        work.offers
            .push("Semgrep downloads its default rules to check your source".into());
    }
    work.add_source_tool(
        &SEMGREP,
        snapshot,
        toolbox,
        semgrep_arguments(has_rules, is_online),
    );
    work.add_source_tool(&GITLEAKS, snapshot, toolbox, Ok(gitleaks_arguments()));
    work
}

fn ask(offers: &[String], mut input: impl BufRead, mut output: impl io::Write) -> bool {
    let mut question = String::from("Some checks need the internet:\n");
    for offer in offers {
        let _ = writeln!(question, "  {offer}");
    }
    question.push_str("Your source is not sent. Allow this for this scan? [y/N] ");
    let mut answer = String::new();
    let is_asked = output.write_all(question.as_bytes()).is_ok() && output.flush().is_ok();
    is_asked
        && input.read_line(&mut answer).is_ok()
        && matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

fn is_seen_by_a_person() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal()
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

fn run_jobs(jobs: Vec<Job>, toolbox: &Toolbox, limit: Duration) -> Vec<Finished> {
    let workers = jobs.len().min(WORKERS);
    let queue = Mutex::new(jobs.into_iter().enumerate());
    let done = Mutex::new(BTreeMap::new());
    let next = || queue.lock().ok()?.next();
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some((index, job)) = next() {
                    let result = toolbox.run(
                        &job.program,
                        &job.arguments,
                        &job.folder,
                        &job.output,
                        limit,
                    );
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

fn explain(tool: &Tool, result: &Result<i32, Problem>, limit: Duration) -> Option<String> {
    let name = tool.name;
    match result {
        Ok(code) if tool.codes.contains(code) => None,
        Ok(code) => Some(format!("{name} stopped with exit code {code}")),
        Err(Problem::NotStarted) => Some(format!("{name} could not be started")),
        Err(Problem::Stopped) => Some(format!("{name} was stopped before it finished")),
        Err(Problem::TimedOut) => Some(format!(
            "{name} took longer than {} seconds and was stopped. Allow more time with --timeout",
            limit.as_secs()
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
    desk: &mut Desk,
    snapshot: &Snapshot,
    finished: Vec<Finished>,
    limit: Duration,
) -> Result<Results, Failure> {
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
        if let Some(reason) = explain(tool, &result, limit) {
            results.checks.push(failed(reason));
            continue;
        }
        let reads_source = tool.category != Category::Dependencies;
        let options = ImportOptions {
            category: Some(tool.category),
            scope: Some(job.scope.clone()),
            revision: revision.clone(),
            observed_at: Some(desk.now),
            skipped: (reads_source && snapshot.skipped > 0).then_some(snapshot.skipped),
            confirm_complete: tool.is_complete_when_done,
            lockfile: job.lockfile,
            origin: Origin::Provider,
            ..ImportOptions::default()
        };
        let context = ImportContext {
            root: &desk.project.approved_root,
            project_id: desk.project.id.clone(),
            imported_at: desk.now,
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
        desk.store.save_import(&desk.project, &batch)?;
        for run in batch.runs {
            results.checks.push(check_of(tool, &run));
            results.runs.push(run);
        }
    }
    Ok(results)
}

fn is_same_check(one: &Evidence, other: &Evidence) -> bool {
    let (one, other) = (one.run(), other.run());
    one.producer.name == other.producer.name && one.scope == other.scope
}

fn is_about(evidence: &Evidence, category: Category) -> bool {
    evidence
        .coverage()
        .iter()
        .any(|row| row.category == category)
}

fn compare(
    before: &[Evidence],
    runs: &[Evidence],
    category: Category,
    seen: &std::collections::HashSet<String>,
) -> Option<Changes> {
    let mut changes = None;
    for run in runs.iter().filter(|run| is_about(run, category)) {
        let Some(earlier) = before.iter().find(|earlier| is_same_check(earlier, run)) else {
            continue;
        };
        let changes = changes.get_or_insert_with(Changes::default);
        let found = diff(
            std::slice::from_ref(earlier),
            std::slice::from_ref(run),
            seen,
        );
        for changed in found.findings {
            match changed.change {
                Change::New | Change::Reopened => changes.new += 1,
                Change::Worsened | Change::Persistent => changes.still_reported += 1,
                Change::AbsentFromComparable => changes.resolved += 1,
                _ => changes.no_longer_reported += 1,
            }
        }
    }
    changes
}

pub fn count<'a>(findings: impl Iterator<Item = &'a Finding>) -> Counts {
    let mut counts = Counts::default();
    for finding in findings {
        *match finding.severity {
            Severity::Critical => &mut counts.critical,
            Severity::High => &mut counts.high,
            Severity::Medium => &mut counts.medium,
            Severity::Low => &mut counts.low,
            Severity::Info => &mut counts.info,
            _ => &mut counts.unknown,
        } += 1;
    }
    counts
}

struct Report {
    revision: Option<Revision>,
    has_changes: Option<bool>,
    summary: Vec<(Category, Option<Counts>)>,
    total: Counts,
    steps: Vec<Step>,
    checks: Vec<Check>,
    changes: Vec<(Category, Option<Changes>)>,
    set_aside: usize,
}

impl Report {
    fn code(&self) -> u8 {
        let is_missing = self.checks.iter().any(|check| {
            SCANNED.contains(&check.category)
                && matches!(check.state, State::NotScanned | State::Failed)
        });
        match (self.total.critical > 0, is_missing) {
            (true, _) => 3,
            (false, true) => 4,
            (false, false) => 0,
        }
    }

    fn json(&self) -> Result<Outcome, Failure> {
        let mut summary: BTreeMap<_, _> = self
            .summary
            .iter()
            .map(|(category, counts)| (category.name(), *counts))
            .collect();
        summary.insert("total", Some(self.total));
        let changes: BTreeMap<_, _> = self
            .changes
            .iter()
            .map(|(category, changes)| (category.name(), changes))
            .collect();
        Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "revision": self.revision.as_ref().map(Revision::id),
            "has_uncommitted_changes": self.has_changes,
            "summary": summary,
            "steps": self.steps,
            "coverage": self.checks,
            "changes": changes,
            "set_aside": self.set_aside,
        }))
    }

    fn text(&self, shows_all: bool) -> String {
        let mut text = String::new();
        let missing = self.checks.iter().filter(|check| {
            check.category == Category::Dependencies
                && matches!(check.state, State::NotScanned | State::Failed)
        });
        for (index, check) in missing.enumerate() {
            if index == 0 {
                let _ = writeln!(text, "{NO_PACKAGES_NOTE}");
            }
            let detail = check.detail.as_deref().unwrap_or_default();
            let _ = writeln!(text, "  {}: {detail}", check.scope);
        }
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str("Security summary\n");
        if let Some(revision) = &self.revision {
            let changes = match self.has_changes {
                Some(false) => "",
                Some(true) => ", with changes that are not committed",
                None => ", changes unknown",
            };
            let _ = writeln!(text, "  Revision: {}{changes}", revision.id());
        }
        for (category, counts) in &self.summary {
            let counts = match counts {
                Some(counts) => describe_counts(counts),
                None => self.why_empty(*category).into(),
            };
            let _ = writeln!(text, "  {}: {counts}", label(category));
        }
        if self.set_aside > 0 {
            let _ = writeln!(
                text,
                "  Not counted, because of a decision or a tool setting: {}",
                self.set_aside
            );
        }
        self.write_steps(&mut text, shows_all);
        text.push_str("\nCoverage\n");
        for check in &self.checks {
            let tool = check
                .tool
                .as_ref()
                .map(|tool| format!(", {tool}"))
                .unwrap_or_default();
            let _ = writeln!(
                text,
                "  {}, {}{tool}: {}",
                label(&check.category),
                check.scope,
                label(&check.state)
            );
            if let Some(detail) = &check.detail {
                let _ = writeln!(text, "    {detail}");
            }
        }
        text.push_str("\nSince the previous scan\n");
        for (category, changes) in &self.changes {
            let line = match changes {
                None => "nothing to compare with".into(),
                Some(changes) => format!(
                    "new {}, still reported {}, resolved {}, no longer reported but not confirmed {}",
                    changes.new,
                    changes.still_reported,
                    changes.resolved,
                    changes.no_longer_reported
                ),
            };
            let _ = writeln!(text, "  {}: {line}", label(category));
        }
        let _ = writeln!(text, "\n{LIMITS_NOTE}");
        text
    }

    fn why_empty(&self, category: Category) -> &'static str {
        let has = |state| {
            self.checks
                .iter()
                .any(|check| check.category == category && check.state == state)
        };
        if has(State::Failed) {
            "failed"
        } else if has(State::NotScanned) {
            "not scanned"
        } else {
            "nothing to check"
        }
    }

    fn write_steps(&self, text: &mut String, shows_all: bool) {
        text.push_str("\nWhat to do first\n");
        if self.steps.is_empty() {
            text.push_str(if self.summary.iter().any(|(_, counts)| counts.is_some()) {
                "  The checks that ran reported nothing\n"
            } else {
                "  No check gave a result\n"
            });
            return;
        }
        let shown = if shows_all {
            self.steps.len()
        } else {
            SHOWN_STEPS
        };
        for (index, step) in self.steps.iter().take(shown).enumerate() {
            let _ = writeln!(text, "  {}. {}", index + 1, title(step));
            for line in details(step) {
                let _ = writeln!(text, "     {line}");
            }
        }
        if self.steps.len() > shown {
            let _ = writeln!(
                text,
                "  {} more. Add --all to see them",
                self.steps.len() - shown
            );
        }
        text.push_str("  See every result with forktail-doctor findings\n");
    }
}

fn title(step: &Step) -> String {
    let subject = &step.subject;
    match (step.kind, &step.target) {
        (StepKind::UpdatePackage, target) => {
            let installed = step
                .installed
                .as_ref()
                .map(|version| format!(" {version}"))
                .unwrap_or_default();
            match target {
                Some(target) => {
                    let major = match target.is_major {
                        Some(true) => ", a version with possible breaking changes",
                        _ => "",
                    };
                    let wanted = match (&target.version, &target.later_than) {
                        (Some(version), _) => format!("{version} or later"),
                        (None, later_than) => {
                            let last = later_than.as_deref().unwrap_or("this one");
                            format!("a version later than {last}")
                        }
                    };
                    format!("Update {subject}{installed} to {wanted}{major}")
                }
                None => {
                    format!(
                        "Replace or review {subject}{installed}, the report gives no fixed version"
                    )
                }
            }
        }
        (StepKind::RemoveSecret, _) => {
            format!("Revoke and remove the secret found by {subject}")
        }
        (StepKind::CheckPublicKey, _) => {
            format!("Check the public key found by {subject}")
        }
        _ => format!("Review the code found by {subject}"),
    }
}

fn first_of(items: &[String], shown: usize) -> String {
    let mut text = items[..items.len().min(shown)].join(", ");
    if items.len() > shown {
        let _ = write!(text, " and {} more", items.len() - shown);
    }
    text
}

fn details(step: &Step) -> Vec<String> {
    let mut lines = Vec::new();
    let mut facts = vec![format!("severity {}", label(&step.severity))];
    if let Some(level) = &step.reported_level
        && step.severity == Severity::Unknown
    {
        facts.push(format!("reported as {level}"));
    }
    match step.dependency_use {
        DependencyUse::Development => facts.push("development only".into()),
        DependencyUse::Runtime => facts.push("used at runtime".into()),
        _ => {}
    }
    if let Some(root) = step
        .brought_in_by
        .as_ref()
        .filter(|root| **root != step.subject)
    {
        facts.push(format!("brought in by {root}"));
    }
    facts.push(match step.findings.len() {
        1 => "1 result".into(),
        count => format!("{count} results"),
    });
    lines.push(facts.join(", "));
    if let Some(place) = &step.exposed_at {
        lines.push(format!(
            "{place} opens the development server to the network"
        ));
    }
    if step.kind == StepKind::CheckPublicKey {
        lines.push(
            "Web pages give this kind of key to every visitor, so it need not be revoked. Limit what an API key may do at its provider"
                .into(),
        );
    }
    if !step.advisories.is_empty() {
        lines.push(first_of(&step.advisories, SHOWN_PLACES));
    }
    if !step.places.is_empty() {
        lines.push(first_of(&step.places, SHOWN_PLACES));
    }
    if step
        .target
        .as_ref()
        .is_some_and(|target| target.source == TargetSource::OutsideAffectedRange)
    {
        lines.push("The version comes from the affected range, so check that it exists".into());
    }
    if step.target.is_some() && step.without_target > 0 {
        lines.push(format!(
            "The report gives no fixed version for {} of these results",
            step.without_target
        ));
    }
    lines
}

pub fn scan(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let (is_online, is_offline) = (args.has("--online"), args.has("--offline"));
    if is_online && is_offline {
        return Err(Failure::usage(
            "--online and --offline cannot be used together".into(),
        ));
    }
    let rules = args.path("--rules")?;
    let seconds: u64 = args
        .parsed("--timeout", "a whole number of seconds")?
        .unwrap_or(DEFAULT_TIMEOUT_SECONDS);
    if seconds == 0 {
        return Err(Failure::usage("--timeout must be at least 1".into()));
    }
    let limit = Duration::from_secs(seconds);
    let mut desk = Desk::open(args)?;
    let root = desk.project.approved_root.clone();
    let toolbox = Toolbox::outside(&root);
    let data = desk.store.path().parent().map(Path::to_path_buf);
    let data = data.unwrap_or_else(|| ".".into());
    let snapshot = Snapshot::take(&root, &data, &toolbox)?;
    if let Some(rules) = &rules {
        snapshot.add_rules(rules)?;
    }
    let mut work = prepare(&snapshot, &root, &toolbox, rules.is_some(), is_online);
    let may_ask = !work.offers.is_empty() && !is_offline && !as_json && is_seen_by_a_person();
    if may_ask && ask(&work.offers, io::stdin().lock(), io::stderr()) {
        work = prepare(&snapshot, &root, &toolbox, rules.is_some(), true);
    }
    if !as_json && !work.jobs.is_empty() {
        let names: Vec<_> = work.jobs.iter().map(|job| job.tool.name).collect();
        eprintln!("Running {}", names.join(", "));
    }
    let mut before = Vec::new();
    for id in desk.store.latest_runs(&desk.project.id)? {
        let run = desk.store.load_run(&desk.project.id, &id)?;
        if run.run().origin == Origin::Provider {
            before.push(run);
        }
    }
    let seen = desk.store.reported_keys(&desk.project.id)?;
    let finished = run_jobs(work.jobs, &toolbox, limit);
    let results = keep_results(&mut desk, &snapshot, finished, limit)?;
    let project_context = read_context(&snapshot, &results.runs);
    let decisions = desk.store.current_decisions(&desk.project.id)?;
    let open: Vec<_> = results
        .runs
        .iter()
        .flat_map(|run| open_findings(run, &decisions, desk.now))
        .collect();
    let reported: usize = results.runs.iter().map(|run| run.findings().len()).sum();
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
    desk.store.save_scan(
        &desk.project,
        &ScanRecord {
            scanned_at: desk.now,
            revision: snapshot.revision.clone(),
            has_changes: snapshot.has_changes,
            checks: checks.clone(),
            context: project_context.clone(),
        },
    )?;
    let summary = SCANNED
        .into_iter()
        .map(|category| {
            let is_known = results.runs.iter().any(|run| is_about(run, category));
            let of_category = open.iter().copied().filter(|f| f.category == category);
            (category, is_known.then(|| count(of_category)))
        })
        .collect();
    let report = Report {
        revision: snapshot.revision.clone(),
        has_changes: snapshot.has_changes,
        summary,
        total: count(open.iter().copied()),
        steps: plan(open.iter().copied(), &project_context),
        checks,
        changes: SCANNED
            .into_iter()
            .map(|category| (category, compare(&before, &results.runs, category, &seen)))
            .collect(),
        set_aside: reported - open.len(),
    };
    let mut outcome = if as_json {
        report.json()?
    } else {
        Outcome::text(report.text(args.has("--all")))
    };
    outcome.code = report.code();
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_yes_allows_the_network() {
        let offers = ["One thing is sent".to_string()];
        for (answer, expected) in [
            ("y\n", true),
            (" YES \r\n", true),
            ("\n", false),
            ("", false),
            ("n\n", false),
            ("yes please\n", false),
        ] {
            let mut shown = Vec::new();
            assert_eq!(
                ask(&offers, answer.as_bytes(), &mut shown),
                expected,
                "{answer:?}"
            );
            let shown = String::from_utf8(shown).unwrap();
            assert!(shown.contains("One thing is sent") && shown.ends_with("[y/N] "));
        }
    }
}
