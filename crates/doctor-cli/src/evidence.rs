use std::{collections::HashSet, fmt::Write, path::Path};

use doctor_core::{
    detect::{AdvisorySet, Detection, MATCHER, State},
    evidence::{Counts, Evidence, Warning},
    impact,
    import::{ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, ReportBytes, read_report},
    model::{
        Category, DependencyUse, Disposition, Finding, Origin, Revision, RevisionConfidence, RunId,
        Severity,
    },
    osv_scanner::read_run_info,
    providers::PROVIDERS,
    release::SCOPE_UNKNOWN,
    schema::SCHEMA_VERSION,
    store::{DeletionPreview, FindingFilter, FindingRow},
    trust::{Attestation, SignedStatement, attested_options},
    yarn_lock::YarnLock,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use crate::{
    args::Args,
    desk::Desk,
    output::{Failure, Outcome},
    trust::read_statement,
};

pub const CATEGORIES: &str =
    "source-security, secrets, dependencies, container, infrastructure, code-quality, unknown";
pub const SEVERITIES: &str = "critical, high, medium, low, info, unknown";
pub const DISPOSITIONS: &str = "open, acknowledged, accepted-risk, false-positive, verified-fixed";
const ROWS: u32 = 100;
const FRESH_HOURS: i64 = 24;
const DEFAULT_RETENTION_DAYS: i64 = 90;

const USES: &str = "runtime, development, unknown";

const ONLY_SAVED: [&str; 5] = [
    "--info",
    "--source",
    "--scope",
    "--revision",
    "--max-age-hours",
];

const STATED_OPTIONS: [&str; 12] = [
    "--run-info",
    "--data-info",
    "--category",
    "--scope",
    "--revision",
    "--ruleset",
    "--tool-version",
    "--observed-at",
    "--skipped",
    "--confirm-complete",
    "--lockfile",
    "--manifest",
];

pub fn wants_json(args: &Args, option: &str) -> Result<bool, Failure> {
    match args.text(option)? {
        None | Some("text") => Ok(false),
        Some("json") => Ok(true),
        Some(_) => Err(Failure::usage(format!("{option} must be text or json"))),
    }
}

pub fn revision(value: &str) -> Result<Revision, Failure> {
    Revision::new(value, RevisionConfidence::UserStated)
        .map_err(|error| Failure::about("--revision", error))
}

pub fn read_lockfile<T>(
    args: &Args,
    parse: fn(&ReportBytes, &ReportBytes, &Limits) -> doctor_core::Result<T>,
) -> Result<Option<T>, Failure> {
    let manifest = args.path("--manifest")?;
    let Some(lockfile) = args.path("--lockfile")? else {
        return match manifest {
            Some(_) => Err(Failure::usage("--manifest needs --lockfile".into())),
            None => Ok(None),
        };
    };
    let is_stated = manifest.is_some();
    let manifest = manifest.unwrap_or_else(|| lockfile.with_file_name("package.json"));
    if !is_stated && !manifest.exists() {
        return Err(Failure::usage(
            "there is no package.json next to the lockfile. Give its place with --manifest".into(),
        ));
    }
    let read = |path: &Path| {
        read_report(path, &Limits::DEFAULT).map_err(|e| Failure::about(&path.to_string_lossy(), e))
    };
    parse(&read(&lockfile)?, &read(&manifest)?, &Limits::DEFAULT)
        .map(Some)
        .map_err(|e| Failure::about("--lockfile", e))
}

pub fn inventory(args: &Args) -> Result<Outcome, Failure> {
    let format = args.text("--format")?.unwrap_or("text");
    if !matches!(format, "json" | "html" | "text") {
        return Err(Failure::usage("--format must be text, json or html".into()));
    }
    let scope = doctor_core::model::scope_name(
        args.text("--scope")?
            .unwrap_or(doctor_core::import::DEFAULT_SCOPE),
    )?;
    let lock = read_lockfile(args, YarnLock::parse)?
        .ok_or_else(|| Failure::usage("--lockfile is required".into()))?;
    let inventory = lock.inventory();
    if format != "text" {
        let report = json!({
            "schema_version": SCHEMA_VERSION,
            "scope": scope,
            "inventory": inventory,
            "security_assessment": "not_performed"
        });
        if format == "html" {
            return Ok(crate::dashboard::render(&report));
        }
        return Outcome::json(&report);
    }
    let summary = &inventory.summary;
    let mut text = format!(
        "Yarn Classic inventory for {scope}\n{} components, {} with unresolved identity or context\nNo security assessment was performed.\n",
        summary.components, summary.unresolved
    );
    if summary.workspace {
        text.push_str("Workspace membership is unknown. Review individual workspace manifests.\n");
    }
    if summary.missing_edges {
        text.push_str("Some dependencies lack exact lockfile entries. Check that the manifest and lockfile belong together.\n");
    }
    for item in &inventory.components {
        let _ = writeln!(
            text,
            "  {} {}  {}  {}{}",
            item.name.as_deref().unwrap_or("unknown"),
            item.version.as_deref().unwrap_or("unknown"),
            label(&item.dependency_use),
            label(&item.relationship),
            if item.unsupported {
                "  unsupported"
            } else {
                ""
            }
        );
    }
    Ok(Outcome::text(text))
}

pub fn assess(args: &Args) -> Result<Outcome, Failure> {
    if args.has("--save") {
        return crate::assessment::save(args);
    }
    if let Some(name) = ONLY_SAVED.iter().find(|name| args.has(name)) {
        return Err(Failure::usage(format!("{name} needs --save")));
    }
    let as_json = wants_json(args, "--format")?;
    let missing = |name: &str| Failure::usage(format!("{name} is required"));
    let inventory =
        read_lockfile(args, YarnLock::inventory_with_gaps)?.ok_or_else(|| missing("--lockfile"))?;
    let path = args
        .path("--advisories")?
        .ok_or_else(|| missing("--advisories"))?;
    let advisories = read_report(&path, &Limits::DEFAULT)
        .and_then(|bytes| AdvisorySet::parse(&bytes, &Limits::DEFAULT, Timestamp::now()))
        .map_err(|error| Failure::about("--advisories", error))?;
    let found = advisories
        .assess(&inventory)
        .map_err(|error| Failure::about("--advisories", error))?;
    let code = match (found.affected > 0, found.has_gap()) {
        (true, _) => 3,
        (false, true) => 4,
        (false, false) => 0,
    };
    let mut outcome = if as_json {
        Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "maturity": "preview",
            "matcher": MATCHER,
            "is_complete": !found.has_gap(),
            "detection": found,
        }))?
    } else {
        Outcome::text(describe_detection(&found))
    };
    outcome.code = code;
    Ok(outcome)
}

fn describe_detection(found: &Detection) -> String {
    let mut text = format!(
        "Preview: Yarn Classic packages compared with {} local advisories\n{} packages: {} affected, {} not affected, {} unresolved\n",
        found.advisories, found.components, found.affected, found.not_affected, found.unresolved
    );
    if found.components == 0 {
        text.push_str("The lockfile lists no packages, so nothing was compared\n");
    }
    if found.missing_edges {
        text.push_str("Some dependencies lack exact lockfile entries. Check that the manifest and lockfile belong together\n");
    }
    if found.workspace {
        text.push_str("Workspace membership is unknown. Packages of other workspaces may be missing from this result\n");
    }
    for row in found.rows.iter().filter(|r| r.state != State::NotAffected) {
        crate::assessment::describe_row(&mut text, &row.clone().into());
    }
    text.push_str("The result covers only the advisories in this file. It does not show that a package is safe\n");
    text
}

pub fn import(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--output")?;
    let wanted = args.required("--format")?;
    if wanted == "npm-audit" && args.path("--lockfile")?.is_some() {
        return Err(Failure::usage(
            "--lockfile reads yarn.lock, so it works only with bun-audit and yarn-audit".into(),
        ));
    }
    let format = ReportFormat::NAMES
        .iter()
        .find(|(name, _)| *name == wanted)
        .map(|(_, format)| *format)
        .ok_or_else(|| {
            let names: Vec<_> = ReportFormat::NAMES.iter().map(|(name, _)| *name).collect();
            Failure::usage(format!("--format must be one of: {}", names.join(", ")))
        })?;
    let input = args
        .path("--input")?
        .ok_or_else(|| Failure::usage("--input is required".into()))?;
    let signed = read_statement(args, &STATED_OPTIONS)?;
    let run_info = args
        .path("--run-info")?
        .map(|path| {
            let limits = Limits {
                max_bytes: 65536,
                ..Limits::DEFAULT
            };
            let bytes = read_report(&path, &limits)?;
            read_run_info(bytes.as_slice())
        })
        .transpose()
        .map_err(|error| Failure::about("--run-info", error))?;
    let (tool_version, tool_run) = match run_info {
        Some(info) => (info.tool_version, Some(info.run)),
        None => (None, None),
    };
    let options = ImportOptions {
        category: args.choice::<Category>("--category", CATEGORIES)?,
        scope: args.text("--scope")?.map(str::to_string),
        revision: args.text("--revision")?.map(revision).transpose()?,
        ruleset: args.text("--ruleset")?.map(str::to_string),
        producer_version: args
            .text("--tool-version")?
            .map(str::to_string)
            .or(tool_version),
        tool_run,
        observed_at: args.parsed("--observed-at", "a time such as 2026-01-02T03:04:05Z")?,
        skipped: args.parsed("--skipped", "a whole number")?,
        confirm_complete: args.has("--confirm-complete"),
        attestation: None,
        lockfile: read_lockfile(args, YarnLock::parse)?.map(YarnLock::into_installed),
        data: args
            .path("--data-info")?
            .map(|path| {
                let limits = Limits {
                    max_bytes: 4096,
                    ..Limits::DEFAULT
                };
                let bytes = read_report(&path, &limits)?;
                doctor_core::data_info::read_data_info(bytes.as_slice())
            })
            .transpose()?,
        origin: Origin::Imported,
    };
    let name = input.to_string_lossy();
    let bytes = read_report(&input, &Limits::DEFAULT).map_err(|e| Failure::about(&name, e))?;
    let mut desk = Desk::open(args)?;
    let options = match &signed {
        Some((statement, signature)) => attested_options(
            &SignedStatement {
                statement,
                signature,
            },
            &bytes,
            &desk.store.trusted_keys(&desk.project.id)?,
        )?,
        None => options,
    };
    let context = ImportContext {
        root: &desk.project.approved_root,
        project_id: desk.project.id.clone(),
        imported_at: desk.now,
        options,
    };
    let batch = import_report(&bytes, format, &context, &Limits::DEFAULT)
        .map_err(|e| Failure::about(&name, e))?;
    let saved = desk.store.save_import(&desk.project, &batch)?;
    let mut runs = Vec::new();
    for id in &saved.run_ids {
        runs.push(desk.store.load_run(&desk.project.id, id)?);
    }
    let mut hidden = Vec::new();
    for run in &runs {
        let listed: HashSet<_> = run.findings().iter().map(|f| &f.key).collect();
        for rival in desk.store.rivals(run)? {
            let missing = rival.findings().iter();
            let missing = missing.filter(|f| !listed.contains(&f.key)).count();
            if missing > 0 {
                hidden.push((rival.run().id.clone(), missing));
            }
        }
    }
    let mut notes: Vec<_> = hidden
        .iter()
        .map(|(id, count)| {
            format!(
                "Note: {} for the same tool, scope and revision has {count} findings that this report does not have. If the reports cover different parts of the project, import each one with its own --scope",
                id.as_str()
            )
        })
        .collect();
    notes.extend(runs.iter().filter_map(hidden_titles));
    if as_json {
        let mut outcome = Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "project_id": desk.project.id,
            "duplicate": saved.duplicate,
            "disagrees_with": hidden.iter().map(|(id, _)| id).collect::<Vec<_>>(),
            "runs": runs.iter().map(|run| summary(run, desk.now)).collect::<Vec<_>>(),
        }))?;
        outcome.notes = notes;
        return Ok(outcome);
    }
    let is_declared = desk.store.scope(&desk.project.id)?.is_some();
    let mut text = String::new();
    if saved.duplicate {
        text.push_str("This report was imported before. The first import was kept.\n\n");
    }
    for run in &runs {
        describe_run(&mut text, run, desk.now, is_declared);
        text.push('\n');
    }
    let mut outcome = Outcome::text(text);
    outcome.notes = notes;
    Ok(outcome)
}

fn summary(evidence: &Evidence, now: Timestamp) -> Value {
    let run = evidence.run();
    let total = |pick: fn(&doctor_core::model::Coverage) -> Option<u64>| -> Option<u64> {
        evidence.coverage().iter().map(pick).sum()
    };
    let age = run.age_at(now);
    json!({
        "schema_version": SCHEMA_VERSION,
        "run_id": run.id,
        "project_id": run.project_id,
        "tool": run.producer,
        "scope": run.scope,
        "status": run.status,
        "revision": run.revision.as_ref().map(Revision::id),
        "revision_confidence": run.revision.as_ref().map(Revision::confidence),
        "attested_by": run.attestation,
        "origin":run.origin,
        "inventory":run.inventory,
        "data":run.data,
        "tool_run": run.tool_run,
        "data_freshness":run.data.as_ref().map(|d|d.freshness(now,run.observed_at,SignedDuration::from_hours(FRESH_HOURS))),
        "observed_at": run.observed_at,
        "imported_at": run.imported_at,
        "freshness": freshness(age),
        "counts": evidence.counts(),
        "coverage": {
            "checked": total(|row| row.checked),
            "skipped": total(|row| row.skipped),
            "reasons": evidence.coverage().iter().flat_map(|row| &row.reasons).collect::<Vec<_>>(),
        },
        "warnings": evidence.warnings(),
        "policy": "not_evaluated",
    })
}

pub fn describe_inputs(
    text: &mut String,
    inventory: Option<&doctor_core::inventory::InventorySummary>,
    data: Option<&doctor_core::model::AdvisoryData>,
    age: Option<doctor_core::assessment::Freshness>,
) {
    if let Some(info) = inventory {
        let _ = writeln!(
            text,
            "Inventory: {} components, {} with unresolved identity or context",
            info.components, info.unresolved
        );
        if info.workspace || info.missing_edges {
            text.push_str("Check workspace membership and missing or inferred dependency links.\n");
        }
    }
    if let Some(data) = data {
        let revision = data.revision.as_ref().map_or("unknown", |s| s.as_str());
        let age = age.as_ref().map(label).unwrap_or_else(|| "unknown".into());
        let date = |value: Option<Timestamp>| {
            value.map_or_else(|| "unknown".to_owned(), |time| time.to_string())
        };
        let _ = writeln!(
            text,
            "Advisory data (user stated): {} revision {revision}, {age}, published {}, acquired {}",
            data.source,
            date(data.published_at),
            date(data.acquired_at)
        );
    }
}

fn freshness(age: Option<SignedDuration>) -> &'static str {
    match age {
        None => "unknown",
        Some(age) if age > SignedDuration::from_hours(FRESH_HOURS) => "stale",
        Some(_) => "current",
    }
}

pub fn label(value: &impl serde::Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(name)) => name.replace('_', " ").to_lowercase(),
        _ => String::new(),
    }
}

pub fn describe_counts(counts: &Counts) -> String {
    format!(
        "critical {}, high {}, medium {}, low {}, info {}, unknown severity {}",
        counts.critical, counts.high, counts.medium, counts.low, counts.info, counts.unknown
    )
}

fn describe_run(text: &mut String, evidence: &Evidence, now: Timestamp, is_declared: bool) {
    let run = evidence.run();
    let version = run
        .producer
        .version
        .as_ref()
        .map(|version| format!(" {version}"))
        .unwrap_or_default();
    let known = |value: Option<u64>| value.map_or("unknown".into(), |count| count.to_string());
    let _ = writeln!(text, "Run: {}", run.id.as_str());
    let _ = writeln!(text, "Tool: {}{version}", run.producer.name);
    let _ = writeln!(text, "Scope: {}", run.scope);
    let _ = writeln!(text, "Status: {}", label(&run.status));
    let _ = writeln!(
        text,
        "Revision: {}",
        run.revision
            .as_ref()
            .map_or("unknown", |revision| revision.id())
    );
    let origin = run.attestation.as_ref().map_or_else(
        || "not verified, stated by the report or the person importing it".into(),
        |Attestation { key_name, .. }| format!("signed with the trusted key {key_name}"),
    );
    let _ = writeln!(text, "Origin: {}", label(&run.origin));
    let _ = writeln!(text, "Verification: {origin}");
    describe_inputs(
        text,
        run.inventory.as_ref(),
        run.data.as_ref(),
        run.data.as_ref().map(|d| {
            d.freshness(
                now,
                run.observed_at,
                SignedDuration::from_hours(FRESH_HOURS),
            )
        }),
    );
    let observed = match (run.observed_at, run.age_at(now)) {
        (Some(time), Some(age)) => {
            let stale = if freshness(Some(age)) == "stale" {
                ", stale"
            } else {
                ""
            };
            format!("{time} ({} hours ago{stale})", age.as_hours())
        }
        (Some(time), None) => format!("{time} (in the future, so its age is unknown)"),
        (None, _) => "unknown".into(),
    };
    let _ = writeln!(text, "Observed: {observed}");
    let _ = writeln!(text, "Imported: {}", run.imported_at);
    for row in evidence.coverage() {
        let _ = writeln!(
            text,
            "Coverage: {}, {}, checked {}, skipped {}",
            label(&row.category),
            label(&row.completeness),
            known(row.checked),
            known(row.skipped)
        );
        for reason in &row.reasons {
            let _ = writeln!(text, "  {reason}");
        }
    }
    if !evidence.warnings().is_empty() {
        let warnings: Vec<_> = evidence.warnings().iter().map(label).collect();
        let _ = writeln!(text, "Warnings: {}", warnings.join(", "));
    }
    if evidence.findings().is_empty() {
        let _ = writeln!(text, "No findings reported for scope {}", run.scope);
    } else {
        let _ = writeln!(text, "Findings: {}", describe_counts(&evidence.counts()));
    }
    if let Some([runtime, development, unknown]) = count_uses(evidence) {
        let _ = writeln!(
            text,
            "Dependency use: runtime {runtime}, development only {development}, unknown {unknown}"
        );
    }
    if !is_declared {
        let _ = writeln!(text, "Project {}", SCOPE_UNKNOWN.replacen('C', "c", 1));
    }
    let _ = writeln!(text, "Policy: not evaluated");
}

fn count_uses(evidence: &Evidence) -> Option<[usize; 3]> {
    let count = |wanted: DependencyUse| {
        let findings = evidence.findings().iter();
        findings.filter(|f| f.dependency_use == wanted).count()
    };
    let known = [DependencyUse::Runtime, DependencyUse::Development].map(count);
    (known != [0, 0]).then(|| [known[0], known[1], count(DependencyUse::Unknown)])
}

fn describe_place(finding: &Finding) -> String {
    match (&finding.location, &finding.component) {
        (Some(location), _) => match location.line {
            Some(line) => format!("{}:{line}", location.path.as_str()),
            None => location.path.as_str().to_string(),
        },
        (None, Some(component)) => match &finding.installed_version {
            Some(version) => format!("{component} {version}"),
            None => format!("{component} (version unknown)"),
        },
        (None, None) => "location not available".into(),
    }
}

fn describe_finding(text: &mut String, finding: &Finding, disposition: Option<Disposition>) {
    let mut notes = Vec::new();
    if let Some(disposition) = disposition.filter(|value| *value != Disposition::Open) {
        notes.push(label(&disposition));
    }
    if finding.suppressed_by_tool {
        notes.push("suppressed in the tool".into());
    }
    if finding.dependency_use == DependencyUse::Development {
        notes.push("development only".into());
    }
    let notes = if notes.is_empty() {
        String::new()
    } else {
        format!(" [{}]", notes.join(", "))
    };
    let _ = writeln!(
        text,
        "{:<8} {}  {}  {}{notes}\n         {}",
        label(&finding.severity),
        finding.id.as_str(),
        finding.rule_id,
        describe_place(finding),
        finding.title
    );
}

fn chosen_run(args: &Args, desk: &Desk) -> Result<RunId, Failure> {
    match (args.text("--run")?, args.has("--latest")) {
        (Some(_), true) => Err(Failure::usage("use --run or --latest, not both".into())),
        (Some(id), false) => RunId::parse(id).map_err(|e| Failure::about("--run", e)),
        (None, _) => desk
            .store
            .latest_import(&desk.project.id)?
            .into_iter()
            .next()
            .ok_or_else(|| Failure::usage("the latest import has no runs".into())),
    }
}

pub fn report(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let id = chosen_run(args, &desk)?;
    let evidence = desk.store.load_run(&desk.project.id, &id)?;
    let mut related = desk.store.sibling_runs(&id)?;
    related.retain(|other| *other != id);
    if as_json {
        let mut value = summary(&evidence, desk.now);
        value["related_runs"] = json!(related);
        value["findings"] = json!(evidence.findings());
        value["components"] = json!(evidence.components().len());
        return Outcome::json(&value);
    }
    let is_declared = desk.store.scope(&desk.project.id)?.is_some();
    let mut text = String::new();
    describe_run(&mut text, &evidence, desk.now, is_declared);
    if !related.is_empty() {
        let related: Vec<_> = related.iter().map(RunId::as_str).collect();
        let _ = writeln!(
            text,
            "Other runs in the same report: {}",
            related.join(", ")
        );
    }
    let findings = evidence.findings();
    if !findings.is_empty() {
        text.push('\n');
    }
    for finding in findings.iter().take(ROWS as usize) {
        describe_finding(&mut text, finding, None);
    }
    if findings.len() > ROWS as usize {
        let _ = writeln!(
            text,
            "\n{} more findings. Use findings --run {} --offset {ROWS} to see them",
            findings.len() - ROWS as usize,
            id.as_str()
        );
    }
    Ok(Outcome::text(text))
}

fn hidden_titles(evidence: &Evidence) -> Option<String> {
    evidence
        .warnings()
        .contains(&Warning::TitlesHidden)
        .then(|| {
            format!(
                "Note: {} was imported by an older version that could keep secrets in rule titles, so rule IDs are shown instead. The stored record is unchanged. Import a new report to see titles again",
                evidence.run().id.as_str()
            )
        })
}

pub fn export(args: &Args) -> Result<Outcome, Failure> {
    let desk = Desk::open(args)?;
    let id = chosen_run(args, &desk)?;
    let evidence = desk.store.load_run(&desk.project.id, &id)?;
    let mut outcome = Outcome::json(&evidence)?;
    outcome.notes.extend(hidden_titles(&evidence));
    Ok(outcome)
}

pub fn findings(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let run = args
        .text("--run")?
        .map(RunId::parse)
        .transpose()
        .map_err(|e| Failure::about("--run", e))?;
    let filter = FindingFilter {
        project: (!args.has("--all-projects")).then(|| desk.project.id.clone()),
        latest_only: run.is_none() && !args.has("--all-runs"),
        run,
        revision: args.text("--revision")?.map(str::to_string),
        tool: args.text("--tool")?.map(str::to_string),
        category: args.choice("--category", CATEGORIES)?,
        severity: args.choice::<Severity>("--severity", SEVERITIES)?,
        disposition: args.choice("--disposition", DISPOSITIONS)?,
        dependency_use: args.choice("--use", USES)?,
        finding_id: None,
        now: desk.now,
        limit: args.parsed("--limit", "a whole number")?.unwrap_or(ROWS),
        offset: args.parsed("--offset", "a whole number")?.unwrap_or(0),
    };
    let page = desk.store.search(&filter)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "total": page.total,
            "unknown_severity": page.unknown_severity,
            "offset": filter.offset,
            "findings": page.rows,
        }));
    }
    let mut text = format!(
        "{} findings, {} with unknown severity\n",
        page.total, page.unknown_severity
    );
    if page.total == 0 {
        text.push_str("No stored finding matches these filters. This does not show that the project is free of problems\n");
    }
    for row in &page.rows {
        describe_finding(&mut text, &row.finding, Some(row.disposition));
        let _ = writeln!(text, "         {} in run {}", row.tool, row.run_id.as_str());
    }
    let shown = u64::from(filter.offset) + page.rows.len() as u64;
    if shown < page.total {
        let _ = writeln!(text, "\nUse --offset {shown} to see more");
    }
    Ok(Outcome::text(text))
}

pub fn find(args: &Args, desk: &Desk, id: &str) -> Result<FindingRow, Failure> {
    let run = args
        .text("--run")?
        .map(RunId::parse)
        .transpose()
        .map_err(|e| Failure::about("--run", e))?;
    let search = |latest_only| {
        desk.store.search(&FindingFilter {
            project: Some(desk.project.id.clone()),
            run: run.clone(),
            latest_only,
            finding_id: Some(id.to_string()),
            now: desk.now,
            limit: 1,
            ..Default::default()
        })
    };
    let mut rows = search(run.is_none())?.rows;
    if rows.is_empty() {
        rows = search(false)?.rows;
    }
    rows.pop().ok_or_else(|| {
        Failure::usage("no such finding in this project. Use findings to list them".into())
    })
}

pub fn finding(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let row = find(args, &desk, args.required("--id")?)?;
    let decisions = desk
        .store
        .decision_history(&desk.project.id, &row.finding.key.value)?;
    let mut refreshed = Vec::new();
    for id in &row.finding.advisories {
        refreshed.extend(desk.store.advisory(id.as_str())?);
    }
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "finding": row,
            "decisions": decisions,
            "advisory_data": refreshed,
        }));
    }
    let finding = &row.finding;
    let or_unknown = |value: Option<String>| value.unwrap_or_else(|| "unknown".into());
    let mut text = format!("{}\n", finding.title);
    let mut line = |name: &str, value: String| {
        let _ = writeln!(text, "{name}: {value}");
    };
    line("Finding", finding.id.as_str().into());
    line("Severity", label(&finding.severity));
    line(
        "Severity from the tool",
        or_unknown(finding.original_severity.as_ref().map(ToString::to_string)),
    );
    line(
        "Severity source",
        or_unknown(finding.severity_source.as_ref().map(label)),
    );
    line("Category", label(&finding.category));
    line("Rule", finding.rule_id.to_string());
    line("Location", describe_place(finding));
    line("Tool", row.tool.to_string());
    line("Run", row.run_id.as_str().into());
    line("Revision", or_unknown(row.revision.clone()));
    if finding.category == Category::Dependencies {
        let join = |list: &[doctor_core::text::SafeText]| {
            let list: Vec<_> = list.iter().map(ToString::to_string).collect();
            if list.is_empty() {
                "none given".into()
            } else {
                list.join(", ")
            }
        };
        line(
            "Installed version",
            or_unknown(finding.installed_version.as_ref().map(ToString::to_string)),
        );
        line(
            "Affected versions",
            or_unknown(finding.affected_range.as_ref().map(ToString::to_string)),
        );
        line("Dependency use", label(&finding.dependency_use));
        line(
            "Brought in by",
            or_unknown(finding.brought_in_by.as_ref().map(ToString::to_string)),
        );
        line("Fix reported by the source", join(&finding.reported_fixes));
        line("Advisories", join(&finding.advisories));
        for advisory in &refreshed {
            let fixes: Vec<_> = advisory.fixed_versions.iter().map(String::as_str).collect();
            let fixes = if fixes.is_empty() {
                "no fix listed".into()
            } else {
                fixes.join(", ")
            };
            let withdrawn = if advisory.withdrawn_at.is_some() {
                ", withdrawn"
            } else {
                ""
            };
            line(
                &format!("  {} from OSV, {}", advisory.id, advisory.fetched_at),
                format!("{fixes}{withdrawn}"),
            );
        }
    }
    line(
        "Guidance",
        finding
            .reference
            .as_ref()
            .map_or("none given by the tool".into(), |url| url.as_str().into()),
    );
    line("Decision", label(&row.disposition));
    for decision in &decisions {
        let expiry = decision
            .expires_at
            .map(|time| format!(", until {time}"))
            .unwrap_or_default();
        let runs: Vec<_> = decision.confirmed_by.iter().map(RunId::as_str).collect();
        let evidence = match (decision.disposition, runs.is_empty()) {
            (Disposition::VerifiedFixed, true) => " without a check that confirms it".into(),
            (Disposition::VerifiedFixed, false) => format!(", confirmed by {}", runs.join(", ")),
            _ => String::new(),
        };
        line(
            &format!("  {}", decision.created_at),
            format!(
                "{} by {}{evidence}{expiry}. {}",
                label(&decision.disposition),
                decision.actor,
                decision.rationale
            ),
        );
    }
    Ok(Outcome::text(text))
}

pub fn history(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let runs = desk.store.history(&desk.project.id)?;
    let baseline = desk.store.baseline(&desk.project.id)?;
    let snapshots = desk.store.snapshots(&desk.project.id)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "project_id": desk.project.id,
            "runs": runs,
            "snapshots": snapshots,
            "baseline": baseline,
        }));
    }
    let mut text = format!("{} runs for {}\n", runs.len(), desk.project.name);
    for entry in &runs {
        let run = &entry.run;
        let observed = run
            .observed_at
            .map_or("time unknown".into(), |time| time.to_string());
        let pinned = if entry.pinned {
            ", kept for the baseline"
        } else {
            ""
        };
        let _ = writeln!(
            text,
            "\n{}  {}  {observed}  {}{pinned}\n  scope {}, revision {}\n  {}",
            run.id.as_str(),
            run.producer.name,
            label(&run.status),
            run.scope,
            run.revision
                .as_ref()
                .map_or("unknown", |revision| revision.id()),
            describe_counts(&entry.counts)
        );
    }
    if !snapshots.is_empty() {
        text.push_str("\nSnapshots\n");
    }
    for snapshot in &snapshots {
        let mark = if Some(snapshot.id()) == baseline.as_ref() {
            "  baseline"
        } else {
            ""
        };
        let _ = writeln!(
            text,
            "{}  {}  {} runs{mark}",
            snapshot.id().as_str(),
            snapshot.evaluated_at(),
            snapshot.run_ids().len()
        );
    }
    Ok(Outcome::text(text))
}

pub fn forget(args: &Args) -> Result<Outcome, Failure> {
    delete(args, None)
}

pub fn prune(args: &Args) -> Result<Outcome, Failure> {
    let days: i64 = args
        .parsed::<u16>("--days", "a number of days up to 65535")?
        .map_or(DEFAULT_RETENTION_DAYS, i64::from);
    delete(args, Some(days))
}

fn delete(args: &Args, days: Option<i64>) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let confirmed = args.has("--yes");
    let mut desk = Desk::open(args)?;
    let before = days.map(|days| desk.now - SignedDuration::from_hours(24 * days));
    let affected = if confirmed {
        desk.store.delete_history(&desk.project.id, before)?
    } else {
        desk.store.preview_deletion(&desk.project.id, before)?
    };
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "deleted": confirmed,
            "affected": affected,
        }));
    }
    let DeletionPreview {
        imports,
        runs,
        findings,
        snapshots,
        decisions,
        scans,
        approximate_bytes,
        ..
    } = affected;
    let verb = if confirmed {
        "Deleted"
    } else {
        "This would delete"
    };
    let mut text = format!(
        "{verb} {imports} imports, {runs} runs, {findings} findings, {snapshots} snapshots, {scans} scan summaries and {decisions} decisions, about {} KB\n",
        approximate_bytes.div_ceil(1024)
    );
    text.push_str("Project files are not touched. Copies you exported earlier are not removed\n");
    if days.is_none() {
        text.push_str("This also covers its watched folders, notices, deployments and fix records. Release passports are kept\n");
    }
    if !confirmed {
        text.push_str("Nothing was deleted. Run the command again with --yes to delete\n");
    }
    Ok(Outcome::text(text))
}

pub fn impact(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let page = desk.store.search(&FindingFilter {
        latest_only: true,
        category: Some(Category::Dependencies),
        now: desk.now,
        limit: u32::MAX,
        ..Default::default()
    })?;
    let groups = impact::group(&page.rows);
    let projects = desk.store.projects()?;
    if as_json {
        let names: serde_json::Map<_, _> = projects
            .iter()
            .map(|project| (project.id.as_str().to_string(), json!(project.name)))
            .collect();
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "projects": names,
            "groups": groups,
        }));
    }
    let mut text = format!(
        "{} dependency issues in {} projects\n",
        groups.len(),
        projects.len()
    );
    for group in &groups {
        let advisories: Vec<_> = group.advisories.iter().map(String::as_str).collect();
        let _ = writeln!(
            text,
            "\n{:<8} {}  {}\n         {} projects, {} modules, {} reports",
            label(&group.severity),
            group.component.as_deref().unwrap_or("component unknown"),
            advisories.join(", "),
            group.projects,
            group.modules,
            group.occurrences.len()
        );
        if group.severity_conflict {
            text.push_str("         Sources disagree about the severity\n");
        }
        if group.fix_conflict {
            text.push_str("         Sources disagree about the fix\n");
        }
        for occurrence in &group.occurrences {
            let name = projects
                .iter()
                .find(|project| project.id == occurrence.project_id)
                .map_or(occurrence.project_id.as_str(), |project| {
                    project.name.as_str()
                });
            let fixes = if occurrence.reported_fixes.is_empty() {
                "no fix reported".into()
            } else {
                occurrence.reported_fixes.join(", ")
            };
            let _ = writeln!(
                text,
                "         {name}, {}: installed {}, {} ({}, {fixes})",
                occurrence.module,
                occurrence
                    .installed_version
                    .as_deref()
                    .unwrap_or("version unknown"),
                label(&occurrence.severity),
                occurrence.tool
            );
        }
    }
    Ok(Outcome::text(text))
}

pub fn providers(args: &Args) -> Result<Outcome, Failure> {
    if wants_json(args, "--format")? {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "providers": PROVIDERS,
        }));
    }
    let mut text = String::new();
    for provider in PROVIDERS {
        let _ = writeln!(
            text,
            "{} ({})\n  License: {}\n  Attribution: {}\n  Reuse: {}\n  Updates: {}\n  Terms: {}\n  Reviewed: {}\n",
            provider.name,
            provider.id,
            provider.license,
            provider.attribution,
            provider.permitted_reuse,
            provider.update_cadence,
            if provider.terms_url.is_empty() {
                "see each tool"
            } else {
                provider.terms_url
            },
            provider.last_reviewed
        );
    }
    Ok(Outcome::text(text))
}
