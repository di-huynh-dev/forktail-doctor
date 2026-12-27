use std::{
    fmt::Write,
    process::{Command, Stdio},
};

use doctor_core::{
    advisory::ENDPOINT,
    import::ReportFormat,
    model::{Category, Finding, JobState, SourceId},
    release::SCOPE_UNKNOWN,
    schedule::{Repeat, Schedule},
    schema::SCHEMA_VERSION,
    store::{Source, SourceKind},
};
use jiff::{SignedDuration, civil};
use serde_json::json;

use crate::{
    args::Args,
    desk::Desk,
    evidence::{CATEGORIES, label, wants_json},
    net::Osv,
    output::{Failure, Outcome},
};

const WEEKDAYS: &[&str] = &["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const BOUNDARY: &str =
    "Refreshes happen only when monitor run is started, by you, your system scheduler or CI";

fn source_id(args: &Args) -> Result<SourceId, Failure> {
    SourceId::parse(args.required("--source")?).map_err(|error| Failure::about("--source", error))
}

fn describe_schedule(schedule: &Schedule) -> String {
    let when = match schedule.repeat {
        Repeat::Manual => "manual".into(),
        Repeat::Daily { at } => format!("daily at {at} {}", schedule.time_zone),
        Repeat::Weekly { day, at } => {
            let day = usize::try_from(day - 1)
                .ok()
                .and_then(|day| WEEKDAYS.get(day));
            format!(
                "weekly on {} at {at} {}",
                day.unwrap_or(&"?"),
                schedule.time_zone
            )
        }
        Repeat::EveryHours { hours } => format!("every {hours} hours"),
        _ => "custom".into(),
    };
    match (schedule.repeat, schedule.enabled) {
        (Repeat::Manual, _) => when,
        (_, true) => format!("{when}, on"),
        (_, false) => format!("{when}, paused"),
    }
}

fn describe_source(source: &Source) -> String {
    let what = match &source.source {
        SourceKind::Folder {
            path,
            format,
            scope,
            ..
        } => format!(
            "{format} reports in {}, scope {}",
            crate::output::plain(path),
            crate::output::plain(scope.as_deref().unwrap_or("project"))
        ),
        SourceKind::Advisories => format!("public advisory data from {ENDPOINT}"),
        SourceKind::Assessments { source } => format!(
            "saved inventories, compared again with local advisory data from {}",
            crate::output::plain(source)
        ),
        _ => "unknown source".into(),
    };
    format!(
        "{}  {what}\n  {}",
        source.id.as_str(),
        describe_schedule(&source.schedule)
    )
}

fn show_source(source: &Source, as_json: bool, title: &str) -> Result<Outcome, Failure> {
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "source": source}));
    }
    Ok(Outcome::text(format!(
        "{title}\n{}\n{BOUNDARY}",
        describe_source(source)
    )))
}

pub fn add_folder(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--output")?;
    let folder = args
        .path("--folder")?
        .ok_or_else(|| Failure::usage("--folder is required".into()))?;
    let folder = folder
        .canonicalize()
        .map_err(|error| Failure::about("--folder", doctor_core::Error::Io(error.kind())))?;
    let format = args.required("--format")?;
    if !ReportFormat::NAMES.iter().any(|(name, _)| *name == format) {
        return Err(Failure::usage(
            "--format must be one of: sarif, cyclonedx, bun-audit, yarn-audit, npm-audit".into(),
        ));
    }
    let source = SourceKind::Folder {
        path: folder
            .to_str()
            .ok_or_else(|| Failure::usage("the folder name is not valid Unicode".into()))?
            .to_string(),
        format: format.to_string(),
        scope: args.text("--scope")?.map(str::to_string),
        category: args.choice::<Category>("--category", CATEGORIES)?,
        ruleset: args.text("--ruleset")?.map(str::to_string),
    };
    let mut desk = Desk::open(args)?;
    let source = desk.store.add_source(&desk.project, source)?;
    show_source(
        &source,
        as_json,
        "Added. It is off until you set a schedule",
    )
}

pub fn add_advisories(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let mut desk = Desk::open(args)?;
    if args.has("--yes") {
        let source = desk
            .store
            .add_source(&desk.project, SourceKind::Advisories)?;
        return show_source(
            &source,
            as_json,
            "Added. It is off until you set a schedule",
        );
    }
    let ids = desk.store.advisory_ids(&desk.project.id)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "enabled": false,
            "destination": ENDPOINT,
            "outbound_fields": ["public advisory ID"],
            "current_ids": ids,
        }));
    }
    let mut text = format!(
        "Destination: {ENDPOINT}\nSent: one public advisory ID per request, and your IP address as with any request\nNever sent: package names, versions, lockfiles, registry addresses, paths or project names\n\nIDs that would be sent now: {}\n",
        ids.len()
    );
    for id in &ids {
        let _ = writeln!(text, "  {id}");
    }
    text.push_str(
        "\nNothing was enabled. Run the command again with --yes to allow these requests",
    );
    Ok(Outcome::text(text))
}

pub fn add_assessment(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let source = args.required("--source")?.to_string();
    let mut desk = Desk::open(args)?;
    let kind = SourceKind::Assessments { source };
    let source = desk.store.add_source(&desk.project, kind)?;
    show_source(
        &source,
        as_json,
        "Added. It is off until you set a schedule. It never reads project files or the network",
    )
}

pub fn schedule(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let id = source_id(args)?;
    let at = || -> Result<civil::Time, Failure> {
        Ok(args
            .parsed("--time", "a time such as 09:00")?
            .unwrap_or(civil::time(9, 0, 0, 0)))
    };
    let repeat = match args.required("--every")? {
        "manual" => Repeat::Manual,
        "day" => Repeat::Daily { at: at()? },
        "week" => {
            let wanted = args.text("--weekday")?.unwrap_or("mon");
            let day = (1..).zip(WEEKDAYS).find(|(_, name)| **name == wanted);
            let (day, _) = day.ok_or_else(|| {
                Failure::usage(format!("--weekday must be one of: {}", WEEKDAYS.join(", ")))
            })?;
            Repeat::Weekly { day, at: at()? }
        }
        other => {
            let hours = other
                .strip_suffix('h')
                .and_then(|hours| hours.parse().ok())
                .ok_or_else(|| {
                    Failure::usage("--every must be manual, day, week or hours such as 6h".into())
                })?;
            Repeat::EveryHours { hours }
        }
    };
    let schedule = Schedule {
        repeat,
        time_zone: args.text("--time-zone")?.unwrap_or("UTC").to_string(),
        enabled: repeat != Repeat::Manual,
    };
    let mut desk = Desk::open(args)?;
    let source = desk.store.set_schedule(&id, schedule)?;
    show_source(&source, as_json, "Schedule saved")
}

fn switch(args: &Args, enabled: bool) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let id = source_id(args)?;
    let mut desk = Desk::open(args)?;
    let mut schedule = desk.store.source(&id)?.schedule;
    schedule.enabled = enabled && schedule.repeat != Repeat::Manual;
    let source = desk.store.set_schedule(&id, schedule)?;
    show_source(&source, as_json, if enabled { "Resumed" } else { "Paused" })
}

pub fn pause(args: &Args) -> Result<Outcome, Failure> {
    switch(args, false)
}

pub fn resume(args: &Args) -> Result<Outcome, Failure> {
    switch(args, true)
}

pub fn remove(args: &Args) -> Result<Outcome, Failure> {
    let id = source_id(args)?;
    let mut desk = Desk::open(args)?;
    desk.store.remove_source(&id)?;
    Ok(Outcome::text(
        "Removed the source and its job log. Imported reports were kept".into(),
    ))
}

pub fn list(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let sources = desk.store.sources()?;
    let jobs = desk.store.jobs(20)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "sources": sources,
            "jobs": jobs,
        }));
    }
    let mut text = format!("{} sources\n", sources.len());
    for source in &sources {
        let _ = writeln!(text, "{}", describe_source(source));
    }
    if !jobs.is_empty() {
        text.push_str("\nRecent jobs\n");
    }
    for job in &jobs {
        let retry = job
            .retry_at
            .map(|at| format!(", next try {at}"))
            .unwrap_or_default();
        let _ = writeln!(
            text,
            "{}  {}  {}{retry}\n  {}",
            job.number,
            job.source_id.as_str(),
            label(&job.state),
            job.detail.as_deref().unwrap_or("not started")
        );
    }
    let _ = writeln!(text, "\n{BOUNDARY}");
    Ok(Outcome::text(text))
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let mut desk = Desk::open(args)?;
    let only = args.has("--source").then(|| source_id(args)).transpose()?;
    match &only {
        Some(id) => desk.store.enqueue_now(id, desk.now)?,
        None => desk.store.enqueue_due(desk.now)?,
    }
    let reports = desk.store.run_jobs(desk.now, &Osv::new(), only.as_ref())?;
    let notices: usize = reports.iter().map(|report| report.notices).sum();
    if args.has("--notify") && notices > 0 {
        notify(notices);
    }
    let failed = reports
        .iter()
        .any(|report| matches!(report.state, JobState::Failed));
    let mut outcome = if as_json {
        Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "jobs": reports,
            "new_notices": notices,
        }))?
    } else {
        let mut text = String::new();
        if reports.is_empty() {
            text.push_str("Nothing is due\n");
        }
        for report in &reports {
            let _ = writeln!(
                text,
                "{}  {}  {}",
                report.source_id.as_str(),
                label(&report.state),
                report.detail
            );
        }
        if notices > 0 {
            let _ = writeln!(
                text,
                "{notices} new notices. Use monitor inbox to read them"
            );
        }
        Outcome::text(text)
    };
    outcome.code = u8::from(failed);
    Ok(outcome)
}

fn notify(count: usize) {
    let message = format!("{count} security updates need a look");
    let mut command = if cfg!(target_os = "macos") {
        let mut command = Command::new("/usr/bin/osascript");
        command.arg("-e").arg(format!(
            "display notification \"{message}\" with title \"Forktail Doctor\""
        ));
        command
    } else if cfg!(target_os = "linux") {
        let mut command = Command::new("notify-send");
        command.args(["Forktail Doctor", &message]);
        command
    } else {
        return;
    };
    let _ = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn cancel(args: &Args) -> Result<Outcome, Failure> {
    let number = args
        .parsed("--job", "a job number")?
        .ok_or_else(|| Failure::usage("--job is required".into()))?;
    let mut desk = Desk::open(args)?;
    desk.store.cancel_job(number, desk.now)?;
    Ok(Outcome::text(
        "Cancelled. Reports saved earlier were kept".into(),
    ))
}

pub fn inbox(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let mut desk = Desk::open(args)?;
    let notices = desk.store.notices(!args.has("--all"))?;
    let projects = desk.store.projects()?;
    if args.has("--mark-seen") {
        desk.store.mark_notices_seen()?;
    }
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "notices": notices}));
    }
    let mut text = format!("{} notices\n", notices.len());
    for notice in &notices {
        let project = projects
            .iter()
            .find(|project| project.id == notice.project_id);
        let _ = writeln!(
            text,
            "{}  {}  {}\n  {}{}",
            notice.created_at,
            label(&notice.event),
            project.map_or("unknown project", |project| project.name.as_str()),
            notice.title,
            notice
                .finding_id
                .as_ref()
                .map(|id| format!(" ({})", id.as_str()))
                .unwrap_or_default()
        );
    }
    Ok(Outcome::text(text))
}

pub fn status(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let projects = desk.store.status(desk.now)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "projects": projects}));
    }
    let mut text = format!("{} projects\n", projects.len());
    for project in &projects {
        let at = |time: Option<jiff::Timestamp>, none: &str| {
            time.map_or(none.to_string(), |time| time.to_string())
        };
        let counts = &project.counts;
        let _ = writeln!(
            text,
            "\n{}\n  critical {}, high {}, unknown severity {}\n  {} reports, {} stale, {} incomplete\n  Newest evidence: {}\n  Last attempt: {}\n  Last success: {}\n  Next refresh: {}",
            project.name,
            counts.critical,
            counts.high,
            counts.unknown,
            project.reports,
            project.stale,
            project.incomplete,
            at(project.last_observed_at, "unknown"),
            at(project.last_attempt_at, "never"),
            at(project.last_success_at, "never"),
            at(project.next_refresh_at, "not scheduled")
        );
        for watch in &project.monitoring {
            let _ = writeln!(
                text,
                "  Reassessment with {}{}\n    Last full scan: {}\n    Last reassessment: {}\n    Last completed run: {}\n    Last data refresh: {}\n    Next due: {}{}",
                watch.source,
                if watch.is_scheduled {
                    ""
                } else {
                    ", not scheduled"
                },
                at(watch.last_full_scan_at, "never"),
                at(watch.last_reassessment_at, "never"),
                at(watch.last_completed_run_at, "never"),
                at(watch.last_refresh_at, "never"),
                at(watch.next_due_at, "not scheduled"),
                if watch.is_overdue { ", overdue" } else { "" }
            );
            if let Some(age) = &watch.data_age {
                let _ = writeln!(
                    text,
                    "    Data: {}, age {}, limit {} hours. {}",
                    label(&age.freshness),
                    age.age_hours
                        .map_or("unknown".into(), |hours| format!("{hours} hours")),
                    age.limit_hours,
                    age.reason
                );
            }
            if let Some(failed) = &watch.last_failed_run {
                let detail = failed.detail.as_deref().unwrap_or("no detail");
                let _ = writeln!(text, "    Last failed run: {}. {detail}", failed.at);
            }
            if let Some(failed) = &watch.last_failed_refresh {
                let detail = failed.reason.as_deref().unwrap_or("no detail");
                let _ = writeln!(
                    text,
                    "    Last failed refresh: {}. {detail}",
                    failed.attempted_at
                );
            }
            if watch.undelivered > 0 {
                let _ = writeln!(
                    text,
                    "    Events waiting for the inbox: {}",
                    watch.undelivered
                );
            }
        }
        let _ = match project.expected_units {
            Some(count) => writeln!(
                text,
                "  Coverage: {count} parts declared. Run gate to see which are checked"
            ),
            None => writeln!(text, "  {SCOPE_UNKNOWN}"),
        };
    }
    let _ = writeln!(text, "\n{BOUNDARY}");
    Ok(Outcome::text(text))
}

pub fn digest(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let days = args
        .parsed::<u16>("--days", "a number of days up to 65535")?
        .unwrap_or(7);
    let desk = Desk::open(args)?;
    let since = desk.now - SignedDuration::from_hours(24 * i64::from(days));
    let digest = desk.store.digest(&desk.project.id, since, desk.now)?;
    if as_json {
        let mut shown = json!({
            "schema_version": SCHEMA_VERSION,
            "since": since,
            "digest": digest,
        });
        shown["digest"]["resolved"] = shown["digest"]["absent_in_comparable"].clone();
        return Outcome::json(&shown);
    }
    let mut text = format!("{} since {since}\n", desk.project.name);
    let mut group = |title: &str, findings: &[Finding]| {
        let _ = writeln!(text, "{title}: {}", findings.len());
        for finding in findings.iter().take(20) {
            let _ = writeln!(
                text,
                "  {:<8} {}  {}",
                label(&finding.severity),
                finding.id.as_str(),
                finding.title
            );
        }
    };
    group("New", &digest.new);
    group("Reopened", &digest.reopened);
    group(
        "Absent in a comparable report",
        &digest.absent_in_comparable,
    );
    group(
        "Gone because advisory data changed, not because of a fix",
        &digest.data_changed,
    );
    group("Accepted until a date that has passed", &digest.overdue);
    group("Cannot be confirmed", &digest.unverified);
    Ok(Outcome::text(text))
}
