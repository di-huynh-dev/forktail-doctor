use std::fmt::Write;

use doctor_core::{
    Result as CoreResult,
    data_info::DataAge,
    detect::{FixState, State},
    evidence::Evidence,
    feed::{AdvisorySnapshot, Attempt, AttemptOutcome, INFO_LIMITS},
    import::DEFAULT_SCOPE,
    input::{Limits, ReportBytes, read_report},
    model::{Provenance, RunId},
    policy::{DEFAULT_MAX_AGE_HOURS, Policy},
    review::{Reason, next_action},
    saved::{Outcome as Row, SavedAssessment, eligibility},
    schema::SCHEMA_VERSION,
    store::{FeedStatus, NewAssessment},
    yarn_lock::YarnLock,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use crate::{
    args::Args,
    desk::Desk,
    evidence::{label, read_lockfile, revision, wants_json},
    output::{Failure, Outcome},
};

const HISTORY: u32 = 20;
const MAX_LINES: usize = 5;

fn max_age(args: &Args) -> Result<SignedDuration, Failure> {
    let hours = args.parsed::<i64>("--max-age-hours", "a whole number of hours")?;
    match hours {
        None => Ok(SignedDuration::from_hours(DEFAULT_MAX_AGE_HOURS.into())),
        Some(hours @ 1..=8760) => Ok(SignedDuration::from_hours(hours)),
        Some(_) => Err(Failure::usage(
            "--max-age-hours must be between 1 and 8760".into(),
        )),
    }
}

fn accept(
    args: &Args,
    desk: &mut Desk,
    file: &str,
) -> Result<(AdvisorySnapshot, AttemptOutcome), Failure> {
    let missing = |name: &str| Failure::usage(format!("{name} is required"));
    let content = args.path(file)?.ok_or_else(|| missing(file))?;
    let info = args.path("--info")?.ok_or_else(|| missing("--info"))?;
    let info: CoreResult<ReportBytes> = read_report(&info, &INFO_LIMITS);
    let content = read_report(&content, &Limits::DEFAULT);
    Ok(desk.store.accept_advisories(info, content, desk.now)?)
}

fn time(value: Option<Timestamp>) -> String {
    value.map_or("unknown".into(), |time| time.to_string())
}

fn hours(value: Option<i64>) -> String {
    value.map_or("unknown".into(), |hours| format!("{hours} hours"))
}

fn describe_snapshot(text: &mut String, snapshot: &AdvisorySnapshot, age: Option<&DataAge>) {
    let _ = writeln!(text, "Advisory data: {} ({})", snapshot.source, snapshot.id);
    let _ = writeln!(text, "  Records: {}", snapshot.advisories);
    let _ = writeln!(text, "  Published: {}", time(snapshot.published_at));
    let _ = writeln!(text, "  Acquired: {}", snapshot.acquired_at);
    if snapshot.metadata == Provenance::UserStated {
        text.push_str(
            "  Source, publication time and completeness are stated by the description file\n",
        );
    }
    if !snapshot.is_complete {
        text.push_str("  Described as incomplete\n");
    }
    if let Some(age) = age {
        let _ = writeln!(
            text,
            "  Freshness: {}, age {}, limit {} hours. {}",
            label(&age.freshness),
            hours(age.age_hours),
            age.limit_hours,
            age.reason
        );
    }
}

fn describe_failure(text: &mut String, attempt: &Attempt) {
    let _ = writeln!(
        text,
        "  Last failed attempt: {}. {}",
        attempt.attempted_at,
        attempt
            .reason
            .as_deref()
            .unwrap_or("No reason was recorded")
    );
}

fn feed_json(feed: &FeedStatus) -> Value {
    json!({
        "source": feed.source,
        "current": feed.current,
        "age": feed.age,
        "last_refresh_at": feed.last_refresh_at,
        "last_failure": feed.last_failure,
    })
}

pub fn add_advisories(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let limit = max_age(args)?;
    let mut desk = Desk::open(args)?;
    let (snapshot, outcome) = accept(args, &mut desk, "--file")?;
    let queued = desk.store.queue_assessments(&snapshot, outcome, desk.now)?;
    let in_use = desk.store.current_advisories(snapshot.source.as_str())?;
    let is_current = in_use.is_some_and(|in_use| in_use.id == snapshot.id);
    let age = snapshot.data().age(desk.now, Some(desk.now), limit);
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "outcome": outcome,
            "is_current": is_current,
            "snapshot": snapshot,
            "age": age,
            "queued": queued,
        }));
    }
    let mut text = String::from(match outcome {
        AttemptOutcome::Known => {
            "This file was accepted before. Its first publication and acquisition times were kept\n"
        }
        AttemptOutcome::Older => "Accepted, but a newer file from this source stays in use\n",
        _ => "Accepted and now in use for this source\n",
    });
    if outcome == AttemptOutcome::Known && !is_current {
        text.push_str("Another file from this source stays in use\n");
    }
    describe_snapshot(&mut text, &snapshot, Some(&age));
    if queued > 0 {
        let _ = writeln!(
            text,
            "Reassessments waiting: {queued}. Start them with monitor run"
        );
    }
    Ok(Outcome::text(text))
}

pub fn list_advisories(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let limit = max_age(args)?;
    let desk = Desk::open(args)?;
    let feeds = desk.store.feeds(desk.now, limit)?;
    let attempts = desk.store.advisory_attempts(HISTORY)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "sources": feeds.iter().map(feed_json).collect::<Vec<_>>(),
            "attempts": attempts,
        }));
    }
    let mut text = String::new();
    for feed in &feeds {
        match &feed.current {
            Some(snapshot) => describe_snapshot(&mut text, snapshot, feed.age.as_ref()),
            None => {
                let _ = writeln!(text, "Advisory data: {}\n  No usable file yet", feed.source);
            }
        }
        if let Some(failure) = &feed.last_failure {
            describe_failure(&mut text, failure);
        }
    }
    for attempt in attempts.iter().filter(|attempt| attempt.source.is_none()) {
        text.push_str("Unreadable description\n");
        describe_failure(&mut text, attempt);
    }
    if text.is_empty() {
        text.push_str("No advisory files yet. Add one with advisories add\n");
    }
    Ok(Outcome::text(text))
}

struct View {
    saved: SavedAssessment,
    age: DataAge,
    reasons: Vec<Reason>,
}

fn view(desk: &Desk, saved: SavedAssessment, limit: SignedDuration) -> Result<View, Failure> {
    let evidence: Evidence = desk.store.load_run(&desk.project.id, &saved.id)?;
    let policy = Policy::named("dependencies").map(|policy| Policy {
        max_age_hours: u16::try_from(limit.as_hours()).unwrap_or(DEFAULT_MAX_AGE_HOURS),
        ..policy
    });
    let policy = policy.ok_or_else(|| Failure::usage("the policy is not available".into()))?;
    Ok(View {
        age: saved
            .snapshot
            .data()
            .age(desk.now, Some(saved.assessed_at), limit),
        reasons: eligibility(&evidence, desk.now, &policy),
        saved,
    })
}

fn view_json(view: &View) -> Value {
    let reasons: Vec<_> = view
        .reasons
        .iter()
        .map(|reason| json!({"code": reason, "advice": next_action(*reason)}))
        .collect();
    json!({
        "schema_version": SCHEMA_VERSION,
        "maturity": "preview",
        "assessment_id": view.saved.id,
        "assessment": view.saved,
        "data_age": view.age,
        "delays": view.saved.delays(),
        "eligibility": {"eligible": view.reasons.is_empty(), "reasons": reasons},
    })
}

fn describe_instance(row: &Row) -> String {
    let source = match (row.source, &row.source_host) {
        (None, _) => return "source unknown".into(),
        (Some(source), Some(host)) => format!("{} ({host})", source.label()),
        (Some(source), None) => source.label().into(),
    };
    let mut lines: Vec<_> = row.entries.iter().map(|entry| entry.line).collect();
    lines.sort_unstable();
    lines.dedup();
    let more = lines.len().saturating_sub(MAX_LINES);
    let lines: Vec<_> = lines
        .iter()
        .take(MAX_LINES)
        .map(ToString::to_string)
        .collect();
    let rest = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    match lines.is_empty() {
        true => format!("from {source}"),
        false => format!("from {source}, lockfile line {}{rest}", lines.join(", ")),
    }
}

pub fn describe_row(text: &mut String, row: &Row) {
    let version = match (&row.version, &row.raw_version) {
        (Some(version), _) => version.clone(),
        (None, Some(raw)) => format!("{raw:?}"),
        (None, None) => "unknown".into(),
    };
    let _ = writeln!(
        text,
        "  {}  {} {version}  {}  {}",
        label(&row.state),
        row.name.as_deref().unwrap_or("unknown"),
        label(&row.dependency_use),
        label(&row.relationship)
    );
    let _ = writeln!(text, "      {}", describe_instance(row));
    let gaps = match (&row.gaps[..], &row.gap) {
        ([], Some(gap)) => vec![*gap],
        (gaps, _) => gaps.to_vec(),
    };
    for gap in gaps {
        let _ = writeln!(text, "      not checked: {}", label(&gap));
    }
    for issue in &row.issues {
        let ids: Vec<_> = issue.ids.iter().map(String::as_str).collect();
        let fixes: Vec<_> = issue.fixed_in.iter().map(String::as_str).collect();
        let fix = match issue.fix {
            FixState::Available => format!("fixed in {}", fixes.join(", ")),
            _ => "no fix is listed".into(),
        };
        let from = issue
            .severity_source
            .as_ref()
            .map_or(String::new(), |source| {
                format!(" (from the {})", label(source))
            });
        let _ = writeln!(
            text,
            "      {}{from}  {}  {fix}",
            label(&issue.severity),
            ids.join(", ")
        );
    }
    for unread in &row.unread {
        let ids: Vec<_> = unread.ids.iter().map(String::as_str).collect();
        let _ = writeln!(
            text,
            "      could not read {}: {}",
            ids.join(", "),
            label(&unread.reason)
        );
    }
}

fn describe(text: &mut String, view: &View) {
    let saved = &view.saved;
    let counts = &saved.counts;
    let _ = writeln!(text, "Preview: saved assessment {}", saved.id.as_str());
    let _ = writeln!(text, "Scope: {}", saved.scope);
    let revision = saved.revision.as_ref();
    let _ = writeln!(
        text,
        "Revision: {}",
        revision.map_or("unknown", |revision| revision.id())
    );
    let _ = writeln!(text, "Assessed: {}", saved.assessed_at);
    let _ = writeln!(text, "Matcher: {}", saved.matcher);
    let parser = Some(saved.inventory.parser.as_str()).filter(|parser| !parser.is_empty());
    let _ = writeln!(text, "Parser: {}", parser.unwrap_or("unknown"));
    describe_snapshot(text, &saved.snapshot, Some(&view.age));
    let _ = writeln!(
        text,
        "Packages: {}, {} affected, {} not affected, {} unresolved",
        counts.components, counts.affected, counts.not_affected, counts.unresolved
    );
    let excluded = &saved.excluded;
    if excluded.withdrawn + excluded.other_ecosystem > 0 {
        let _ = writeln!(
            text,
            "Advisories left out: {} withdrawn, {} for other ecosystems",
            excluded.withdrawn, excluded.other_ecosystem
        );
    }
    let listed = saved.rows.iter();
    for row in listed.filter(|row| row.state != State::NotAffected) {
        describe_row(text, row);
    }
    if saved.previous.is_some() {
        let inputs: Vec<_> = saved.changed_inputs.iter().map(label).collect();
        let _ = writeln!(
            text,
            "Changed since the last assessment: {}",
            if inputs.is_empty() {
                "nothing".into()
            } else {
                inputs.join(", ")
            }
        );
    }
    for change in &saved.transitions {
        let causes: Vec<_> = change.causes.iter().map(label).collect();
        let event = change.data_event.as_ref();
        let _ = writeln!(
            text,
            "  {}  {} {}  {}{}",
            label(&change.change),
            change.package.as_ref().map_or("unknown", |p| p.as_str()),
            change.version.as_ref().map_or("unknown", |v| v.as_str()),
            change.rule,
            event.map_or_else(
                || match causes.is_empty() {
                    true => String::new(),
                    false => format!("  because of {}", causes.join(", ")),
                },
                |event| format!("  advisory {}", label(event))
            )
        );
    }
    if view.reasons.is_empty() {
        text.push_str("Eligible as current evidence for a gate\n");
    } else {
        text.push_str("Not eligible as current evidence for a gate\n");
        for reason in &view.reasons {
            let _ = writeln!(text, "  {}. {}", label(reason), next_action(*reason));
        }
    }
    text.push_str(
        "The result covers only this advisory data. It does not show that a package is safe\n",
    );
}

fn exit_code(view: &View) -> u8 {
    let is_open = |reason: &Reason| *reason != Reason::RevisionUnknown;
    if view.saved.counts.affected > 0 {
        3
    } else if view.reasons.iter().any(is_open) {
        4
    } else {
        0
    }
}

pub fn save(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let limit = max_age(args)?;
    let inventory = read_lockfile(args, YarnLock::inventory_with_gaps)?
        .ok_or_else(|| Failure::usage("--lockfile is required".into()))?;
    let revision = args.text("--revision")?.map(revision).transpose()?;
    let source = args.text("--source")?;
    let has_file = args.has("--advisories") || args.has("--info");
    if source.is_some() == has_file {
        return Err(Failure::usage(
            "--save needs either --source NAME, or --advisories FILE with --info FILE".into(),
        ));
    }
    let mut desk = Desk::open(args)?;
    let snapshot = match source {
        Some(source) => desk.store.current_advisories(source)?.ok_or_else(|| {
            Failure::usage(
                "there is no usable advisory file for this source. Add one with advisories add"
                    .into(),
            )
        })?,
        None => {
            let (snapshot, outcome) = accept(args, &mut desk, "--advisories")?;
            desk.store.queue_assessments(&snapshot, outcome, desk.now)?;
            snapshot
        }
    };
    let new = NewAssessment {
        scope: args.text("--scope")?.unwrap_or(DEFAULT_SCOPE),
        revision,
        inventory: &inventory,
        snapshot: &snapshot,
        is_reassessment: false,
        now: desk.now,
    };
    let (saved, is_new) = desk.store.save_assessment(&desk.project, &new)?;
    let view = view(&desk, saved, limit)?;
    let mut outcome = if as_json {
        let mut value = view_json(&view);
        value["duplicate"] = json!(!is_new);
        Outcome::json(&value)?
    } else {
        let mut text = String::new();
        if !is_new {
            text.push_str("The same inputs were assessed before. The first record was kept\n");
        }
        describe(&mut text, &view);
        Outcome::text(text)
    };
    outcome.code = exit_code(&view);
    Ok(outcome)
}

pub fn show(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let limit = max_age(args)?;
    let desk = Desk::open(args)?;
    let project = &desk.project.id;
    let found = match args.text("--run")? {
        Some(id) => desk.store.assessment(project, &RunId::parse(id)?)?,
        None => {
            let scope = args.text("--scope")?.unwrap_or(DEFAULT_SCOPE);
            desk.store.latest_assessment(project, scope)?
        }
    };
    let saved = found.ok_or_else(|| {
        Failure::usage("there is no saved assessment like that. Save one with assess --save".into())
    })?;
    let view = view(&desk, saved, limit)?;
    if as_json {
        return Outcome::json(&view_json(&view));
    }
    let mut text = String::new();
    describe(&mut text, &view);
    Ok(Outcome::text(text))
}
