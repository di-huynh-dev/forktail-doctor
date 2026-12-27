use std::{collections::BTreeSet, env, fmt::Write};

use doctor_core::{
    model::{Category, Disposition, Revision, RevisionSource, RunId, SnapshotId},
    policy::Policy,
    release::{
        describe_coverage, describe_missing, describe_open_units, describe_policy, describe_scope,
    },
    review::{Change, ExpectedRevision, GateReason, Verdict, next_action},
    schema::SCHEMA_VERSION,
    store::NewDecision,
};
use serde_json::json;

use crate::{
    args::{Args, choose},
    desk::Desk,
    evidence::{CATEGORIES, DISPOSITIONS, find, label, revision, wants_json},
    output::{Failure, Outcome},
};

const TIME: &str = "a time such as 2026-01-02T03:04:05Z";

fn snapshot_id(name: &str, value: &str) -> Result<SnapshotId, Failure> {
    SnapshotId::parse(value).map_err(|error| Failure::about(name, error))
}

pub fn decide(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let disposition: Disposition = args
        .choice("--disposition", DISPOSITIONS)?
        .ok_or_else(|| Failure::usage("--disposition is required".into()))?;
    let expires_at = args.parsed("--expires", TIME)?;
    let user = env::var("USER").or_else(|_| env::var("USERNAME"));
    let actor = match args.text("--actor")? {
        Some(actor) => actor.to_string(),
        None => user.unwrap_or_else(|_| "unknown".into()),
    };
    let mut desk = Desk::open(args)?;
    let row = find(args, &desk, args.required("--finding")?)?;
    let run = desk.store.load_run(&desk.project.id, &row.run_id)?;
    let decision = desk.store.decide(
        &desk.project.id,
        &NewDecision {
            run: &run,
            finding_key: &row.finding.key.value,
            disposition,
            rationale: args.text("--reason")?.unwrap_or_default(),
            actor: &actor,
            created_at: desk.now,
            expires_at,
        },
    )?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "decision": decision}));
    }
    Ok(Outcome::text(format!(
        "Recorded {} for {}. The imported evidence is unchanged",
        label(&disposition),
        row.finding.id.as_str()
    )))
}

pub fn snapshot(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let mut desk = Desk::open(args)?;
    let mut runs = args
        .all("--run")?
        .into_iter()
        .map(|id| RunId::parse(id).map_err(|error| Failure::about("--run", error)))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if runs.is_empty() {
        runs = desk
            .store
            .latest_runs(&desk.project.id)?
            .into_iter()
            .collect();
    }
    let snapshot = desk
        .store
        .create_snapshot(&desk.project.id, runs, desk.now)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "snapshot": snapshot}));
    }
    let mut text = format!("Snapshot: {}\n", snapshot.id().as_str());
    for run in snapshot.run_ids() {
        let _ = writeln!(text, "  {}", run.as_str());
    }
    Ok(Outcome::text(text))
}

pub fn baseline(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let mut desk = Desk::open(args)?;
    if let Some(id) = args.text("--snapshot")? {
        let id = snapshot_id("--snapshot", id)?;
        desk.store.set_baseline(&desk.project.id, &id)?;
    }
    let current = desk.store.baseline(&desk.project.id)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "baseline": current}));
    }
    Ok(Outcome::text(match current {
        Some(id) => format!("Baseline: {}", id.as_str()),
        None => "No baseline is set. Choose one with --snapshot".into(),
    }))
}

pub fn diff(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let base = snapshot_id("--base", args.required("--base")?)?;
    let head = snapshot_id("--head", args.required("--head")?)?;
    let desk = Desk::open(args)?;
    let diff = desk.store.diff(&desk.project.id, &base, &head)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "base": base,
            "head": head,
            "findings": diff.findings,
        }));
    }
    let mut text = String::new();
    for (change, title) in [
        (Change::New, "New"),
        (Change::Reopened, "Reopened"),
        (Change::Worsened, "More severe than before"),
        (Change::Persistent, "Still reported"),
        (
            Change::AbsentFromComparable,
            "Absent from a comparable report",
        ),
        (
            Change::NoLongerMatched,
            "Gone because advisory data changed, not because of a fix",
        ),
        (Change::Unverified, "Cannot be confirmed"),
    ] {
        let group: Vec<_> = diff
            .findings
            .iter()
            .filter(|f| f.change == change)
            .collect();
        let _ = writeln!(text, "{title}: {}", group.len());
        for item in group {
            let reason = item
                .reason
                .map(|r| format!(" ({})", label(&r)))
                .unwrap_or_default();
            let _ = writeln!(
                text,
                "  {:<8} {}  {}  {}{reason}",
                label(&item.finding.severity),
                item.finding.id.as_str(),
                item.finding.rule_id,
                item.tool
            );
        }
    }
    Ok(Outcome::text(text))
}

fn ci_revision() -> Result<Revision, Failure> {
    let provider = [
        ("GITHUB_ACTIONS", "GITHUB_SHA"),
        ("GITLAB_CI", "CI_COMMIT_SHA"),
    ]
    .into_iter()
    .find(|(marker, _)| env::var(marker).is_ok_and(|value| value == "true"));
    let value = provider.and_then(|(_, name)| env::var(name).ok());
    let value = value.ok_or_else(|| {
        Failure::usage(
            "--revision-from-ci works only inside a GitHub Actions or GitLab CI job".into(),
        )
    })?;
    revision(&value)
}

fn expected_revision(args: &Args) -> Result<ExpectedRevision, Failure> {
    match (args.text("--revision")?, args.has("--revision-from-ci")) {
        (Some(id), false) => Ok(ExpectedRevision {
            revision: revision(id)?,
            source: RevisionSource::UserStated,
        }),
        (None, true) => Ok(ExpectedRevision {
            revision: ci_revision()?,
            source: RevisionSource::CiContext,
        }),
        _ => Err(Failure::usage(
            "use either --revision or --revision-from-ci".into(),
        )),
    }
}

pub fn chosen_policy(args: &Args, default: Option<&str>) -> Result<Option<Policy>, Failure> {
    let Some(name) = args.text("--policy")?.or(default) else {
        return match ["--require", "--max-age-hours"]
            .iter()
            .find(|name| args.has(name))
        {
            Some(name) => Err(Failure::usage(format!("{name} needs --policy"))),
            None => Ok(None),
        };
    };
    let mut policy = Policy::named(name).ok_or_else(|| {
        Failure::usage(format!(
            "--policy must be one of: {}",
            Policy::NAMES.join(", ")
        ))
    })?;
    if let Some(hours) = args.parsed("--max-age-hours", "a number of hours up to 65535")? {
        policy.max_age_hours = hours;
    }
    for value in args.all("--require")? {
        policy
            .required_categories
            .insert(choose::<Category>("--require", value, CATEGORIES)?);
    }
    policy.enforced = args.has("--enforce");
    Ok(Some(policy))
}

pub fn gate(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let head = snapshot_id("--snapshot", args.required("--snapshot")?)?;
    let expected = expected_revision(args)?;
    let policy = chosen_policy(args, Some(Policy::DEFAULT))?;
    let at = args.parsed("--at", TIME)?;
    if at.is_some() && args.has("--enforce") {
        return Err(Failure::usage(
            "--at cannot be combined with --enforce, because old evidence would look current"
                .into(),
        ));
    }
    let mut desk = Desk::open(args)?;
    let base = match args.text("--base")? {
        Some(id) => Some(snapshot_id("--base", id)?),
        None => desk.store.baseline(&desk.project.id)?,
    };
    let report = desk.store.gate(
        &desk.project.id,
        &head,
        base.as_ref(),
        &expected,
        at.unwrap_or(desk.now),
        policy.as_ref(),
    )?;
    let evaluation = desk.store.save_evaluation(&desk.project.id, &report)?;
    let code = match report.verdict {
        Verdict::Pass => 0,
        Verdict::Block => 3,
        Verdict::Inconclusive => 4,
    };
    let mut outcome = if as_json {
        let mut value = json!(report);
        value["schema_version"] = SCHEMA_VERSION.into();
        value["evaluation"] = json!(evaluation);
        for (list, reasons) in [
            ("violations", &report.violations),
            ("gaps", &report.gaps),
            ("notes", &report.notes),
        ] {
            for (index, reason) in reasons.iter().enumerate() {
                value[list][index]["next_action"] = next_action(reason.code).into();
            }
        }
        Outcome::json(&value)?
    } else {
        let source = match report.expected_revision_source {
            RevisionSource::CiContext => "read from the CI job",
            _ => "stated by the caller",
        };
        let mut text = format!(
            "Decision: {}\nPolicy: {}\n{}\nCovers: {}\nDoes not cover: {}\nRevision: {} ({source})\nEvaluated: {}\nBaseline: {}\nEvaluation: {}\n",
            label(&report.verdict),
            describe_policy(&report),
            describe_scope(&report),
            describe_coverage(&report),
            describe_missing(&report),
            report.expected_revision,
            report.evaluated_at,
            report
                .baseline
                .as_ref()
                .map_or("none, so every finding counts as new", |id| id.as_str()),
            evaluation.as_str()
        );
        if !args.has("--enforce") {
            text.push_str(
                "Use: local review. Add --enforce to require verified evidence in a CI job\n",
            );
        }
        for check in &report.checks {
            if check.inventory.is_some() || check.data.is_some() {
                let _ = writeln!(
                    text,
                    "{} in scope {} ({})",
                    check.tool,
                    check.scope,
                    label(&check.origin)
                );
                crate::evidence::describe_inputs(
                    &mut text,
                    check.inventory.as_ref(),
                    check.data.as_ref(),
                    check.data_freshness,
                );
            }
        }
        let open = describe_open_units(&report);
        if !open.is_empty() {
            let _ = writeln!(
                text,
                "\nParts without a complete and current check\n  {}",
                open.join("\n  ")
            );
        }
        describe_reasons(&mut text, "Violations", &report.violations);
        describe_reasons(&mut text, "Evidence gaps and pending reviews", &report.gaps);
        describe_reasons(&mut text, "Notes", &report.notes);
        Outcome::text(text)
    };
    outcome.code = code;
    Ok(outcome)
}

fn describe_reasons(text: &mut String, title: &str, reasons: &[GateReason]) {
    if reasons.is_empty() {
        return;
    }
    let _ = writeln!(text, "\n{title}");
    for reason in reasons {
        let subject: Vec<_> = [
            reason.finding_id.as_ref().map(|id| id.as_str()),
            reason.rule_id.as_deref(),
            reason.run_id.as_ref().map(|id| id.as_str()),
            reason.detail.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let separator = if subject.is_empty() { "" } else { ": " };
        let _ = writeln!(
            text,
            "  {}{separator}{}",
            label(&reason.code),
            subject.join(", ")
        );
        let _ = writeln!(text, "    Next: {}", next_action(reason.code));
    }
}
