use std::fmt::Write;

use doctor_core::{
    model::{
        DeploymentEvidence, DeploymentStatus, DeploymentTarget, EvaluationId, FixStage, FixStep,
        ProjectId, RevisionSource,
    },
    release::{FixState, to_markdown},
    remote::HttpUrl,
    review::ExpectedRevision,
    schema::SCHEMA_VERSION,
    store::{ReleaseItem, Store},
    text::SafeText,
    trust::{SignedStatement, attested_deployment},
};
use serde_json::json;

use crate::{
    args::Args,
    desk::Desk,
    evidence::{find, label, revision, wants_json},
    output::{Failure, Outcome},
    review::chosen_policy,
    trust::read_statement,
};

const TIME: &str = "a time such as 2026-01-02T03:04:05Z";
const STAGES: &str = "fix-proposed, merged, verified-in-build, verified-in-environment";
const STATUSES: &str = "pending, succeeded, failed, rolled-back";

fn target(args: &Args) -> Result<Option<DeploymentTarget>, Failure> {
    match (args.text("--revision")?, args.text("--artifact")?) {
        (Some(_), Some(_)) => Err(Failure::usage(
            "use --revision or --artifact, not both".into(),
        )),
        (Some(id), None) => Ok(Some(DeploymentTarget::Revision(revision(id)?))),
        (None, Some(id)) => Ok(Some(DeploymentTarget::Artifact(SafeText::new(id)))),
        (None, None) => Ok(None),
    }
}

fn link(args: &Args) -> Result<Option<HttpUrl>, Failure> {
    args.text("--link")?
        .map(|raw| {
            HttpUrl::parse(raw).ok_or_else(|| {
                Failure::usage("--link must be a web address without a password".into())
            })
        })
        .transpose()
}

fn stated_deployment(args: &Args, project_id: &ProjectId) -> Result<DeploymentEvidence, Failure> {
    Ok(DeploymentEvidence {
        project_id: project_id.clone(),
        environment: SafeText::new(args.required("--environment")?),
        target: target(args)?
            .ok_or_else(|| Failure::usage("--revision or --artifact is required".into()))?,
        includes: args
            .all("--includes")?
            .into_iter()
            .map(revision)
            .collect::<Result<_, _>>()?,
        occurred_at: args
            .parsed("--at", TIME)?
            .ok_or_else(|| Failure::usage("--at is required".into()))?,
        status: args
            .choice::<DeploymentStatus>("--status", STATUSES)?
            .ok_or_else(|| Failure::usage("--status is required".into()))?,
        provider: SafeText::new(args.required("--provider")?),
        link: link(args)?,
        attestation: None,
    })
}

pub fn deployment(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let mut desk = Desk::open(args)?;
    let signed = read_statement(
        args,
        &[
            "--environment",
            "--status",
            "--at",
            "--revision",
            "--artifact",
            "--provider",
            "--includes",
            "--link",
        ],
    )?;
    let evidence = match &signed {
        Some((statement, signature)) => attested_deployment(
            &SignedStatement {
                statement,
                signature,
            },
            &desk.project.id,
            &desk.store.trusted_keys(&desk.project.id)?,
            desk.now,
        )?,
        None => stated_deployment(args, &desk.project.id)?,
    };
    if evidence.occurred_at > desk.now {
        return Err(Failure::usage("--at is in the future".into()));
    }
    let known = desk
        .store
        .projects()?
        .iter()
        .any(|p| p.id == desk.project.id);
    if !known {
        return Err(Failure::usage(
            "import a report for this project first".into(),
        ));
    }
    let id = desk.store.add_deployment(&evidence)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "id": id,
            "deployment": evidence,
        }));
    }
    Ok(Outcome::text(format!(
        "Recorded {id}: {} in {}, {} {}",
        label(&evidence.status),
        evidence.environment,
        if evidence.attestation.is_some() {
            "signed with the trusted key"
        } else {
            "unverified, as stated by"
        },
        evidence.provider
    )))
}

pub fn fix(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let stage: FixStage = args
        .choice("--stage", STAGES)?
        .ok_or_else(|| Failure::usage("--stage is required".into()))?;
    let target = target(args)?;
    let environment = args.text("--environment")?.map(SafeText::new);
    if matches!(stage, FixStage::Merged | FixStage::VerifiedInBuild) && target.is_none() {
        return Err(Failure::usage(
            "this stage needs --revision or --artifact".into(),
        ));
    }
    if (stage == FixStage::VerifiedInEnvironment) != environment.is_some() {
        return Err(Failure::usage(
            "--environment goes with the stage verified-in-environment, and only with it".into(),
        ));
    }
    let mut desk = Desk::open(args)?;
    let row = find(args, &desk, args.required("--finding")?)?;
    let step = FixStep {
        finding_id: row.finding.id.clone(),
        rule_id: row.finding.rule_id.clone(),
        severity: row.finding.severity,
        stage,
        target,
        environment,
        occurred_at: args.parsed("--at", TIME)?.unwrap_or(desk.now),
        link: link(args)?,
    };
    if step.occurred_at > desk.now {
        return Err(Failure::usage("--at is in the future".into()));
    }
    desk.store
        .add_fix_step(&desk.project.id, &row.finding.key.value, &step)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "step": step}));
    }
    Ok(Outcome::text(format!(
        "Recorded {} for {}",
        label(&stage),
        step.finding_id.as_str()
    )))
}

pub fn fixes(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let environment = args.required("--environment")?;
    let desk = Desk::open(args)?;
    let reported = desk.store.reported_keys(&desk.project.id)?;
    let fixes = desk
        .store
        .fix_progress(&desk.project.id, environment, &reported, true)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "environment": environment,
            "fixes": fixes,
        }));
    }
    let verified = fixes
        .iter()
        .filter(|fix| fix.state == FixState::VerifiedInEnvironment)
        .count();
    let mut text = format!(
        "{verified} of {} fixes verified in {}\n",
        fixes.len(),
        crate::output::plain(environment)
    );
    for fix in &fixes {
        let waiting = if fix.waiting_for_deployment {
            ", waiting for deployment"
        } else if fix.still_reported {
            ", still in the latest report"
        } else if fix.still_installed {
            ", no longer reported, but the affected version is still installed"
        } else {
            ""
        };
        let _ = writeln!(
            text,
            "  {:<8} {}  {}  {}{waiting}",
            label(&fix.severity),
            fix.finding_id.as_str(),
            fix.rule_id,
            label(&fix.state)
        );
    }
    Ok(Outcome::text(text))
}

pub fn passport(args: &Args) -> Result<Outcome, Failure> {
    let as_json = match args.text("--format")? {
        None | Some("markdown") => false,
        Some("json") => true,
        Some(_) => return Err(Failure::usage("--format must be markdown or json".into())),
    };
    let mut desk = Desk::open(args)?;
    let passport = match args.text("--id")? {
        Some(id) => desk.store.passport(id)?,
        None => {
            let release = args.required("--release")?;
            let environment = args.required("--environment")?;
            let policy = chosen_policy(args, None)?;
            if policy.is_some() && !args.has("--include") {
                return Err(Failure::usage(
                    "--policy goes with --include. An evaluation keeps its own policy".into(),
                ));
            }
            let mut items = Vec::new();
            for id in args.all("--evaluation")? {
                let id = EvaluationId::parse(id)
                    .map_err(|error| Failure::about("--evaluation", error))?;
                items.push(desk.store.release_item(&id)?);
            }
            let mut included = Vec::new();
            for pair in args.all("--include")? {
                let (root, commit) = pair
                    .rsplit_once('=')
                    .ok_or_else(|| Failure::usage("--include must be DIRECTORY=SHA".into()))?;
                included.push((root, revision(commit)?));
            }
            for (root, revision) in included {
                let project = Store::describe_project(root.as_ref())
                    .map_err(|error| Failure::about(root, error))?;
                let runs = desk.store.latest_runs(&project.id)?.into_iter().collect();
                let snapshot = desk
                    .store
                    .create_snapshot(&project.id, runs, desk.now)
                    .map_err(|error| Failure::about(root, error))?;
                items.push(ReleaseItem {
                    baseline: desk.store.baseline(&project.id)?,
                    project,
                    expected: ExpectedRevision {
                        revision,
                        source: RevisionSource::UserStated,
                    },
                    snapshot: snapshot.id().clone(),
                    policy: policy.clone(),
                    evaluation: None,
                    scope: None,
                });
            }
            if items.is_empty() {
                return Err(Failure::usage(
                    "name each project with --evaluation ID or --include DIRECTORY=SHA".into(),
                ));
            }
            desk.store.create_passport(
                release,
                environment,
                &items,
                desk.now,
                args.has("--show-links"),
            )?
        }
    };
    if as_json {
        Outcome::json(&passport)
    } else {
        Ok(Outcome::text(to_markdown(&passport)))
    }
}
