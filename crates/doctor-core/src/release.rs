use std::{collections::BTreeSet, fmt::Write};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    assessment::{ScopeCoverage, UnitState},
    model::{
        DeploymentEvidence, DeploymentStatus, DeploymentTarget, Disposition, EvaluationId,
        FindingId, FixStage, FixStep, ProjectId, Provenance, Severity, TrustedKeyId,
    },
    policy::PolicyRecord,
    review::{GateReason, GateReport, Verdict},
    text::SafeText,
    trust::is_verified,
};

pub const STATEMENT: &str =
    "This passport records the evidence available when it was made. It is not a certification";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FixState {
    Reported,
    FixProposed,
    Merged,
    VerifiedInBuild,
    Deployed,
    VerifiedInEnvironment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DeploymentState {
    NoData,
    InProgress,
    Failed,
    OtherRevision,
    Deployed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum Blocker {
    PolicyBlocked,
    PolicyInconclusive,
    EvidenceNotVerified,
    NoDeploymentData,
    DeploymentNotConfirmed,
    DeploymentNotVerified,
    FixNotVerified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixProgress {
    pub finding_id: FindingId,
    pub rule_id: SafeText,
    pub severity: Severity,
    pub state: FixState,
    pub waiting_for_deployment: bool,
    #[serde(default)]
    pub still_reported: bool,
    #[serde(default)]
    pub still_installed: bool,
    pub links: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportException {
    pub finding_id: FindingId,
    pub rule_id: SafeText,
    pub disposition: Disposition,
    pub rationale: String,
    pub actor: SafeText,
    pub expires_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportProject {
    pub project_id: ProjectId,
    pub name: SafeText,
    #[serde(default)]
    pub evaluation: Option<EvaluationId>,
    pub decision: GateReport,
    pub coverage_gaps: Vec<String>,
    pub exceptions: Vec<PassportException>,
    pub deployment: DeploymentState,
    #[serde(default)]
    pub deployment_verified: bool,
    pub deployed_target: Option<DeploymentTarget>,
    pub deployed_at: Option<Timestamp>,
    pub deployment_provider: Option<SafeText>,
    pub deployment_link: Option<String>,
    pub fixes: Vec<FixProgress>,
    pub blockers: Vec<Blocker>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passport {
    pub schema_version: u64,
    pub id: String,
    pub release: SafeText,
    pub environment: SafeText,
    pub generated_at: Timestamp,
    pub ready: bool,
    pub projects: Vec<PassportProject>,
    pub statement: String,
}

pub fn latest_deployment<'a>(
    deployments: &'a [DeploymentEvidence],
    environment: &str,
) -> Option<&'a DeploymentEvidence> {
    in_environment(deployments, environment).last()
}

fn running<'a>(
    deployments: &'a [DeploymentEvidence],
    environment: &str,
) -> Option<&'a DeploymentEvidence> {
    in_environment(deployments, environment)
        .filter(|d| {
            matches!(
                d.status,
                DeploymentStatus::Succeeded | DeploymentStatus::RolledBack
            )
        })
        .last()
}

fn in_environment<'a>(
    deployments: &'a [DeploymentEvidence],
    environment: &str,
) -> impl Iterator<Item = &'a DeploymentEvidence> {
    deployments
        .iter()
        .filter(move |deployment| deployment.environment.as_str() == environment)
}

fn contains(deployment: &DeploymentEvidence, target: &DeploymentTarget) -> bool {
    match (&deployment.target, target) {
        (DeploymentTarget::Artifact(running), DeploymentTarget::Artifact(wanted)) => {
            running == wanted
        }
        (DeploymentTarget::Revision(running), DeploymentTarget::Revision(wanted))
            if running.id() == wanted.id() =>
        {
            true
        }
        (_, DeploymentTarget::Revision(wanted)) => deployment
            .includes
            .iter()
            .any(|revision| revision.id() == wanted.id()),
        _ => false,
    }
}

pub fn deployment_state(
    deployments: &[DeploymentEvidence],
    environment: &str,
    revision: &DeploymentTarget,
) -> DeploymentState {
    let Some(latest) = latest_deployment(deployments, environment) else {
        return DeploymentState::NoData;
    };
    match latest.status {
        DeploymentStatus::Pending => DeploymentState::InProgress,
        DeploymentStatus::Failed => DeploymentState::Failed,
        _ if contains(latest, revision) => DeploymentState::Deployed,
        _ => DeploymentState::OtherRevision,
    }
}

pub fn is_deployment_verified(
    deployments: &[DeploymentEvidence],
    environment: &str,
    wanted: &DeploymentTarget,
    trusted: &BTreeSet<TrustedKeyId>,
) -> bool {
    let recorded: Vec<_> = in_environment(deployments, environment).collect();
    recorded
        .iter()
        .rev()
        .take_while(|deployment| {
            matches!(
                deployment.status,
                DeploymentStatus::Succeeded | DeploymentStatus::RolledBack
            ) && contains(deployment, wanted)
        })
        .any(|deployment| is_verified(deployment.attestation.as_ref(), trusted))
}

pub fn fix_state(
    steps: &[FixStep],
    deployments: &[DeploymentEvidence],
    environment: &str,
) -> FixState {
    let reached = |stage| steps.iter().any(|step| step.stage == stage);
    let before_deployment = if reached(FixStage::VerifiedInBuild) {
        FixState::VerifiedInBuild
    } else if reached(FixStage::Merged) {
        FixState::Merged
    } else if reached(FixStage::FixProposed) {
        FixState::FixProposed
    } else {
        FixState::Reported
    };
    let Some(deployment) = running(deployments, environment) else {
        return before_deployment;
    };
    let is_running = steps
        .iter()
        .filter(|step| matches!(step.stage, FixStage::Merged | FixStage::VerifiedInBuild))
        .filter_map(|step| step.target.as_ref())
        .any(|target| contains(deployment, target));
    if !is_running {
        return before_deployment;
    }
    let is_verified = steps.iter().any(|step| {
        step.stage == FixStage::VerifiedInEnvironment
            && step.occurred_at >= deployment.occurred_at
            && step
                .environment
                .as_ref()
                .is_some_and(|name| name.as_str() == environment)
    });
    if is_verified {
        FixState::VerifiedInEnvironment
    } else {
        FixState::Deployed
    }
}

pub fn blockers(
    decision: &GateReport,
    deployment: DeploymentState,
    deployment_verified: bool,
    fixes: &[FixProgress],
) -> Vec<Blocker> {
    let mut blockers = Vec::new();
    match decision.verdict {
        Verdict::Pass => {}
        Verdict::Block => blockers.push(Blocker::PolicyBlocked),
        Verdict::Inconclusive => blockers.push(Blocker::PolicyInconclusive),
    }
    if decision
        .checks
        .iter()
        .any(|check| check.provenance != Provenance::Verified)
    {
        blockers.push(Blocker::EvidenceNotVerified);
    }
    match deployment {
        DeploymentState::Deployed if deployment_verified => {}
        DeploymentState::Deployed => blockers.push(Blocker::DeploymentNotVerified),
        DeploymentState::NoData => blockers.push(Blocker::NoDeploymentData),
        _ => blockers.push(Blocker::DeploymentNotConfirmed),
    }
    if fixes
        .iter()
        .any(|fix| fix.state != FixState::VerifiedInEnvironment)
    {
        blockers.push(Blocker::FixNotVerified);
    }
    blockers
}

pub fn hide_private(text: &str) -> String {
    let mut in_path = false;
    text.split_whitespace()
        .map(|word| {
            in_path = has_private_place(word) || (in_path && word.contains('/'));
            if in_path { "[hidden]" } else { word }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn has_private_place(word: &str) -> bool {
    if word.contains("://") || word.contains('\\') {
        return true;
    }
    let mut before = None;
    let mut letters = word.chars().peekable();
    while let Some(letter) = letters.next() {
        let starts_here =
            before.is_none_or(|c: char| !c.is_alphanumeric() && !"._-)]}@".contains(c));
        if matches!(letter, '/' | '~') && starts_here && letters.peek().is_some() {
            return true;
        }
        before = Some(letter);
    }
    false
}

pub(crate) fn hidden_text(text: &SafeText) -> SafeText {
    SafeText::new(&hide_private(text.as_str()))
}

pub(crate) fn hide_details(report: &mut GateReport) {
    let lists = [&mut report.violations, &mut report.gaps, &mut report.notes];
    for reason in lists.into_iter().flatten() {
        reason.detail = reason.detail.as_deref().map(hide_private);
        reason.rule_id = reason.rule_id.as_deref().map(hide_private);
    }
    for check in &mut report.checks {
        check.tool = hidden_text(&check.tool);
        check.scope = hidden_text(&check.scope);
    }
    for unit in report
        .assessment
        .iter_mut()
        .flat_map(|found| &mut found.units)
    {
        unit.scope = hidden_text(&unit.scope);
        unit.note = unit.note.as_ref().map(hidden_text);
    }
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in SafeText::new(text).as_str().chars() {
        match c {
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '&' => escaped.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '#' | '|' | '!' | '~' => {
                escaped.push('\\');
                escaped.push(c);
            }
            _ => escaped.push(c),
        }
    }
    escaped
}

fn name(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name.replace('_', " ").to_lowercase(),
        _ => String::new(),
    }
}

pub fn to_markdown(passport: &Passport) -> String {
    let mut text = String::new();
    let _ = writeln!(
        text,
        "# Release passport: {}\n",
        escape(passport.release.as_str())
    );
    let _ = writeln!(
        text,
        "- Ready: {}",
        if passport.ready { "yes" } else { "no" }
    );
    let _ = writeln!(
        text,
        "- Environment: {}",
        escape(passport.environment.as_str())
    );
    let _ = writeln!(text, "- Generated: {}", passport.generated_at);
    let _ = writeln!(
        text,
        "- Passport: {}\n\n{}.",
        passport.id, passport.statement
    );
    for project in &passport.projects {
        let decision = &project.decision;
        let _ = writeln!(text, "\n## {}\n", escape(project.name.as_str()));
        let _ = writeln!(text, "- Revision: {}", decision.expected_revision);
        let _ = writeln!(text, "- Policy decision: {}", name(&decision.verdict));
        let _ = writeln!(text, "- Policy: {}", escape(&describe_policy(decision)));
        if let Some(evaluation) = &project.evaluation {
            let _ = writeln!(text, "- Based on evaluation: {}", evaluation.as_str());
        }
        let _ = writeln!(text, "- Evaluated: {}", decision.evaluated_at);
        let _ = writeln!(text, "- {}", escape(&describe_scope(decision)));
        let _ = writeln!(text, "- Covers: {}", escape(&describe_coverage(decision)));
        let _ = writeln!(text, "- Does not cover: {}", describe_missing(decision));
        let verified = if project.deployment_verified {
            "verified"
        } else {
            "not verified"
        };
        let _ = writeln!(
            text,
            "- Deployment: {} ({verified})",
            name(&project.deployment)
        );
        if let (Some(at), Some(provider)) = (project.deployed_at, &project.deployment_provider) {
            let _ = writeln!(
                text,
                "- Deployment reported: {at} by {}",
                escape(provider.as_str())
            );
        }
        if let Some(link) = &project.deployment_link {
            let _ = writeln!(text, "- Deployment link: {}", escape(link));
        }
        let blockers: Vec<_> = project.blockers.iter().map(name).collect();
        let blockers = if blockers.is_empty() {
            "none".into()
        } else {
            blockers.join(", ")
        };
        let _ = writeln!(text, "- Not ready because: {blockers}");
        let runs: Vec<_> = decision.evidence.iter().map(|run| run.as_str()).collect();
        let _ = writeln!(text, "- Snapshot: {}", decision.snapshot.as_str());
        let _ = writeln!(text, "- Evidence: {}", runs.join(", "));
        section(
            &mut text,
            "Policy violations",
            decision.violations.iter().map(reason),
        );
        section(
            &mut text,
            "Evidence gaps and pending reviews",
            decision.gaps.iter().map(reason),
        );
        section(&mut text, "Notes", decision.notes.iter().map(reason));
        section(
            &mut text,
            "Parts without a complete and current check",
            describe_open_units(decision)
                .iter()
                .map(|unit| escape(unit)),
        );
        section(
            &mut text,
            "Coverage notes",
            project.coverage_gaps.iter().map(|gap| escape(gap)),
        );
        section(
            &mut text,
            "Approved exceptions",
            project.exceptions.iter().map(|exception| {
                let expiry = exception
                    .expires_at
                    .map(|at| format!(", until {at}"))
                    .unwrap_or_default();
                format!(
                    "{} {}: {}{expiry}, by {}. {}",
                    exception.finding_id.as_str(),
                    escape(exception.rule_id.as_str()),
                    name(&exception.disposition),
                    escape(exception.actor.as_str()),
                    escape(&exception.rationale)
                )
            }),
        );
        section(
            &mut text,
            "Fixes",
            project.fixes.iter().map(|fix| {
                let waiting = if fix.waiting_for_deployment {
                    ", waiting for deployment"
                } else if fix.still_reported {
                    ", still reported by the evidence"
                } else if fix.still_installed {
                    ", no longer reported, but the affected version is still installed"
                } else {
                    ""
                };
                let links = if fix.links.is_empty() {
                    String::new()
                } else {
                    format!(". {}", escape(&fix.links.join(" ")))
                };
                format!(
                    "{} {}: {}{waiting}{links}",
                    fix.finding_id.as_str(),
                    escape(fix.rule_id.as_str()),
                    name(&fix.state)
                )
            }),
        );
    }
    text
}

pub fn describe_policy(decision: &GateReport) -> String {
    match &decision.policy {
        None => "not available".into(),
        Some(PolicyRecord::NameOnly(name)) => format!(
            "{}, recorded before policies and evidence origin were stored",
            name
        ),
        Some(PolicyRecord::Effective(policy)) => {
            let required: Vec<_> = policy.required_categories.iter().map(name).collect();
            format!(
                "{} version {}, requires {}, evidence up to {} hours old{}",
                policy.name,
                policy.version,
                required.join(" and "),
                policy.max_age_hours,
                if policy.enforced { ", enforced" } else { "" }
            )
        }
    }
}

pub fn describe_coverage(decision: &GateReport) -> String {
    let covered: Vec<_> = decision
        .checks
        .iter()
        .filter(|check| check.usable)
        .map(|check| {
            format!(
                "{} by {} in scope {} ({})",
                name(&check.category),
                check.tool,
                check.scope,
                name(&check.provenance)
            )
        })
        .collect();
    if covered.is_empty() {
        "nothing".into()
    } else {
        covered.join(", ")
    }
}

pub const SCOPE_UNKNOWN: &str =
    "Coverage: Unknown. The expected scope is not declared, so this covers only the reports listed";

pub fn describe_scope(decision: &GateReport) -> String {
    let Some(found) = decision
        .assessment
        .as_ref()
        .filter(|found| found.scope.is_some())
    else {
        return SCOPE_UNKNOWN.into();
    };
    if found.declared_later {
        return "Coverage: Unknown. The expected scope was declared after this evaluation".into();
    }
    let totals: Vec<_> = found
        .totals
        .iter()
        .map(|(category, total)| {
            if total.expected == 0 {
                return format!("{} {} excluded", name(category), total.excluded);
            }
            let mut line = format!(
                "{} {} of {} checked",
                name(category),
                total.completed,
                total.expected
            );
            let doubtful = total.completed.saturating_sub(total.usable);
            for (count, what) in [(doubtful, "not usable"), (total.excluded, "excluded")] {
                if count > 0 {
                    let _ = write!(line, " ({count} {what})");
                }
            }
            line
        })
        .collect();
    match found.coverage {
        ScopeCoverage::Unknown => {
            "Coverage: Unknown. The declared scope has no part to check under this policy".into()
        }
        ScopeCoverage::Complete => format!("Coverage: Complete. {}", totals.join(", ")),
        ScopeCoverage::Incomplete => format!("Coverage: Incomplete. {}", totals.join(", ")),
    }
}

pub fn describe_open_units(decision: &GateReport) -> Vec<String> {
    let units = decision.assessment.iter().flat_map(|found| &found.units);
    units
        .filter(|unit| !unit.reasons.is_empty() || unit.state != UnitState::Completed)
        .map(|unit| {
            let mut line = format!(
                "{}, {}, {}",
                name(&unit.category),
                unit.scope,
                name(&unit.state)
            );
            let reasons: Vec<_> = unit.reasons.iter().map(name).collect();
            if !reasons.is_empty() {
                let _ = write!(line, " ({})", reasons.join(", "));
            }
            if let Some(note) = &unit.note {
                let _ = write!(line, ": {note}");
            }
            line
        })
        .collect()
}

pub fn describe_missing(decision: &GateReport) -> String {
    let missing: Vec<_> = decision.not_covered.iter().map(name).collect();
    if missing.is_empty() {
        "not recorded".into()
    } else {
        missing.join(", ")
    }
}

fn section(text: &mut String, title: &str, lines: impl Iterator<Item = String>) {
    let lines: Vec<_> = lines.collect();
    if !lines.is_empty() {
        let _ = writeln!(text, "\n### {title}\n");
        for line in lines {
            let _ = writeln!(text, "- {line}");
        }
    }
}

fn reason(reason: &GateReason) -> String {
    let parts: Vec<_> = [
        reason.finding_id.as_ref().map(|id| id.as_str().to_string()),
        reason.rule_id.as_deref().map(escape),
        reason.run_id.as_ref().map(|id| id.as_str().to_string()),
        reason.detail.as_deref().map(escape),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parts.is_empty() {
        name(&reason.code)
    } else {
        format!("{}: {}", name(&reason.code), parts.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Revision, RevisionConfidence};

    fn commit(letter: &str) -> DeploymentTarget {
        DeploymentTarget::Revision(
            Revision::new(&letter.repeat(40), RevisionConfidence::UserStated).unwrap(),
        )
    }

    fn deployed(target: &str, day: u8, status: DeploymentStatus) -> DeploymentEvidence {
        DeploymentEvidence {
            project_id: ProjectId::parse("p1").unwrap(),
            environment: SafeText::new("production"),
            target: commit(target),
            includes: vec![],
            occurred_at: format!("2026-01-{day:02}T00:00:00Z").parse().unwrap(),
            status,
            provider: SafeText::new("ci"),
            link: None,
            attestation: None,
        }
    }

    fn step(stage: FixStage, target: Option<&str>, day: u8) -> FixStep {
        FixStep {
            finding_id: FindingId::parse("f1").unwrap(),
            rule_id: SafeText::new("R"),
            severity: Severity::High,
            stage,
            target: target.map(commit),
            environment: (stage == FixStage::VerifiedInEnvironment)
                .then(|| SafeText::new("production")),
            occurred_at: format!("2026-01-{day:02}T00:00:00Z").parse().unwrap(),
            link: None,
        }
    }

    #[test]
    fn a_merge_or_build_is_not_a_deployment() {
        let merged = [step(FixStage::Merged, Some("a"), 1)];
        assert_eq!(fix_state(&[], &[], "production"), FixState::Reported);
        assert_eq!(fix_state(&merged, &[], "production"), FixState::Merged);
        let other = [deployed("b", 2, DeploymentStatus::Succeeded)];
        assert_eq!(fix_state(&merged, &other, "production"), FixState::Merged);
        let failed = [deployed("a", 2, DeploymentStatus::Failed)];
        assert_eq!(fix_state(&merged, &failed, "production"), FixState::Merged);
        let done = [deployed("a", 2, DeploymentStatus::Succeeded)];
        assert_eq!(fix_state(&merged, &done, "staging"), FixState::Merged);
        assert_eq!(fix_state(&merged, &done, "production"), FixState::Deployed);
    }

    #[test]
    fn a_later_deployment_or_rollback_ends_a_verification() {
        let steps = [
            step(FixStage::Merged, Some("a"), 1),
            step(FixStage::VerifiedInEnvironment, None, 3),
        ];
        let mut history = vec![deployed("a", 2, DeploymentStatus::Succeeded)];
        assert_eq!(
            fix_state(&steps, &history, "production"),
            FixState::VerifiedInEnvironment
        );
        let mut next = deployed("c", 4, DeploymentStatus::Succeeded);
        next.includes =
            vec![Revision::new(&"a".repeat(40), RevisionConfidence::UserStated).unwrap()];
        history.push(next);
        assert_eq!(
            fix_state(&steps, &history, "production"),
            FixState::Deployed
        );
        history.push(deployed("0", 5, DeploymentStatus::RolledBack));
        assert_eq!(fix_state(&steps, &history, "production"), FixState::Merged);
        assert_eq!(
            deployment_state(&history, "production", &commit("a")),
            DeploymentState::OtherRevision
        );
        assert_eq!(
            deployment_state(&history, "production", &commit("0")),
            DeploymentState::Deployed
        );
        assert_eq!(
            deployment_state(&history, "staging", &commit("0")),
            DeploymentState::NoData
        );
    }

    #[test]
    fn hides_links_and_paths_and_escapes_markup() {
        let text = r"see https://ci.example.com/1 and (/home/me/x) or C:\x and ~/y but not a/b";
        assert_eq!(
            hide_private(text),
            "see [hidden] and [hidden] or [hidden] and [hidden] but not a/b"
        );
        for hidden in [
            "path=/Users/bob/x",
            "file:/Users/bob/y",
            "bob@build01:/srv/k",
            r"C:\Users\Bob Smith\key.txt",
            "/Users/Bob Smith/key.txt",
            "(https://ci.internal.example/job/7)",
        ] {
            let shown = hide_private(hidden);
            assert!(
                !shown.to_lowercase().contains("bob") && !shown.contains("mith"),
                "{shown}"
            );
            assert!(!shown.contains("internal"), "{shown}");
        }
        let kept = "javascript/sql-injection and/or @scope/pkg ghcr.io/acme/shop@sha256:00";
        assert_eq!(hide_private(kept), kept);
        assert_eq!(
            escape("<img src=x> [a](b) `c`\n# d"),
            "&lt;img src=x&gt; \\[a\\](b) \\`c\\` \\# d"
        );
    }

    #[test]
    fn hides_private_places_in_every_part_of_a_decision() {
        let private = "/home/bob/x";
        let reason = serde_json::json!({"code": "STALE", "run_id": null, "finding_id": null,
            "rule_id": private, "detail": private});
        let mut report: GateReport = serde_json::from_value(serde_json::json!({
            "verdict": "block", "policy": null, "evaluated_at": "2026-01-01T00:00:00Z",
            "expected_revision": "a", "snapshot": "s", "baseline": null, "evidence": [],
            "checks": [{"category": "secrets", "tool": {"text": private}, "scope": {"text": private},
                "run_id": "r", "provenance": "unknown", "usable": true}],
            "violations": [reason], "gaps": [reason], "notes": [reason]}))
        .unwrap();
        hide_details(&mut report);
        assert!(!serde_json::to_string(&report).unwrap().contains("bob"));
    }
}
