use std::collections::{BTreeMap, HashSet};

use jiff::Timestamp;
use rusqlite::params;

use crate::{
    Error, Result,
    assessment::{ExpectedScope, ScopeCoverage},
    identity::digest_text,
    model::{
        DeploymentEvidence, DeploymentTarget, EvaluationId, FixStep, Project, ProjectId, Revision,
        RevisionConfidence, SnapshotId,
    },
    policy::{Policy, PolicyRecord},
    release::{
        FixProgress, FixState, Passport, PassportException, PassportProject, STATEMENT, blockers,
        deployment_state, fix_state, hidden_text, hide_details, hide_private,
        is_deployment_verified, latest_deployment,
    },
    review::ExpectedRevision,
    schema::SCHEMA_VERSION,
    store::{
        Store,
        review::{GateRequest, records},
        storage_error, to_json,
    },
    text::SafeText,
};

pub struct ReleaseItem {
    pub project: Project,
    pub expected: ExpectedRevision,
    pub snapshot: SnapshotId,
    pub baseline: Option<SnapshotId>,
    pub policy: Option<Policy>,
    pub evaluation: Option<EvaluationId>,
    pub scope: Option<ExpectedScope>,
}

impl Store {
    pub fn reported_keys(&self, project: &ProjectId) -> Result<HashSet<String>> {
        let mut keys = HashSet::new();
        for run in self.latest_runs(project)? {
            let evidence = self.load_run(project, &run)?;
            keys.extend(evidence.findings().iter().map(|f| f.key.value.clone()));
        }
        Ok(keys)
    }

    pub fn add_deployment(&mut self, deployment: &DeploymentEvidence) -> Result<String> {
        let record = to_json(deployment)?;
        let id = format!("dep-{}", &digest_text([record.as_str()])[..16]);
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO deployments (id, project_id, environment, occurred_ms, record) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (id) DO NOTHING",
                    params![
                        id,
                        deployment.project_id.as_str(),
                        deployment.environment.as_str(),
                        deployment.occurred_at.as_millisecond(),
                        record
                    ],
                )
                .map_err(storage_error)?;
            Ok(())
        })?;
        Ok(id)
    }

    pub fn deployments(&self, project: &ProjectId) -> Result<Vec<DeploymentEvidence>> {
        records(
            &self.connection,
            "SELECT record FROM deployments WHERE project_id = ?1 ORDER BY occurred_ms, seq",
            params![project.as_str()],
        )
    }

    pub fn add_fix_step(&mut self, project: &ProjectId, key: &str, step: &FixStep) -> Result<()> {
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO fix_steps (project_id, finding_key, record) VALUES (?1, ?2, ?3)",
                    params![project.as_str(), key, to_json(step)?],
                )
                .map_err(storage_error)?;
            Ok(())
        })
    }

    pub fn fix_steps(&self, project: &ProjectId, key: &str) -> Result<Vec<FixStep>> {
        records(
            &self.connection,
            "SELECT record FROM fix_steps WHERE project_id = ?1 AND finding_key = ?2 ORDER BY seq",
            params![project.as_str(), key],
        )
    }

    pub fn fix_progress(
        &self,
        project: &ProjectId,
        environment: &str,
        reported: &HashSet<String>,
        show_links: bool,
    ) -> Result<Vec<FixProgress>> {
        let deployments = self.deployments(project)?;
        let mut statement = self
            .connection
            .prepare("SELECT DISTINCT finding_key FROM fix_steps WHERE project_id = ?1 ORDER BY finding_key")
            .map_err(storage_error)?;
        let keys: Vec<String> = statement
            .query_map([project.as_str()], |row| row.get(0))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)?;
        let mut progress = Vec::new();
        for key in keys {
            let steps = self.fix_steps(project, &key)?;
            let Some(last) = steps.last() else { continue };
            let still_reported = reported.contains(&key);
            let mut state = fix_state(&steps, &deployments, environment);
            let still_installed = !still_reported && self.is_still_installed(project, &key)?;
            if still_reported || still_installed {
                state = state.min(FixState::Deployed);
            }
            progress.push(FixProgress {
                finding_id: last.finding_id.clone(),
                rule_id: last.rule_id.clone(),
                severity: last.severity,
                state,
                still_reported,
                still_installed,
                waiting_for_deployment: matches!(
                    state,
                    FixState::Merged | FixState::VerifiedInBuild
                ),
                links: steps
                    .iter()
                    .filter_map(|step| step.link.as_ref())
                    .map(|link| shown_link(link.as_str(), show_links))
                    .collect(),
            });
        }
        progress.sort_by(|a, b| (a.severity, &a.finding_id).cmp(&(b.severity, &b.finding_id)));
        Ok(progress)
    }

    pub fn release_item(&self, id: &EvaluationId) -> Result<ReleaseItem> {
        let (project_id, report) = self.evaluation(id)?;
        let project = self
            .projects()?
            .into_iter()
            .find(|project| project.id == project_id)
            .ok_or(Error::NotFound("no such project"))?;
        let used = report.assessment.and_then(|assessment| assessment.scope);
        let history = self.scope_history(&project_id)?;
        let scope = history
            .into_iter()
            .find(|scope| Some(&scope.id) == used.as_ref());
        Ok(ReleaseItem {
            scope,
            project,
            expected: ExpectedRevision {
                revision: Revision::new(&report.expected_revision, RevisionConfidence::UserStated)?,
                source: report.expected_revision_source,
            },
            snapshot: report.snapshot,
            baseline: report.baseline,
            policy: match report.policy {
                Some(PolicyRecord::Effective(policy)) => Some(policy),
                _ => None,
            },
            evaluation: Some(id.clone()),
        })
    }

    pub fn create_passport(
        &mut self,
        release: &str,
        environment: &str,
        items: &[ReleaseItem],
        now: Timestamp,
        show_links: bool,
    ) -> Result<Passport> {
        if items.is_empty() {
            return Err(Error::InvalidRecord("a release needs at least one project"));
        }
        let mut projects = BTreeMap::new();
        for item in items {
            let project = self.describe_release(item, environment, now, show_links)?;
            if projects.insert(item.project.id.clone(), project).is_some() {
                return Err(Error::Conflict("a project is listed twice in this release"));
            }
        }
        let mut passport = Passport {
            schema_version: SCHEMA_VERSION,
            id: String::new(),
            release: hidden_text(&SafeText::new(release)),
            environment: hidden_text(&SafeText::new(environment)),
            generated_at: now,
            ready: projects.values().all(|project| project.blockers.is_empty()),
            projects: projects.into_values().collect(),
            statement: STATEMENT.into(),
        };
        passport.id = format!(
            "pass-{}",
            &digest_text([to_json(&passport)?.as_str()])[..16]
        );
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO passports (id, record) VALUES (?1, ?2) ON CONFLICT (id) DO NOTHING",
                    params![passport.id, to_json(&passport)?],
                )
                .map_err(storage_error)?;
            for item in items {
                transaction
                    .execute(
                        "UPDATE runs SET pinned = 1 WHERE id IN (SELECT run_id FROM snapshot_runs WHERE snapshot_id = ?1)",
                        [item.snapshot.as_str()],
                    )
                    .map_err(storage_error)?;
            }
            Ok(())
        })?;
        Ok(passport)
    }

    fn describe_release(
        &self,
        item: &ReleaseItem,
        environment: &str,
        now: Timestamp,
        show_links: bool,
    ) -> Result<PassportProject> {
        let project = &item.project.id;
        let current = self.scope_at(project, now)?;
        let mut decision = self.gate_in_scope(&GateRequest {
            project,
            head: &item.snapshot,
            base: item.baseline.as_ref(),
            expected: &item.expected,
            now,
            policy: item.policy.as_ref(),
            scope: item.scope.as_ref().or(current.as_ref()),
        })?;
        if let Some(found) = decision
            .assessment
            .as_mut()
            .filter(|found| found.scope.is_some())
            && item.evaluation.is_some()
            && item.scope.is_none()
        {
            found.coverage = ScopeCoverage::Unknown;
            found.declared_later = true;
        }
        let decisions = self.decisions_at(project, now)?;
        let mut coverage_gaps = Vec::new();
        let mut exceptions = Vec::new();
        let mut reported = HashSet::new();
        for run in &decision.evidence {
            let evidence = self.load_run(project, run)?;
            for row in evidence.coverage() {
                coverage_gaps.extend(row.reasons.iter().map(|reason| {
                    format!(
                        "{}: {}",
                        hidden_text(&evidence.run().producer.name),
                        hide_private(reason.as_str())
                    )
                }));
            }
            for finding in evidence.findings() {
                reported.insert(finding.key.value.clone());
                let exception = decisions.get(&finding.key.value).filter(|decision| {
                    item.policy
                        .as_ref()
                        .is_some_and(|policy| policy.exceptions.contains(&decision.disposition))
                        && decision.expires_at.is_none_or(|expiry| expiry > now)
                });
                if let Some(exception) = exception {
                    exceptions.push(PassportException {
                        finding_id: finding.id.clone(),
                        rule_id: hidden_text(&finding.rule_id),
                        disposition: exception.disposition,
                        rationale: hide_private(exception.rationale.as_str()),
                        actor: hidden_text(&exception.actor),
                        expires_at: exception.expires_at,
                    });
                }
            }
        }
        hide_details(&mut decision);
        let deployments = self.deployments(project)?;
        let target = DeploymentTarget::Revision(item.expected.revision.clone());
        let deployment = deployment_state(&deployments, environment, &target);
        let latest = latest_deployment(&deployments, environment);
        let mut fixes = self.fix_progress(project, environment, &reported, show_links)?;
        for fix in &mut fixes {
            fix.rule_id = hidden_text(&fix.rule_id);
        }
        let deployment_verified = is_deployment_verified(
            &deployments,
            environment,
            &target,
            &self.trusted_key_ids(project)?,
        );
        Ok(PassportProject {
            project_id: project.clone(),
            name: item.project.name.clone(),
            evaluation: item.evaluation.clone(),
            blockers: blockers(&decision, deployment, deployment_verified, &fixes),
            decision,
            coverage_gaps,
            exceptions,
            deployment,
            deployment_verified,
            deployed_target: latest.map(|latest| match &latest.target {
                DeploymentTarget::Artifact(name) => DeploymentTarget::Artifact(hidden_text(name)),
                target => target.clone(),
            }),
            deployed_at: latest.map(|latest| latest.occurred_at),
            deployment_provider: latest.map(|latest| hidden_text(&latest.provider)),
            deployment_link: latest
                .and_then(|latest| latest.link.as_ref())
                .map(|link| shown_link(link.as_str(), show_links)),
            fixes,
        })
    }

    pub fn passport(&self, id: &str) -> Result<Passport> {
        let found: Vec<Passport> = records(
            &self.connection,
            "SELECT record FROM passports WHERE id = ?1",
            params![id],
        )?;
        found
            .into_iter()
            .next()
            .ok_or(Error::NotFound("no such passport"))
    }
}

fn shown_link(link: &str, show: bool) -> String {
    if show {
        link.to_string()
    } else {
        "[link hidden]".into()
    }
}
