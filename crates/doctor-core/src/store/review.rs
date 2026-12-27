use std::collections::{BTreeSet, HashMap, HashSet};

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    Error, Result,
    assessment::ExpectedScope,
    evidence::Evidence,
    identity::digest_text,
    model::{
        Decision, DecisionId, Disposition, EvaluationId, ProjectId, Reviewed, RunId, Snapshot,
        SnapshotId,
    },
    policy::Policy,
    review::{
        Change, Diff, ExpectedRevision, GateInput, GateReport, check_decision, diff, gate, slot,
        stays_installed,
    },
    store::{Store, damaged_record, storage_error, stored_name, to_json},
    text::SafeText,
};

pub struct NewDecision<'a> {
    pub run: &'a Evidence,
    pub finding_key: &'a str,
    pub disposition: Disposition,
    pub rationale: &'a str,
    pub actor: &'a str,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

pub(super) struct GateRequest<'a> {
    pub project: &'a ProjectId,
    pub head: &'a SnapshotId,
    pub base: Option<&'a SnapshotId>,
    pub expected: &'a ExpectedRevision,
    pub now: Timestamp,
    pub policy: Option<&'a Policy>,
    pub scope: Option<&'a ExpectedScope>,
}

fn changes_of<'a>(
    before: &Evidence,
    latest: &'a [Evidence],
    key: &str,
) -> (Option<&'a Evidence>, Vec<Change>) {
    let after = latest.iter().find(|run| slot(run) == slot(before));
    let found = diff(
        std::slice::from_ref(before),
        after.map_or(&[], std::slice::from_ref),
        &HashSet::new(),
    );
    let of_key = found.findings.iter();
    let of_key = of_key.filter(|found| found.finding.key.value == key);
    (after, of_key.map(|found| found.change).collect())
}

impl Store {
    pub(super) fn is_still_installed(&self, project: &ProjectId, key: &str) -> Result<bool> {
        let latest = self.latest_evidence(project)?;
        for id in self.last_runs_with(project, key)? {
            let before = self.load_run(project, &id)?;
            let after = latest.iter().find(|run| slot(run) == slot(&before));
            if after.is_some_and(|after| stays_installed(key, &before, after)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn latest_evidence(&self, project: &ProjectId) -> Result<Vec<Evidence>> {
        let runs = self.latest_runs(project)?;
        runs.iter().map(|id| self.load_run(project, id)).collect()
    }

    fn confirm_fix(&self, project: &ProjectId, key: &str) -> Result<Vec<RunId>> {
        let latest = self.latest_evidence(project)?;
        let lists_it = |run: &Evidence| run.findings().iter().any(|f| f.key.value == key);
        if latest.iter().any(lists_it) {
            return Err(Error::InvalidRecord(
                "the latest report still lists this finding, so the fix is not verified",
            ));
        }
        let mut confirmed_by = Vec::new();
        for id in self.last_runs_with(project, key)? {
            let before = self.load_run(project, &id)?;
            let (after, changes) = changes_of(&before, &latest, key);
            if changes.contains(&Change::NoLongerMatched) {
                return Err(Error::InvalidRecord(
                    "the finding is gone because the advisory data changed, while the affected version is still installed. That is not a fix",
                ));
            }
            let (Some(after), true) = (
                after,
                changes
                    .iter()
                    .all(|change| *change == Change::AbsentFromComparable),
            ) else {
                return Err(Error::InvalidRecord(
                    "no later complete check of the same tool, scope and rules shows that this finding is gone. Scan again before you mark it as fixed",
                ));
            };
            confirmed_by.push(after.run().id.clone());
        }
        Ok(confirmed_by)
    }

    fn last_runs_with(&self, project: &ProjectId, key: &str) -> Result<Vec<RunId>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT id FROM (SELECT r.id, ROW_NUMBER() OVER (PARTITION BY r.tool, r.scope
                    ORDER BY r.order_ms DESC, r.import_seq DESC, r.run_index) AS age
                 FROM runs r WHERE r.project_id = ?1
                    AND EXISTS (SELECT 1 FROM findings f WHERE f.run_id = r.id AND f.key = ?2))
                 WHERE age = 1",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(params![project.as_str(), key], |row| {
                row.get::<_, String>(0)
            })
            .map_err(storage_error)?;
        rows.map(|row| RunId::parse(&row.map_err(storage_error)?).map_err(damaged_record))
            .collect()
    }

    pub fn decide(&mut self, project: &ProjectId, new: &NewDecision<'_>) -> Result<Decision> {
        let confirmed_by = match new.disposition {
            Disposition::VerifiedFixed => self.confirm_fix(project, new.finding_key)?,
            _ => Vec::new(),
        };
        self.write(|transaction| {
            let total: i64 = transaction
                .query_row("SELECT COALESCE(MAX(seq), 0) FROM decisions", [], |row| row.get(0))
                .map_err(storage_error)?;
            let id = digest_text([project.as_str(), new.finding_key, &(total + 1).to_string()]);
            let decision = Decision {
                id: DecisionId::parse(&format!("dec-{}", &id[..16]))?,
                project_id: project.clone(),
                finding_key: new.finding_key.to_string(),
                disposition: new.disposition,
                rationale: SafeText::new(new.rationale),
                actor: SafeText::new(new.actor),
                created_at: new.created_at,
                expires_at: new.expires_at,
                reviewed: Reviewed::of(new.run, new.finding_key),
                confirmed_by,
            };
            check_decision(&decision)?;
            transaction
                .execute(
                    "INSERT INTO decisions (id, project_id, finding_key, disposition, expires_ms, record) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        decision.id.as_str(),
                        project.as_str(),
                        new.finding_key,
                        stored_name(&new.disposition)?,
                        new.expires_at.map(Timestamp::as_millisecond),
                        to_json(&decision)?
                    ],
                )
                .map_err(storage_error)?;
            Ok(decision)
        })
    }

    pub fn decision_history(&self, project: &ProjectId, key: &str) -> Result<Vec<Decision>> {
        records(
            &self.connection,
            "SELECT record FROM decisions WHERE project_id = ?1 AND finding_key = ?2 ORDER BY seq DESC",
            params![project.as_str(), key],
        )
    }

    pub(super) fn decisions_at(
        &self,
        project: &ProjectId,
        now: Timestamp,
    ) -> Result<HashMap<String, Decision>> {
        let decisions: Vec<Decision> = records(
            &self.connection,
            "SELECT record FROM decisions WHERE project_id = ?1 ORDER BY seq",
            params![project.as_str()],
        )?;
        Ok(decisions
            .into_iter()
            .filter(|decision| decision.created_at <= now)
            .map(|decision| (decision.finding_key.clone(), decision))
            .collect())
    }

    pub fn current_decisions(&self, project: &ProjectId) -> Result<HashMap<String, Decision>> {
        let decisions: Vec<Decision> = records(
            &self.connection,
            "SELECT record FROM decisions WHERE seq IN (SELECT MAX(seq) FROM decisions WHERE project_id = ?1 GROUP BY finding_key)",
            params![project.as_str()],
        )?;
        Ok(decisions
            .into_iter()
            .map(|decision| (decision.finding_key.clone(), decision))
            .collect())
    }

    pub fn create_snapshot(
        &mut self,
        project: &ProjectId,
        runs: BTreeSet<RunId>,
        evaluated_at: Timestamp,
    ) -> Result<Snapshot> {
        if runs.is_empty() {
            return Err(Error::NotFound(
                "there are no runs to put in a snapshot. Import a report first",
            ));
        }
        self.write(|transaction| {
            let mut slots = HashSet::new();
            for run in &runs {
                let slot: Option<(String, String)> = transaction
                    .query_row(
                        "SELECT tool, scope FROM runs WHERE id = ?1 AND project_id = ?2",
                        params![run.as_str(), project.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(storage_error)?;
                let slot = slot.ok_or(Error::NotFound(
                    "no such run in this project. Use history to list its runs",
                ))?;
                if !slots.insert(slot) {
                    return Err(Error::Conflict(
                        "a snapshot can hold one run per tool and scope. Choose one of the runs, or import them with different --scope values",
                    ));
                }
            }
            let time = evaluated_at.to_string();
            let parts = [project.as_str(), time.as_str()];
            let id = digest_text(parts.into_iter().chain(runs.iter().map(RunId::as_str)));
            let snapshot = Snapshot::new(
                SnapshotId::parse(&format!("snap-{}", &id[..16]))?,
                runs,
                None,
                evaluated_at,
            );
            let inserted = transaction
                .execute(
                    "INSERT INTO snapshots (id, project_id, record) VALUES (?1, ?2, ?3) ON CONFLICT (id) DO NOTHING",
                    params![snapshot.id().as_str(), project.as_str(), to_json(&snapshot)?],
                )
                .map_err(storage_error)?;
            if inserted > 0 {
                for run in snapshot.run_ids() {
                    transaction
                        .execute(
                            "INSERT INTO snapshot_runs (snapshot_id, run_id) VALUES (?1, ?2)",
                            params![snapshot.id().as_str(), run.as_str()],
                        )
                        .map_err(storage_error)?;
                }
            }
            Ok(snapshot)
        })
    }

    pub fn snapshot(&self, project: &ProjectId, id: &SnapshotId) -> Result<Snapshot> {
        let found: Vec<Snapshot> = records(
            &self.connection,
            "SELECT record FROM snapshots WHERE id = ?1 AND project_id = ?2",
            params![id.as_str(), project.as_str()],
        )?;
        found.into_iter().next().ok_or(Error::NotFound(
            "no such snapshot in this project. Create one with snapshot",
        ))
    }

    pub fn snapshots(&self, project: &ProjectId) -> Result<Vec<Snapshot>> {
        records(
            &self.connection,
            "SELECT record FROM snapshots WHERE project_id = ?1 ORDER BY seq DESC",
            params![project.as_str()],
        )
    }

    pub fn set_baseline(&mut self, project: &ProjectId, id: &SnapshotId) -> Result<()> {
        self.snapshot(project, id)?;
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO baselines (project_id, snapshot_id) VALUES (?1, ?2)
                     ON CONFLICT (project_id) DO UPDATE SET snapshot_id = excluded.snapshot_id",
                    params![project.as_str(), id.as_str()],
                )
                .map_err(storage_error)?;
            transaction
                .execute(
                    "UPDATE runs SET pinned = 1 WHERE id IN (SELECT run_id FROM snapshot_runs WHERE snapshot_id = ?1)",
                    params![id.as_str()],
                )
                .map_err(storage_error)?;
            Ok(())
        })
    }

    pub fn baseline(&self, project: &ProjectId) -> Result<Option<SnapshotId>> {
        let id: Option<String> = self
            .connection
            .query_row(
                "SELECT snapshot_id FROM baselines WHERE project_id = ?1",
                [project.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_error)?;
        id.map(|id| SnapshotId::parse(&id).map_err(damaged_record))
            .transpose()
    }

    fn evidence_of(&self, project: &ProjectId, id: &SnapshotId) -> Result<Vec<Evidence>> {
        self.snapshot(project, id)?
            .run_ids()
            .iter()
            .map(|run| self.load_run(project, run))
            .collect()
    }

    pub fn rivals(&self, evidence: &Evidence) -> Result<Vec<Evidence>> {
        let run = evidence.run();
        let mut statement = self
            .connection
            .prepare(
                "SELECT r.id FROM runs r JOIN runs me ON me.id = ?1
                 WHERE r.project_id = me.project_id AND r.tool = me.tool AND r.scope = me.scope
                    AND r.revision = me.revision AND r.id <> me.id ORDER BY r.id",
            )
            .map_err(storage_error)?;
        let ids: Vec<String> = statement
            .query_map([run.id.as_str()], |row| row.get(0))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)?;
        ids.iter()
            .map(|id| self.load_run(&run.project_id, &RunId::parse(id).map_err(damaged_record)?))
            .collect()
    }

    fn seen_before(&self, project: &ProjectId, id: &SnapshotId) -> Result<HashSet<String>> {
        let mut statement = self
            .connection
            .prepare(
                "WITH base AS (SELECT r.tool, r.scope, r.order_ms, r.import_seq FROM runs r
                    JOIN snapshot_runs s ON s.run_id = r.id WHERE s.snapshot_id = ?2)
                 SELECT DISTINCT f.key FROM findings f JOIN runs r ON r.id = f.run_id
                 JOIN base b ON b.tool = r.tool AND b.scope = r.scope
                 WHERE r.project_id = ?1 AND (r.order_ms, r.import_seq) < (b.order_ms, b.import_seq)",
            )
            .map_err(storage_error)?;
        statement
            .query_map(params![project.as_str(), id.as_str()], |row| row.get(0))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)
    }

    pub fn diff(&self, project: &ProjectId, base: &SnapshotId, head: &SnapshotId) -> Result<Diff> {
        Ok(diff(
            &self.evidence_of(project, base)?,
            &self.evidence_of(project, head)?,
            &self.seen_before(project, base)?,
        ))
    }

    pub fn gate(
        &self,
        project: &ProjectId,
        head: &SnapshotId,
        base: Option<&SnapshotId>,
        expected: &ExpectedRevision,
        now: Timestamp,
        policy: Option<&Policy>,
    ) -> Result<GateReport> {
        let scope = self.scope_at(project, now)?;
        self.gate_in_scope(&GateRequest {
            project,
            head,
            base,
            expected,
            now,
            policy,
            scope: scope.as_ref(),
        })
    }

    pub(super) fn gate_in_scope(&self, request: &GateRequest<'_>) -> Result<GateReport> {
        let GateRequest {
            project,
            head,
            base,
            expected,
            now,
            policy,
            scope,
        } = *request;
        let (base_evidence, seen) = match base {
            Some(base) => (
                self.evidence_of(project, base)?,
                self.seen_before(project, base)?,
            ),
            None => (Vec::new(), HashSet::new()),
        };
        let head_evidence = self.evidence_of(project, head)?;
        let mut rivals = Vec::new();
        for run in &head_evidence {
            rivals.extend(self.rivals(run)?);
        }
        let used: HashSet<_> = head_evidence.iter().map(|run| &run.run().id).collect();
        rivals.retain(|rival| !used.contains(&rival.run().id));
        Ok(gate(&GateInput {
            snapshot: head.clone(),
            baseline: base.cloned(),
            head: &head_evidence,
            rivals: &rivals,
            base: &base_evidence,
            seen_before: &seen,
            decisions: &self.decisions_at(project, now)?,
            trusted_keys: &self.trusted_key_ids(project)?,
            expected,
            now,
            policy,
            scope,
        }))
    }

    pub fn save_evaluation(
        &mut self,
        project: &ProjectId,
        report: &GateReport,
    ) -> Result<EvaluationId> {
        let record = to_json(report)?;
        let id = digest_text([project.as_str(), record.as_str()]);
        let id = EvaluationId::parse(&format!("eval-{}", &id[..16]))?;
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO evaluations (id, project_id, snapshot_id, record) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (id) DO NOTHING",
                    params![id.as_str(), project.as_str(), report.snapshot.as_str(), record],
                )
                .map_err(storage_error)?;
            Ok(())
        })?;
        Ok(id)
    }

    pub fn last_evaluation(&self, project: &ProjectId) -> Result<Option<GateReport>> {
        let row: Option<String> = self
            .connection
            .query_row(
                "SELECT record FROM evaluations WHERE project_id = ?1 ORDER BY seq DESC LIMIT 1",
                params![project.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_error)?;
        row.map(|record| serde_json::from_str(&record).map_err(damaged_record))
            .transpose()
    }

    pub fn evaluation(&self, id: &EvaluationId) -> Result<(ProjectId, GateReport)> {
        let stored: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT project_id, record FROM evaluations WHERE id = ?1",
                [id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage_error)?;
        let (project, record) = stored.ok_or(Error::NotFound(
            "no such evaluation. Run gate to create one",
        ))?;
        Ok((
            ProjectId::parse(&project).map_err(damaged_record)?,
            serde_json::from_str(&record).map_err(damaged_record)?,
        ))
    }
}

pub(super) fn records<T: serde::de::DeserializeOwned>(
    connection: &Connection,
    sql: &str,
    values: impl rusqlite::Params,
) -> Result<Vec<T>> {
    let mut statement = connection.prepare(sql).map_err(storage_error)?;
    let rows = statement
        .query_map(values, |row| row.get::<_, String>(0))
        .map_err(storage_error)?;
    rows.map(|row| serde_json::from_str(&row.map_err(storage_error)?).map_err(damaged_record))
        .collect()
}
