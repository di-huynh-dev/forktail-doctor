use std::{
    collections::{BTreeSet, HashSet},
    fs,
    path::{Path, PathBuf},
};

use jiff::{SignedDuration, Timestamp};
use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    advisory::{self, AdvisoryRecord, Answer, Fetch},
    assessment::ExpectedUnit,
    evidence::{Counts, Evidence},
    identity::digest_text,
    import::{ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, read_report},
    model::{
        Category, Finding, FindingId, JobState, Project, ProjectId, RunId, RunStatus, SourceId,
        scope_name,
    },
    review::{Change, diff},
    schedule::Schedule,
    store::{
        FindingFilter, HIDES_TITLES, Monitoring, Store, damaged_record, mark_noted,
        review::records, storage_error, stored_name, to_json,
    },
};

const MAX_RUNNING: i64 = 2;
const MAX_RETRIES: i64 = 3;
const LEASE_MINUTES: i64 = 15;
const MAX_FILES: usize = 200;
const MAX_LOOKUPS: usize = 100;
const FRESH_HOURS: i64 = 24;
const MANUAL_SLOT: &str = "manual-";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
#[non_exhaustive]
pub enum SourceKind {
    Folder {
        path: String,
        format: String,
        scope: Option<String>,
        category: Option<Category>,
        ruleset: Option<String>,
    },
    Advisories,
    Assessments {
        source: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub id: SourceId,
    pub project_id: ProjectId,
    pub source: SourceKind,
    pub schedule: Schedule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Job {
    pub number: i64,
    pub source_id: SourceId,
    pub slot: String,
    pub state: JobState,
    pub attempt: i64,
    pub created_at: Timestamp,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub retry_at: Option<Timestamp>,
    pub observed_at: Option<Timestamp>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobReport {
    pub number: i64,
    pub source_id: SourceId,
    pub state: JobState,
    pub detail: String,
    pub notices: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NoticeEvent {
    NewCritical,
    ReopenedCritical,
    FixReported,
    CoverageFailing,
    AdvisoryAdded,
    AdvisoryCorrected,
    AdvisoryWithdrawn,
    AdvisoryOmitted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub event: NoticeEvent,
    pub project_id: ProjectId,
    pub run_id: Option<RunId>,
    pub finding_id: Option<FindingId>,
    pub title: String,
    #[serde(default)]
    pub title_is_checked: bool,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectStatus {
    pub project_id: ProjectId,
    pub name: String,
    pub counts: Counts,
    pub reports: usize,
    pub stale: usize,
    pub incomplete: usize,
    pub last_observed_at: Option<Timestamp>,
    pub last_attempt_at: Option<Timestamp>,
    pub last_success_at: Option<Timestamp>,
    pub next_refresh_at: Option<Timestamp>,
    pub expected_units: Option<usize>,
    pub monitoring: Vec<Monitoring>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Digest {
    pub new: Vec<Finding>,
    pub reopened: Vec<Finding>,
    pub absent_in_comparable: Vec<Finding>,
    pub data_changed: Vec<Finding>,
    pub overdue: Vec<Finding>,
    pub unverified: Vec<Finding>,
}

pub(super) struct Finished {
    pub state: JobState,
    pub detail: String,
    pub observed_at: Option<Timestamp>,
    pub retry_after: Option<i64>,
    pub pause: bool,
    pub notices: usize,
}

impl Finished {
    pub(super) fn new(state: JobState, detail: impl Into<String>) -> Self {
        Self {
            state,
            detail: detail.into(),
            observed_at: None,
            retry_after: None,
            pause: false,
            notices: 0,
        }
    }
}

fn time(ms: i64) -> rusqlite::Result<Timestamp> {
    Timestamp::from_millisecond(ms).map_err(|_| rusqlite::Error::InvalidQuery)
}

const JOB_COLUMNS: &str = "seq, source_id, slot, state, attempt, created_ms, started_ms, finished_ms, retry_ms, observed_ms, detail";

fn read_job(row: &Row<'_>) -> rusqlite::Result<Job> {
    let optional = |index: usize| -> rusqlite::Result<Option<Timestamp>> {
        row.get::<_, Option<i64>>(index)?.map(time).transpose()
    };
    let source: String = row.get(1)?;
    let state: String = row.get(3)?;
    Ok(Job {
        number: row.get(0)?,
        source_id: SourceId::parse(&source).map_err(|_| rusqlite::Error::InvalidQuery)?,
        slot: row.get(2)?,
        state: serde_json::from_value(state.into()).map_err(|_| rusqlite::Error::InvalidQuery)?,
        attempt: row.get(4)?,
        created_at: time(row.get(5)?)?,
        started_at: optional(6)?,
        finished_at: optional(7)?,
        retry_at: optional(8)?,
        observed_at: optional(9)?,
        detail: row.get(10)?,
    })
}

impl Store {
    pub fn add_source(&mut self, project: &Project, source: SourceKind) -> Result<Source> {
        if let SourceKind::Folder {
            path,
            format,
            scope,
            ..
        } = &source
        {
            scope.as_deref().map(scope_name).transpose()?;
            if !Path::new(path).is_absolute() || !fs::metadata(path)?.is_dir() {
                return Err(Error::InvalidRecord("choose an existing folder to watch"));
            }
            if !ReportFormat::NAMES.iter().any(|(name, _)| name == format) {
                return Err(Error::UnsupportedFormat("unknown report format"));
            }
        }
        if let SourceKind::Assessments { source } = &source {
            crate::data_info::identifier(source)?;
        }
        let id = digest_text([project.id.as_str(), &to_json(&source)?]);
        let source = Source {
            id: SourceId::parse(&format!("src-{}", &id[..16]))?,
            project_id: project.id.clone(),
            source,
            schedule: Schedule::manual(),
        };
        self.write(|transaction| {
            super::save_project(transaction, project)?;
            let added = transaction
                .execute(
                    "INSERT INTO sources (id, project_id, record) VALUES (?1, ?2, ?3) ON CONFLICT (id) DO NOTHING",
                    params![source.id.as_str(), project.id.as_str(), to_json(&source)?],
                )
                .map_err(storage_error)?;
            if added == 0 {
                return Err(Error::Conflict("this source was added before"));
            }
            Ok(())
        })?;
        Ok(source)
    }

    pub fn sources(&self) -> Result<Vec<Source>> {
        records(
            &self.connection,
            "SELECT record FROM sources ORDER BY project_id, id",
            [],
        )
    }

    pub fn source(&self, id: &SourceId) -> Result<Source> {
        self.sources()?
            .into_iter()
            .find(|source| source.id == *id)
            .ok_or(Error::NotFound(
                "no such source. Use monitor list to see them",
            ))
    }

    pub fn set_schedule(&mut self, id: &SourceId, schedule: Schedule) -> Result<Source> {
        schedule.check()?;
        let mut source = self.source(id)?;
        source.schedule = schedule;
        self.write(|transaction| {
            transaction
                .execute(
                    "UPDATE sources SET record = ?2 WHERE id = ?1",
                    params![id.as_str(), to_json(&source)?],
                )
                .map_err(storage_error)?;
            if !source.schedule.enabled {
                transaction
                    .execute(
                        "UPDATE jobs SET state = 'cancelled', detail = 'The source was paused', retry_ms = NULL
                         WHERE source_id = ?1 AND state = 'queued'",
                        [id.as_str()],
                    )
                    .map_err(storage_error)?;
            }
            Ok(())
        })?;
        Ok(source)
    }

    pub fn remove_source(&mut self, id: &SourceId) -> Result<()> {
        self.source(id)?;
        self.write(|transaction| {
            transaction
                .execute("DELETE FROM sources WHERE id = ?1", [id.as_str()])
                .map_err(storage_error)?;
            Ok(())
        })
    }

    pub fn jobs(&self, limit: u32) -> Result<Vec<Job>> {
        let mut statement = self
            .connection
            .prepare(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs ORDER BY seq DESC LIMIT ?1"
            ))
            .map_err(storage_error)?;
        statement
            .query_map([limit], read_job)
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)
    }

    pub(super) fn enqueue(&mut self, id: &SourceId, slot: &str, now: Timestamp) -> Result<()> {
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO jobs (source_id, slot, state, created_ms) VALUES (?1, ?2, 'queued', ?3)
                     ON CONFLICT (source_id, slot) DO NOTHING",
                    params![id.as_str(), slot, now.as_millisecond()],
                )
                .map_err(storage_error)?;
            Ok(())
        })
    }

    pub fn enqueue_now(&mut self, id: &SourceId, now: Timestamp) -> Result<()> {
        self.source(id)?;
        self.enqueue(id, &format!("{MANUAL_SLOT}{}", now.as_millisecond()), now)
    }

    pub fn enqueue_due(&mut self, now: Timestamp) -> Result<()> {
        for source in self.sources()? {
            if !source.schedule.enabled {
                continue;
            }
            if let Some(slot) = source.schedule.current_slot(now)? {
                self.enqueue(&source.id, &slot.name, now)?;
            }
        }
        Ok(())
    }

    pub fn cancel_job(&mut self, number: i64, now: Timestamp) -> Result<()> {
        self.write(|transaction| {
            let changed = transaction
                .execute(
                    "UPDATE jobs SET state = 'cancelled', finished_ms = ?2 WHERE seq = ?1 AND state IN ('queued', 'running')",
                    params![number, now.as_millisecond()],
                )
                .map_err(storage_error)?;
            if changed == 0 {
                return Err(Error::NotFound("this job is not waiting or running"));
            }
            Ok(())
        })
    }

    fn claim(&mut self, now: Timestamp, only: Option<&SourceId>) -> Result<Option<Job>> {
        self.write(|transaction| {
            let expired = now - SignedDuration::from_mins(LEASE_MINUTES);
            transaction
                .execute(
                    "UPDATE jobs SET state = CASE WHEN attempt > ?2 THEN 'failed' ELSE 'queued' END,
                        detail = 'The previous attempt was interrupted'
                     WHERE state = 'running' AND started_ms < ?1",
                    params![expired.as_millisecond(), MAX_RETRIES],
                )
                .map_err(storage_error)?;
            let number: Option<i64> = transaction
                .query_row(
                    "SELECT seq FROM jobs j WHERE state = 'queued' AND (retry_ms IS NULL OR retry_ms <= ?1)
                        AND (?3 IS NULL OR source_id = ?3)
                        AND (SELECT COUNT(*) FROM jobs WHERE state = 'running') < ?2
                        AND NOT EXISTS (SELECT 1 FROM jobs r WHERE r.source_id = j.source_id AND r.state = 'running')
                     ORDER BY seq LIMIT 1",
                    params![now.as_millisecond(), MAX_RUNNING, only.map(SourceId::as_str)],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?;
            let Some(number) = number else {
                return Ok(None);
            };
            transaction
                .execute(
                    "UPDATE jobs SET state = 'running', attempt = attempt + 1, started_ms = ?2, retry_ms = NULL WHERE seq = ?1",
                    params![number, now.as_millisecond()],
                )
                .map_err(storage_error)?;
            transaction
                .query_row(
                    &format!("SELECT {JOB_COLUMNS} FROM jobs WHERE seq = ?1"),
                    [number],
                    read_job,
                )
                .map(Some)
                .map_err(storage_error)
        })
    }

    pub(super) fn is_running(&self, number: i64) -> Result<bool> {
        self.connection
            .query_row(
                "SELECT state = 'running' FROM jobs WHERE seq = ?1",
                [number],
                |row| row.get(0),
            )
            .optional()
            .map(|state| state.unwrap_or(false))
            .map_err(storage_error)
    }

    pub fn run_jobs(
        &mut self,
        now: Timestamp,
        fetch: &dyn Fetch,
        only: Option<&SourceId>,
    ) -> Result<Vec<JobReport>> {
        let mut reports = Vec::new();
        while let Some(job) = self.claim(now, only)? {
            let source = self.source(&job.source_id)?;
            let finished = match &source.source {
                SourceKind::Folder { .. } => self.ingest(&job, &source, now),
                SourceKind::Advisories => self.refresh(&job, &source, now, fetch),
                SourceKind::Assessments { .. } => self.reassess(&job, &source, now),
            };
            let finished =
                finished.unwrap_or_else(|error| Finished::new(JobState::Failed, error.to_string()));
            reports.push(self.finish(&job, source, finished, now)?);
        }
        Ok(reports)
    }

    fn finish(
        &mut self,
        job: &Job,
        mut source: Source,
        mut finished: Finished,
        now: Timestamp,
    ) -> Result<JobReport> {
        let mut retry_at = None;
        if let Some(wait) = finished.retry_after {
            let is_paused =
                !job.slot.starts_with(MANUAL_SLOT) && !self.source(&source.id)?.schedule.enabled;
            if is_paused {
                finished.state = JobState::Cancelled;
            } else if job.attempt <= MAX_RETRIES {
                let backoff = 60 * (1_i64 << job.attempt.clamp(0, 10));
                let wait = SignedDuration::from_secs(wait.clamp(0, 86_400).max(backoff));
                retry_at = Some(now + wait);
                finished.state = JobState::Queued;
            } else {
                finished.state = JobState::Failed;
            }
        }
        if finished.pause {
            source.schedule.enabled = false;
            self.set_schedule(&source.id, source.schedule.clone())?;
        }
        let kept = self.write(|transaction| {
            transaction
                .execute(
                    "UPDATE jobs SET state = ?2, detail = ?3, retry_ms = ?4, observed_ms = ?5, finished_ms = ?6
                     WHERE seq = ?1 AND state = 'running'",
                    params![
                        job.number,
                        stored_name(&finished.state)?,
                        finished.detail,
                        retry_at.map(Timestamp::as_millisecond),
                        finished.observed_at.map(Timestamp::as_millisecond),
                        now.as_millisecond()
                    ],
                )
                .map_err(storage_error)
        })?;
        Ok(JobReport {
            number: job.number,
            source_id: job.source_id.clone(),
            state: if kept == 0 {
                JobState::Cancelled
            } else {
                finished.state
            },
            detail: finished.detail,
            notices: finished.notices,
        })
    }

    fn ingest(&mut self, job: &Job, source: &Source, now: Timestamp) -> Result<Finished> {
        let SourceKind::Folder {
            path,
            format,
            scope,
            category,
            ruleset,
        } = &source.source
        else {
            return Err(Error::InvalidRecord("this source is not a folder"));
        };
        let project = self.known_project(&source.project_id)?;
        let format = ReportFormat::NAMES
            .iter()
            .find(|(name, _)| name == format)
            .map(|(_, format)| *format)
            .ok_or(Error::UnsupportedFormat("unknown report format"))?;
        let Ok(entries) = fs::read_dir(path) else {
            let mut finished = Finished::new(JobState::Failed, "The watched folder cannot be read");
            finished.retry_after = Some(0);
            return Ok(finished);
        };
        let mut files: Vec<(Timestamp, PathBuf)> = entries
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|file| {
                let kind = file.extension().and_then(|kind| kind.to_str());
                kind.is_some_and(|kind| {
                    kind.eq_ignore_ascii_case("json") || kind.eq_ignore_ascii_case("sarif")
                })
            })
            .map(|file| (changed_at(&file).map_or(now, |time| time.min(now)), file))
            .collect();
        files.sort();
        let ignored = files.len().saturating_sub(MAX_FILES);
        files.drain(..ignored);
        let (mut added, mut known, mut rejected, mut notices) = (0, 0, 0, 0);
        let mut observed_at = None;
        for (changed_at, file) in &files {
            if !self.is_running(job.number)? {
                break;
            }
            let context = ImportContext {
                root: &project.approved_root,
                project_id: project.id.clone(),
                imported_at: now,
                options: ImportOptions {
                    category: *category,
                    scope: scope.clone(),
                    ruleset: ruleset.clone(),
                    ..Default::default()
                },
            };
            let batch = read_report(file, &Limits::DEFAULT)
                .and_then(|bytes| import_report(&bytes, format, &context, &Limits::DEFAULT));
            let Ok(batch) = batch else {
                rejected += 1;
                continue;
            };
            let saved = self.save_import_seen(&project, &batch, *changed_at, false)?;
            observed_at =
                observed_at.max(batch.runs.iter().filter_map(|e| e.run().observed_at).max());
            if saved.duplicate {
                known += 1;
            } else {
                added += 1;
            }
            notices += self.note_import(&project.id, &saved.run_ids, now)?;
        }
        let state = if files.is_empty() || (rejected > 0 && added + known == 0) {
            JobState::Failed
        } else if rejected + ignored > 0 {
            JobState::Partial
        } else {
            JobState::Completed
        };
        let detail = if files.is_empty() {
            "The watched folder has no .json or .sarif reports".to_string()
        } else {
            format!(
                "{added} new reports, {known} seen before, {rejected} unreadable, {ignored} older files over the limit"
            )
        };
        Ok(Finished {
            observed_at,
            notices,
            ..Finished::new(state, detail)
        })
    }

    pub(super) fn known_project(&self, id: &ProjectId) -> Result<Project> {
        self.projects()?
            .into_iter()
            .find(|project| project.id == *id)
            .ok_or(Error::NotFound(
                "the project of this source no longer exists",
            ))
    }

    fn run_before(&self, evidence: &Evidence, only_complete: bool) -> Result<Option<Evidence>> {
        let run = evidence.run();
        let status = if only_complete {
            "AND json_extract(r.record, '$[0].status') = 'complete'"
        } else {
            ""
        };
        let id: Option<String> = self
            .connection
            .query_row(
                &format!(
                    "SELECT r.id FROM runs r JOIN runs me ON me.id = ?1
                     WHERE r.project_id = me.project_id AND r.tool = me.tool AND r.scope = me.scope AND r.id <> me.id
                        AND (r.order_ms, r.import_seq) < (me.order_ms, me.import_seq) {status}
                     ORDER BY r.order_ms DESC, r.import_seq DESC LIMIT 1"
                ),
                [run.id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_error)?;
        id.map(|id| self.load_run(&run.project_id, &RunId::parse(&id).map_err(damaged_record)?))
            .transpose()
    }

    fn keys_before(&self, run: &RunId) -> Result<HashSet<String>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT DISTINCT f.key FROM runs me JOIN runs r ON r.project_id = me.project_id AND r.tool = me.tool
                    AND r.scope = me.scope AND (r.order_ms, r.import_seq) < (me.order_ms, me.import_seq)
                 JOIN findings f ON f.run_id = r.id WHERE me.id = ?1",
            )
            .map_err(storage_error)?;
        statement
            .query_map([run.as_str()], |row| row.get(0))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)
    }

    fn note_import(
        &mut self,
        project: &ProjectId,
        runs: &[RunId],
        now: Timestamp,
    ) -> Result<usize> {
        let Some(first) = runs.first() else {
            return Ok(0);
        };
        let (seq, noted): (i64, bool) = self
            .connection
            .query_row(
                "SELECT i.seq, i.noted FROM imports i JOIN runs r ON r.import_seq = i.seq WHERE r.id = ?1",
                [first.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(storage_error)?;
        if noted {
            return Ok(0);
        }
        let mut added = 0;
        for run in runs {
            let evidence = self.load_run(project, run)?;
            added += self.note_changes(&evidence, now)?;
        }
        self.write(|transaction| mark_noted(transaction, seq, true))?;
        Ok(added)
    }

    fn note_changes(&mut self, evidence: &Evidence, now: Timestamp) -> Result<usize> {
        let run = evidence.run();
        if !self.latest_runs(&run.project_id)?.contains(&run.id) {
            return Ok(0);
        }
        let before = self.run_before(evidence, false)?;
        let seen = match &before {
            Some(before) => self.keys_before(&before.run().id)?,
            None => HashSet::new(),
        };
        let base = before.as_slice();
        let mut notes = Vec::new();
        for changed in diff(base, std::slice::from_ref(evidence), &seen).findings {
            if changed.finding.category == Category::CodeQuality
                || changed.finding.severity != crate::model::Severity::Critical
            {
                continue;
            }
            let (event, version) = match changed.change {
                Change::New | Change::Worsened => (NoticeEvent::NewCritical, "first".to_string()),
                Change::Reopened => (NoticeEvent::ReopenedCritical, run.id.as_str().to_string()),
                _ => continue,
            };
            notes.push((event, version, changed.finding));
        }
        let had_fix: HashSet<_> = base
            .iter()
            .flat_map(Evidence::findings)
            .filter(|finding| !finding.reported_fixes.is_empty())
            .map(|finding| &finding.key)
            .collect();
        let known: HashSet<_> = base
            .iter()
            .flat_map(Evidence::findings)
            .map(|f| &f.key)
            .collect();
        for finding in evidence.findings() {
            if known.contains(&finding.key)
                && !finding.reported_fixes.is_empty()
                && !had_fix.contains(&finding.key)
            {
                let version = fix_version(finding.reported_fixes.iter().map(|fix| fix.as_str()));
                notes.push((NoticeEvent::FixReported, version, finding.clone()));
            }
        }
        let mut added = 0;
        for (event, version, finding) in notes {
            added += self.add_notice(
                run.project_id.clone(),
                Some(&run.id),
                event,
                &version,
                Some(&finding),
                now,
            )?;
        }
        let failing = |evidence: &Evidence| evidence.run().status != RunStatus::Complete;
        if failing(evidence) && before.as_ref().is_some_and(failing) {
            let since = self
                .run_before(evidence, true)?
                .map_or("never".into(), |run| run.run().id.as_str().to_string());
            let version = digest_text([run.producer.name.as_str(), run.scope.as_str(), &since]);
            added += self.add_notice(
                run.project_id.clone(),
                Some(&run.id),
                NoticeEvent::CoverageFailing,
                &version,
                None,
                now,
            )?;
        }
        Ok(added)
    }

    fn add_notice(
        &mut self,
        project_id: ProjectId,
        run_id: Option<&RunId>,
        event: NoticeEvent,
        version: &str,
        finding: Option<&Finding>,
        now: Timestamp,
    ) -> Result<usize> {
        let notice = Notice {
            event,
            project_id,
            run_id: run_id.cloned(),
            finding_id: finding.map(|finding| finding.id.clone()),
            title: finding.map_or_else(
                || "Reports have been incomplete more than once".into(),
                |finding| finding.title.to_string(),
            ),
            title_is_checked: true,
            created_at: now,
        };
        let key = finding.map_or("", |finding| finding.key.value.as_str());
        self.insert_notice(&notice, key, version)
    }

    pub(super) fn insert_notice(
        &mut self,
        notice: &Notice,
        key: &str,
        version: &str,
    ) -> Result<usize> {
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO notices (project_id, finding_key, event, state_version, created_ms, record)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
                    params![
                        notice.project_id.as_str(),
                        key,
                        stored_name(&notice.event)?,
                        version,
                        notice.created_at.as_millisecond(),
                        to_json(notice)?
                    ],
                )
                .map_err(storage_error)
        })
    }

    pub fn notices(&self, only_unseen: bool) -> Result<Vec<Notice>> {
        let filter = if only_unseen { "WHERE seen = 0" } else { "" };
        let mut notices: Vec<Notice> = records(
            &self.connection,
            &format!("SELECT record FROM notices {filter} ORDER BY seq DESC LIMIT 200"),
            [],
        )?;
        for notice in notices.iter_mut().filter(|notice| !notice.title_is_checked) {
            if let (Some(run), Some(finding)) = (&notice.run_id, &notice.finding_id) {
                notice.title = self
                    .title_of(run, finding)?
                    .unwrap_or_else(|| "Rule title hidden, the finding was deleted".into());
            }
        }
        Ok(notices)
    }

    fn title_of(&self, run: &RunId, finding: &FindingId) -> Result<Option<String>> {
        let stored: Option<(String, bool)> = self
            .connection
            .query_row(
                &format!(
                    "SELECT f.record, {HIDES_TITLES} FROM findings f JOIN runs r ON r.id = f.run_id
                     WHERE f.run_id = ?1 AND f.id = ?2"
                ),
                params![run.as_str(), finding.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage_error)?;
        let Some((record, hides_title)) = stored else {
            return Ok(None);
        };
        let mut finding: Finding = serde_json::from_str(&record).map_err(damaged_record)?;
        if hides_title {
            finding.hide_title();
        }
        Ok(Some(finding.title.to_string()))
    }

    pub fn mark_notices_seen(&mut self) -> Result<()> {
        self.write(|transaction| {
            transaction
                .execute("UPDATE notices SET seen = 1 WHERE seen = 0", [])
                .map_err(storage_error)?;
            Ok(())
        })
    }

    pub fn advisory_ids(&self, project: &ProjectId) -> Result<Vec<String>> {
        let page = self.search(&FindingFilter {
            project: Some(project.clone()),
            latest_only: true,
            category: Some(Category::Dependencies),
            limit: u32::MAX,
            ..Default::default()
        })?;
        let ids: BTreeSet<_> = page
            .rows
            .iter()
            .flat_map(|row| &row.finding.advisories)
            .map(|id| id.as_str().to_string())
            .filter(|id| advisory::public_id(id))
            .collect();
        let mut dated = Vec::new();
        for id in ids {
            let fetched = self.advisory(&id)?.map(|record| record.fetched_at);
            dated.push((fetched, id));
        }
        dated.sort();
        Ok(dated
            .into_iter()
            .map(|(_, id)| id)
            .take(MAX_LOOKUPS)
            .collect())
    }

    pub fn advisory(&self, id: &str) -> Result<Option<AdvisoryRecord>> {
        let found: Vec<AdvisoryRecord> = records(
            &self.connection,
            "SELECT record FROM advisories WHERE provider = ?1 AND id = ?2",
            params![advisory::PROVIDER, id],
        )?;
        Ok(found.into_iter().next())
    }

    fn refresh(
        &mut self,
        job: &Job,
        source: &Source,
        now: Timestamp,
        fetch: &dyn Fetch,
    ) -> Result<Finished> {
        let ids = self.advisory_ids(&source.project_id)?;
        let (mut updated, mut missing, mut unreadable, mut notices) = (0, 0, 0, 0);
        for id in &ids {
            if !self.is_running(job.number)? {
                break;
            }
            match fetch.get(id) {
                Answer::Found(body) => {
                    let Ok(record) = advisory::read_record(id, &body, now) else {
                        unreadable += 1;
                        continue;
                    };
                    self.save_advisory(&record)?;
                    updated += 1;
                    notices += self.note_fix(&source.project_id, &record, now)?;
                }
                Answer::Missing => missing += 1,
                Answer::Denied => {
                    let detail = "The advisory service refused access. The schedule was paused and saved data was kept";
                    return Ok(Finished {
                        pause: true,
                        notices,
                        ..Finished::new(JobState::Failed, detail)
                    });
                }
                Answer::RetryLater(seconds) => {
                    let detail = format!(
                        "The advisory service was not available after {updated} updates. Saved data was kept"
                    );
                    return Ok(Finished {
                        retry_after: Some(seconds.unwrap_or(0)),
                        notices,
                        ..Finished::new(JobState::Failed, detail)
                    });
                }
            }
        }
        let state = if unreadable > 0 {
            JobState::Partial
        } else {
            JobState::Completed
        };
        let detail = format!(
            "{updated} advisories updated, {missing} not found, {unreadable} unreadable. This is not a new check of the project"
        );
        Ok(Finished {
            notices,
            ..Finished::new(state, detail)
        })
    }

    fn save_advisory(&mut self, record: &AdvisoryRecord) -> Result<()> {
        self.write(|transaction| {
            transaction
                .execute(
                    "INSERT INTO advisories (provider, id, fetched_ms, record) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (provider, id) DO UPDATE SET fetched_ms = excluded.fetched_ms, record = excluded.record",
                    params![record.provider, record.id, record.fetched_at.as_millisecond(), to_json(record)?],
                )
                .map_err(storage_error)?;
            Ok(())
        })
    }

    fn note_fix(
        &mut self,
        project: &ProjectId,
        record: &AdvisoryRecord,
        now: Timestamp,
    ) -> Result<usize> {
        if record.fixed_versions.is_empty() {
            return Ok(0);
        }
        let page = self.search(&FindingFilter {
            project: Some(project.clone()),
            latest_only: true,
            category: Some(Category::Dependencies),
            limit: u32::MAX,
            ..Default::default()
        })?;
        let version = fix_version(record.fixed_versions.iter().map(String::as_str));
        let mut added = 0;
        for row in page.rows {
            let applies = row
                .finding
                .advisories
                .iter()
                .any(|id| id.as_str() == record.id);
            if applies && row.finding.reported_fixes.is_empty() {
                added += self.add_notice(
                    project.clone(),
                    Some(&row.run_id),
                    NoticeEvent::FixReported,
                    &version,
                    Some(&row.finding),
                    now,
                )?;
            }
        }
        Ok(added)
    }

    pub fn status(&self, now: Timestamp) -> Result<Vec<ProjectStatus>> {
        let sources = self.sources()?;
        self.projects()?
            .into_iter()
            .map(|project| {
                let runs = self
                    .latest_runs(&project.id)?
                    .iter()
                    .map(|id| self.load_run(&project.id, id))
                    .collect::<Result<Vec<_>>>()?;
                let scope = self.scope(&project.id)?;
                let is_expected = |unit: &&ExpectedUnit| unit.excluded.is_none();
                let expected_units = scope.map(|s| s.units.iter().filter(is_expected).count());
                let limit = SignedDuration::from_hours(FRESH_HOURS);
                let mut counts = Counts::default();
                for run in &runs {
                    counts.add(run.counts());
                }
                let mine: Vec<_> = sources.iter().filter(|s| s.project_id == project.id).collect();
                let mut next = None;
                for source in mine.iter().filter(|source| source.schedule.enabled) {
                    let slot = source.schedule.next_slot(now)?.map(|slot| slot.starts_at);
                    next = [next, slot].into_iter().flatten().min();
                }
                let (attempt, success): (Option<i64>, Option<i64>) = self
                    .connection
                    .query_row(
                        "SELECT MAX(j.started_ms), MAX(CASE WHEN j.state = 'completed' THEN j.finished_ms END)
                         FROM jobs j JOIN sources s ON s.id = j.source_id WHERE s.project_id = ?1",
                        [project.id.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(storage_error)?;
                let monitoring = self.monitoring(&project.id, now, limit)?;
                let at = |ms: Option<i64>| ms.map(time).transpose().map_err(storage_error);
                Ok(ProjectStatus {
                    name: project.name.to_string(),
                    project_id: project.id,
                    counts,
                    reports: runs.len(),
                    stale: runs.iter().filter(|e| e.run().age_at(now).is_none_or(|age| age > limit)).count(),
                    incomplete: runs.iter().filter(|e| e.run().status != RunStatus::Complete).count(),
                    last_observed_at: runs.iter().filter_map(|e| e.run().observed_at).max(),
                    last_attempt_at: at(attempt)?,
                    last_success_at: at(success)?,
                    next_refresh_at: next,
                    expected_units,
                    monitoring,
                })
            })
            .collect()
    }

    pub fn digest(&self, project: &ProjectId, since: Timestamp, now: Timestamp) -> Result<Digest> {
        let mut digest = Digest::default();
        let decisions = self.current_decisions(project)?;
        for id in self.latest_runs(project)? {
            let head = self.load_run(project, &id)?;
            let mut base = None;
            let mut cursor = Some(head.clone());
            while let Some(run) = cursor {
                if run.run().ordered_at() <= since {
                    base = Some(run);
                    break;
                }
                cursor = self.run_before(&run, false)?;
            }
            let seen = match &base {
                Some(base) => self.keys_before(&base.run().id)?,
                None => HashSet::new(),
            };
            for finding in head.findings() {
                let expired = decisions
                    .get(&finding.key.value)
                    .and_then(|decision| decision.expires_at)
                    .is_some_and(|expiry| expiry <= now);
                if expired {
                    digest.overdue.push(finding.clone());
                }
            }
            for changed in diff(base.as_slice(), std::slice::from_ref(&head), &seen).findings {
                match changed.change {
                    Change::New | Change::Worsened => digest.new.push(changed.finding),
                    Change::Reopened => digest.reopened.push(changed.finding),
                    Change::AbsentFromComparable => {
                        digest.absent_in_comparable.push(changed.finding)
                    }
                    Change::NoLongerMatched => digest.data_changed.push(changed.finding),
                    Change::Unverified => digest.unverified.push(changed.finding),
                    Change::Persistent => {}
                }
            }
        }
        Ok(digest)
    }
}

fn changed_at(file: &Path) -> Option<Timestamp> {
    fs::metadata(file).ok()?.modified().ok()?.try_into().ok()
}

fn fix_version<'a>(fixes: impl Iterator<Item = &'a str>) -> String {
    digest_text(fixes)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use jiff::civil;
    use serde_json::{Value, json};

    use super::*;
    use crate::schedule::Repeat;

    struct Offline;
    impl Fetch for Offline {
        fn get(&self, _: &str) -> Answer {
            panic!("no request was expected")
        }
    }

    struct Service {
        asked: RefCell<Vec<String>>,
        answer: fn() -> Answer,
    }
    impl Fetch for Service {
        fn get(&self, id: &str) -> Answer {
            self.asked.borrow_mut().push(id.into());
            (self.answer)()
        }
    }

    fn service(answer: fn() -> Answer) -> Service {
        Service {
            asked: RefCell::new(Vec::new()),
            answer,
        }
    }

    struct Desk {
        _dirs: [tempfile::TempDir; 3],
        inbox: PathBuf,
        project: Project,
        store: Store,
    }

    fn desk() -> Desk {
        let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
        Desk {
            inbox: dirs[0].path().to_path_buf(),
            project: Store::describe_project(dirs[1].path()).unwrap(),
            store: Store::open(dirs[2].path()).unwrap(),
            _dirs: dirs,
        }
    }

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn sarif(ended: &str, success: bool, findings: &[&str]) -> Value {
        let results: Vec<_> = findings
            .iter()
            .map(|rule| {
                json!({"ruleId": rule,
            "partialFingerprints": {"p": rule}, "properties": {"security-severity": "9.5"}})
            })
            .collect();
        json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": results,
            "invocations": [{"executionSuccessful": success, "endTimeUtc": ended}]}]})
    }

    impl Desk {
        fn drop_report(&self, name: &str, report: &Value) {
            fs::write(self.inbox.join(name), report.to_string()).unwrap();
        }

        fn watch(&mut self) -> SourceId {
            let source = SourceKind::Folder {
                path: self.inbox.to_str().unwrap().into(),
                format: "sarif".into(),
                scope: None,
                category: None,
                ruleset: Some("r1".into()),
            };
            self.store.add_source(&self.project, source).unwrap().id
        }

        fn daily(&mut self, id: &SourceId) {
            let repeat = Repeat::Daily {
                at: civil::time(9, 0, 0, 0),
            };
            let schedule = Schedule {
                repeat,
                time_zone: "UTC".into(),
                enabled: true,
            };
            self.store.set_schedule(id, schedule).unwrap();
        }

        fn tick(&mut self, now: &str) -> Vec<JobState> {
            self.store.enqueue_due(at(now)).unwrap();
            self.store
                .run_jobs(at(now), &Offline, None)
                .unwrap()
                .iter()
                .map(|job| job.state)
                .collect()
        }

        fn events(&self) -> Vec<NoticeEvent> {
            self.store
                .notices(false)
                .unwrap()
                .iter()
                .rev()
                .map(|notice| notice.event)
                .collect()
        }

        fn with_advisory(&mut self) -> SourceId {
            let bom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
                "components": [{"type": "library", "name": "left", "bom-ref": "x", "purl": "pkg:npm/left@1"}],
                "vulnerabilities": [{"id": "CVE-1", "references": [{"id": "ACME-SECRET-1", "source": {}}], "affects": [{"ref": "x"}]}]});
            self.drop_report("bom.json", &bom);
            let bytes = read_report(&self.inbox.join("bom.json"), &Limits::DEFAULT).unwrap();
            let context = ImportContext {
                root: &self.project.approved_root,
                project_id: self.project.id.clone(),
                imported_at: at("2026-01-01T00:00:00Z"),
                options: ImportOptions::default(),
            };
            let batch =
                import_report(&bytes, ReportFormat::CycloneDx, &context, &Limits::DEFAULT).unwrap();
            self.store.save_import(&self.project, &batch).unwrap();
            self.store
                .add_source(&self.project, SourceKind::Advisories)
                .unwrap()
                .id
        }
    }

    #[test]
    fn schedules_start_off_and_a_missed_day_runs_once() {
        let mut desk = desk();
        desk.drop_report("a.sarif", &sarif("2026-01-01T00:00:00Z", true, &["A"]));
        let id = desk.watch();
        assert!(desk.tick("2026-01-01T10:00:00Z").is_empty());
        desk.daily(&id);
        assert_eq!(desk.tick("2026-01-01T10:00:00Z"), [JobState::Completed]);
        assert!(desk.tick("2026-01-01T11:00:00Z").is_empty());
        assert_eq!(desk.tick("2026-01-05T10:00:00Z"), [JobState::Completed]);
        assert_eq!(desk.store.history(&desk.project.id).unwrap().len(), 1);
        let status = desk
            .store
            .status(at("2026-01-05T10:00:00Z"))
            .unwrap()
            .remove(0);
        assert_eq!(status.last_success_at, Some(at("2026-01-05T10:00:00Z")));
        assert_eq!(status.last_observed_at, Some(at("2026-01-01T00:00:00Z")));
        assert_eq!(
            (status.stale, status.next_refresh_at),
            (1, Some(at("2026-01-06T09:00:00Z")))
        );
    }

    #[test]
    fn notifies_once_until_a_finding_returns() {
        let mut desk = desk();
        let id = desk.watch();
        desk.daily(&id);
        for (day, findings) in [(1, &["A"][..]), (2, &["A"]), (3, &[]), (4, &["A"])] {
            let ended = format!("2026-01-0{day}T00:00:00Z");
            desk.drop_report(&format!("{day}.sarif"), &sarif(&ended, true, findings));
            desk.tick(&format!("2026-01-0{day}T10:00:00Z"));
        }
        assert_eq!(
            desk.events(),
            [NoticeEvent::NewCritical, NoticeEvent::ReopenedCritical]
        );
        desk.store.mark_notices_seen().unwrap();
        assert!(desk.store.notices(true).unwrap().is_empty());
        let digest = desk
            .store
            .digest(
                &desk.project.id,
                at("2026-01-03T12:00:00Z"),
                at("2026-01-04T12:00:00Z"),
            )
            .unwrap();
        assert_eq!(
            (
                digest.reopened.len(),
                digest.new.len(),
                digest.absent_in_comparable.len()
            ),
            (1, 0, 0)
        );
    }

    #[test]
    fn an_older_report_and_a_failing_streak_do_not_cause_a_storm() {
        let mut desk = desk();
        let id = desk.watch();
        desk.daily(&id);
        desk.drop_report("5.sarif", &sarif("2026-01-05T00:00:00Z", true, &[]));
        desk.tick("2026-01-05T10:00:00Z");
        desk.drop_report("1.sarif", &sarif("2026-01-01T00:00:00Z", true, &["OLD"]));
        for day in 6..9 {
            desk.drop_report(
                &format!("{day}.sarif"),
                &sarif(&format!("2026-01-0{day}T00:00:00Z"), false, &[]),
            );
            desk.tick(&format!("2026-01-0{day}T10:00:00Z"));
        }
        assert_eq!(desk.events(), [NoticeEvent::CoverageFailing]);
    }

    #[test]
    fn bad_files_make_a_job_partial_and_keep_the_rest() {
        let mut desk = desk();
        let id = desk.watch();
        desk.daily(&id);
        desk.drop_report("a.sarif", &sarif("2026-01-01T00:00:00Z", true, &[]));
        fs::write(desk.inbox.join("b.json"), "{").unwrap();
        fs::write(desk.inbox.join("notes.txt"), "x").unwrap();
        assert_eq!(desk.tick("2026-01-01T10:00:00Z"), [JobState::Partial]);
        assert_eq!(desk.store.history(&desk.project.id).unwrap().len(), 1);
    }

    #[test]
    fn interrupted_and_cancelled_jobs_leave_a_clear_state() {
        let mut desk = desk();
        desk.drop_report("a.sarif", &sarif("2026-01-01T00:00:00Z", true, &["A"]));
        let id = desk.watch();
        let start = at("2026-01-01T10:00:00Z");
        desk.store.enqueue_now(&id, start).unwrap();
        let job = desk.store.claim(start, None).unwrap().unwrap();
        desk.store
            .enqueue_now(&id, at("2026-01-01T10:00:01Z"))
            .unwrap();
        assert!(
            desk.store
                .claim(at("2026-01-01T10:01:00Z"), None)
                .unwrap()
                .is_none()
        );
        let retried = desk
            .store
            .claim(at("2026-01-01T10:20:00Z"), None)
            .unwrap()
            .unwrap();
        assert_eq!((retried.number, retried.attempt), (job.number, 2));
        desk.store.cancel_job(job.number, start).unwrap();
        let source = desk.store.source(&id).unwrap();
        let finished = desk.store.ingest(&retried, &source, start).unwrap();
        assert_eq!(
            desk.store
                .finish(&retried, source, finished, start)
                .unwrap()
                .state,
            JobState::Cancelled
        );
        assert!(desk.store.history(&desk.project.id).unwrap().is_empty());
        assert!(desk.store.cancel_job(job.number, start).is_err());
    }

    #[test]
    fn at_most_two_jobs_run_at_once() {
        let mut desk = desk();
        let now = at("2026-01-01T10:00:00Z");
        for scope in ["a", "b", "c"] {
            let source = SourceKind::Folder {
                path: desk.inbox.to_str().unwrap().into(),
                format: "sarif".into(),
                scope: Some(scope.into()),
                category: None,
                ruleset: None,
            };
            let id = desk.store.add_source(&desk.project, source).unwrap().id;
            desk.store.enqueue_now(&id, now).unwrap();
        }
        assert!(desk.store.claim(now, None).unwrap().is_some());
        assert!(desk.store.claim(now, None).unwrap().is_some());
        assert!(desk.store.claim(now, None).unwrap().is_none());
    }

    #[test]
    fn refresh_sends_public_ids_and_leaves_runs_alone() {
        let mut desk = desk();
        let id = desk.with_advisory();
        let run = desk.store.latest_runs(&desk.project.id).unwrap().remove(0);
        let before = desk.store.load_run(&desk.project.id, &run).unwrap();
        let osv = service(|| {
            Answer::Found(
                br#"{"id": "CVE-1", "affected": [{"package": {"name": "left"},
            "ranges": [{"type": "SEMVER", "events": [{"fixed": "2"}]}]}]}"#
                    .to_vec(),
            )
        });
        for day in 1..3 {
            let now = at(&format!("2026-02-0{day}T00:00:00Z"));
            desk.store.enqueue_now(&id, now).unwrap();
            assert_eq!(
                desk.store.run_jobs(now, &osv, None).unwrap()[0].state,
                JobState::Completed
            );
        }
        assert_eq!(*osv.asked.borrow(), ["CVE-1", "CVE-1"]);
        assert_eq!(desk.store.load_run(&desk.project.id, &run).unwrap(), before);
        assert_eq!(
            desk.store.advisory("CVE-1").unwrap().unwrap().fetched_at,
            at("2026-02-02T00:00:00Z")
        );
        assert_eq!(desk.events(), [NoticeEvent::FixReported]);
    }

    #[test]
    fn backs_off_three_times_then_stops() {
        let mut desk = desk();
        let id = desk.with_advisory();
        let busy = service(|| Answer::RetryLater(Some(600)));
        let mut now = at("2026-02-01T00:00:00Z");
        desk.store.enqueue_now(&id, now).unwrap();
        for _ in 0..3 {
            assert_eq!(
                desk.store.run_jobs(now, &busy, None).unwrap()[0].state,
                JobState::Queued
            );
            let retry = desk.store.jobs(1).unwrap()[0].retry_at.unwrap();
            assert!(retry >= now + SignedDuration::from_secs(600));
            assert!(desk.store.run_jobs(now, &busy, None).unwrap().is_empty());
            now = retry;
        }
        assert_eq!(
            desk.store.run_jobs(now, &busy, None).unwrap()[0].state,
            JobState::Failed
        );
        assert!(
            desk.store
                .run_jobs(now + SignedDuration::from_hours(48), &busy, None)
                .unwrap()
                .is_empty()
        );
        assert!(desk.events().is_empty());
    }

    #[test]
    fn a_refusal_pauses_the_schedule() {
        let mut desk = desk();
        let id = desk.with_advisory();
        desk.daily(&id);
        let now = at("2026-02-01T10:00:00Z");
        desk.store.enqueue_due(now).unwrap();
        let refused = service(|| Answer::Denied);
        assert_eq!(
            desk.store.run_jobs(now, &refused, None).unwrap()[0].state,
            JobState::Failed
        );
        assert!(!desk.store.source(&id).unwrap().schedule.enabled);
    }

    #[test]
    fn a_full_folder_still_imports_its_newest_report() {
        let mut desk = desk();
        let id = desk.watch();
        desk.daily(&id);
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for number in 0..MAX_FILES {
            let name = format!("a{number:03}.sarif");
            fs::write(desk.inbox.join(&name), "{").unwrap();
            let file = fs::File::options()
                .write(true)
                .open(desk.inbox.join(&name))
                .unwrap();
            file.set_modified(old).unwrap();
        }
        desk.drop_report("z.sarif", &sarif("2026-01-01T00:00:00Z", true, &["A"]));
        assert_eq!(desk.tick("2026-01-01T10:00:00Z"), [JobState::Partial]);
        assert_eq!(desk.events(), [NoticeEvent::NewCritical]);
    }

    #[test]
    fn a_pause_stops_a_waiting_retry() {
        let mut desk = desk();
        let id = desk.watch();
        desk.daily(&id);
        fs::remove_dir_all(&desk.inbox).unwrap();
        assert_eq!(desk.tick("2026-01-01T10:00:00Z"), [JobState::Queued]);
        let mut schedule = desk.store.source(&id).unwrap().schedule;
        schedule.enabled = false;
        desk.store.set_schedule(&id, schedule).unwrap();
        assert!(desk.tick("2026-01-01T12:00:00Z").is_empty());
        assert_eq!(desk.store.jobs(1).unwrap()[0].state, JobState::Cancelled);
    }

    #[test]
    fn a_run_for_one_source_leaves_the_others_waiting() {
        let mut desk = desk();
        let first = desk.watch();
        let second = desk.with_advisory();
        let now = at("2026-01-01T10:00:00Z");
        desk.store.enqueue_now(&second, now).unwrap();
        desk.store.enqueue_now(&first, now).unwrap();
        let reports = desk.store.run_jobs(now, &Offline, Some(&first)).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].source_id, first);
    }

    #[test]
    fn a_notice_survives_an_interruption_after_the_import() {
        let mut desk = desk();
        let id = desk.watch();
        desk.drop_report("a.sarif", &sarif("2026-01-01T00:00:00Z", true, &["A"]));
        let start = at("2026-01-01T10:00:00Z");
        desk.store.enqueue_now(&id, start).unwrap();
        let blocker = "CREATE TRIGGER no_notices BEFORE INSERT ON notices BEGIN SELECT RAISE(ABORT, 'x'); END";
        desk.store.connection.execute_batch(blocker).unwrap();
        desk.store.run_jobs(start, &Offline, None).unwrap();
        assert_eq!(desk.store.history(&desk.project.id).unwrap().len(), 1);
        desk.store
            .connection
            .execute_batch("DROP TRIGGER no_notices")
            .unwrap();
        let later = at("2026-01-01T11:00:00Z");
        desk.store.enqueue_now(&id, later).unwrap();
        desk.store.run_jobs(later, &Offline, None).unwrap();
        assert_eq!(desk.events(), [NoticeEvent::NewCritical]);
    }
}
