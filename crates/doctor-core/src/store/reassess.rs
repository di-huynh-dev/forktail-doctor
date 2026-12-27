use jiff::{SignedDuration, Timestamp};
use rusqlite::params;
use serde::Serialize;

use crate::{
    Error, Result,
    data_info::DataAge,
    detect::AdvisorySet,
    feed::{AdvisorySnapshot, Attempt, AttemptOutcome},
    input::Limits,
    model::{JobState, Project, ProjectId, RunId, Severity, SourceId},
    review::{Cause, Change},
    saved::{DataEvent, SavedAssessment, Transition},
    store::{
        NewAssessment, Store, damaged_record,
        monitor::{Finished, Job, Notice, NoticeEvent, Source, SourceKind},
        storage_error,
    },
};

const GRACE_MINUTES: i64 = 5;

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FailedJob {
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub at: Timestamp,
    pub detail: Option<String>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Monitoring {
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub source_id: SourceId,
    pub source: String,
    pub is_scheduled: bool,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub last_full_scan_at: Option<Timestamp>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub last_reassessment_at: Option<Timestamp>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub last_completed_run_at: Option<Timestamp>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub last_refresh_at: Option<Timestamp>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub next_due_at: Option<Timestamp>,
    pub is_overdue: bool,
    pub last_failed_run: Option<FailedJob>,
    pub last_failed_refresh: Option<Attempt>,
    pub data_age: Option<DataAge>,
    pub undelivered: usize,
}

fn event_of(change: &Transition) -> Option<NoticeEvent> {
    let is_critical = change.severity == Severity::Critical;
    match (change.change, change.data_event) {
        (Change::New | Change::Worsened, _) if is_critical => Some(NoticeEvent::NewCritical),
        (Change::Reopened, _) if is_critical => Some(NoticeEvent::ReopenedCritical),
        (Change::New | Change::Reopened, _) => Some(NoticeEvent::AdvisoryAdded),
        (_, Some(DataEvent::Withdrawn)) => Some(NoticeEvent::AdvisoryWithdrawn),
        (_, Some(DataEvent::Omitted)) => Some(NoticeEvent::AdvisoryOmitted),
        (_, Some(_)) => Some(NoticeEvent::AdvisoryCorrected),
        _ => None,
    }
}

impl Store {
    pub fn queue_assessments(
        &mut self,
        snapshot: &AdvisorySnapshot,
        outcome: AttemptOutcome,
        now: Timestamp,
    ) -> Result<usize> {
        if outcome != AttemptOutcome::Accepted {
            return Ok(0);
        }
        let mut queued = 0;
        for source in self.sources()? {
            let SourceKind::Assessments { source: name } = &source.source else {
                continue;
            };
            if source.schedule.enabled && name == snapshot.source.as_str() {
                self.enqueue(&source.id, &format!("snapshot-{}", snapshot.id), now)?;
                queued += 1;
            }
        }
        Ok(queued)
    }

    fn undelivered(&self, project: &ProjectId) -> Result<Vec<RunId>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT a.run_id FROM assessments a JOIN runs r ON r.id = a.run_id
                    JOIN imports i ON i.seq = r.import_seq
                 WHERE a.project_id = ?1 AND i.noted = 0 ORDER BY i.seq",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map([project.as_str()], |row| row.get::<_, String>(0))
            .map_err(storage_error)?;
        rows.map(|row| RunId::parse(&row.map_err(storage_error)?).map_err(damaged_record))
            .collect()
    }

    pub fn deliver_assessments(&mut self, project: &ProjectId, now: Timestamp) -> Result<usize> {
        let mut added = 0;
        for id in self.undelivered(project)? {
            let saved = self
                .stored_assessment(project, &id)?
                .ok_or_else(|| damaged_record(()))?;
            let changes = saved.transitions.iter().filter(|change| {
                saved.is_reassessment || change.causes.contains(&Cause::AdvisoryData)
            });
            for change in changes {
                let Some(event) = event_of(change) else {
                    continue;
                };
                let notice = Notice {
                    event,
                    project_id: project.clone(),
                    run_id: Some(id.clone()),
                    finding_id: Some(change.finding_id.clone()),
                    title: title_of(change),
                    title_is_checked: true,
                    created_at: now,
                };
                let version = change
                    .version
                    .as_ref()
                    .map_or("", |version| version.as_str());
                let version = format!("{} {version}", id.as_str());
                added += self.insert_notice(&notice, &change.finding_key, &version)?;
            }
            self.write(|transaction| {
                transaction
                    .execute(
                        "UPDATE imports SET noted = 1
                         WHERE seq = (SELECT import_seq FROM runs WHERE id = ?1)",
                        [id.as_str()],
                    )
                    .map_err(storage_error)?;
                Ok(())
            })?;
        }
        Ok(added)
    }

    pub(super) fn reassess(
        &mut self,
        job: &Job,
        source: &Source,
        now: Timestamp,
    ) -> Result<Finished> {
        let SourceKind::Assessments { source: name } = &source.source else {
            return Err(Error::InvalidRecord(
                "this source does not reassess saved inventories",
            ));
        };
        let project = self.known_project(&source.project_id)?;
        let mut notices = self.deliver_assessments(&project.id, now)?;
        let Some(snapshot) = self.current_advisories(name)? else {
            return Ok(Finished {
                notices,
                ..Finished::new(
                    JobState::Failed,
                    "There is no usable advisory file for this source. Add one with advisories add",
                )
            });
        };
        let bytes = self.advisory_content(&snapshot.id)?;
        let set = AdvisorySet::parse(&bytes, &Limits::DEFAULT, snapshot.acquired_at)?;
        let (mut added, mut known, mut other) = (0, 0, 0);
        let mut failure = None;
        for scope in self.assessed_scopes(&project.id)? {
            if !self.is_running(job.number)? {
                break;
            }
            match self.reassess_scope(&project, &scope, &snapshot, &set, now) {
                Ok(Some(true)) => added += 1,
                Ok(Some(false)) => known += 1,
                Ok(None) => other += 1,
                Err(error) => failure = failure.or(Some((scope, error))),
            }
        }
        notices += self.deliver_assessments(&project.id, now)?;
        let (state, detail) = if let Some((scope, error)) = failure {
            (
                JobState::Failed,
                format!("{added} scopes reassessed with new data. {scope} failed: {error}"),
            )
        } else if added + known == 0 {
            (
                JobState::Failed,
                "No saved assessment uses this source. Save one with assess --save".into(),
            )
        } else {
            (
                JobState::Completed,
                format!(
                    "{added} scopes reassessed with new data, {known} already up to date, {other} use another source. Project files were not read"
                ),
            )
        };
        Ok(Finished {
            notices,
            observed_at: (added > 0).then_some(now),
            ..Finished::new(state, detail)
        })
    }

    fn reassess_scope(
        &mut self,
        project: &Project,
        scope: &str,
        snapshot: &AdvisorySnapshot,
        set: &AdvisorySet,
        now: Timestamp,
    ) -> Result<Option<bool>> {
        let last = self
            .last_assessment(&project.id, scope)?
            .ok_or_else(|| damaged_record(()))?;
        if last.snapshot.source != snapshot.source {
            return Ok(None);
        }
        let inventory = self.inventory(&project.id, &last.fingerprint)?;
        let new = NewAssessment {
            scope,
            revision: last.revision,
            inventory: &inventory,
            snapshot,
            is_reassessment: true,
            now,
        };
        let (_, is_new) = self.save_assessment_with(project, &new, set)?;
        Ok(Some(is_new))
    }

    fn job_time(
        &self,
        id: &SourceId,
        slot: Option<&str>,
        state: &str,
    ) -> Result<Option<Timestamp>> {
        let ms: Option<i64> = self
            .connection
            .query_row(
                "SELECT MAX(finished_ms) FROM jobs
                 WHERE source_id = ?1 AND state = ?2 AND (?3 IS NULL OR slot = ?3)",
                params![id.as_str(), state, slot],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        ms.map(|ms| Timestamp::from_millisecond(ms).map_err(damaged_record))
            .transpose()
    }

    fn last_failed_job(&self, id: &SourceId) -> Result<Option<FailedJob>> {
        let jobs = self.jobs(u32::MAX)?;
        let mut failed = jobs
            .into_iter()
            .filter(|job| job.source_id == *id && job.detail.is_some())
            .filter(|job| {
                job.state == JobState::Failed
                    || (job.state == JobState::Queued && job.retry_at.is_some())
            });
        Ok(failed.find_map(|job| {
            Some(FailedJob {
                at: job.finished_at.or(job.started_at)?,
                detail: job.detail,
            })
        }))
    }

    pub fn monitoring(
        &self,
        project: &ProjectId,
        now: Timestamp,
        max_age: SignedDuration,
    ) -> Result<Vec<Monitoring>> {
        let sources = self.sources()?;
        let mut found = Vec::new();
        for source in sources
            .iter()
            .filter(|source| source.project_id == *project)
        {
            let SourceKind::Assessments { source: name } = &source.source else {
                continue;
            };
            let feed = self.feed(name, now, max_age)?;
            let mut last_reassessment_at = None;
            for scope in self.assessed_scopes(project)? {
                let times = self.reassessed_at(project, &scope, name)?;
                last_reassessment_at = last_reassessment_at.max(times);
            }
            let is_scheduled = source.schedule.enabled;
            let current = source.schedule.current_slot(now)?.filter(|_| is_scheduled);
            let waiting = match current {
                Some(slot)
                    if self
                        .job_time(&source.id, Some(&slot.name), "completed")?
                        .is_none() =>
                {
                    Some(slot.starts_at)
                }
                _ => None,
            };
            let next = source.schedule.next_slot(now)?.filter(|_| is_scheduled);
            let grace = SignedDuration::from_mins(GRACE_MINUTES);
            found.push(Monitoring {
                source_id: source.id.clone(),
                source: name.clone(),
                is_scheduled,
                last_full_scan_at: self.scans(project)?.first().map(|scan| scan.scanned_at),
                last_reassessment_at,
                last_completed_run_at: self.job_time(&source.id, None, "completed")?,
                last_refresh_at: feed.last_refresh_at,
                next_due_at: waiting.or(next.map(|slot| slot.starts_at)),
                is_overdue: waiting.is_some_and(|due| now.duration_since(due) > grace),
                last_failed_run: self.last_failed_job(&source.id)?,
                last_failed_refresh: feed.last_failure,
                data_age: feed.age,
                undelivered: self.undelivered(project)?.len(),
            });
        }
        Ok(found)
    }

    fn reassessed_at(
        &self,
        project: &ProjectId,
        scope: &str,
        source: &str,
    ) -> Result<Option<Timestamp>> {
        let found: Vec<SavedAssessment> = super::review::records(
            &self.connection,
            "SELECT a.record FROM assessments a JOIN runs r ON r.id = a.run_id
                JOIN advisory_snapshots s ON s.id = a.snapshot_id
             WHERE a.project_id = ?1 AND a.scope = ?2 AND a.reassessed = 1 AND s.source = ?3
             ORDER BY r.order_ms DESC LIMIT 1",
            params![project.as_str(), scope, source],
        )?;
        Ok(found.first().map(|saved| saved.assessed_at))
    }
}

fn title_of(change: &Transition) -> String {
    match &change.package {
        Some(package) => format!("{package}: {}", change.title),
        None => change.title.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        advisory::{Answer, Fetch},
        assessment::Freshness,
        identity::sha256_hex,
        input::ReportBytes,
        inventory::Inventory,
        schedule::{Repeat, Schedule},
        store::Digest,
        yarn_lock::YarnLock,
    };

    struct Offline;
    impl Fetch for Offline {
        fn get(&self, _: &str) -> Answer {
            panic!("no request was expected")
        }
    }

    const DAY: SignedDuration = SignedDuration::from_hours(24);

    fn at(text: &str) -> Timestamp {
        format!("2026-06-{text}:00Z").parse().unwrap()
    }

    fn bytes(text: &str) -> ReportBytes {
        ReportBytes::stored(text.as_bytes().to_vec())
    }

    fn inventory() -> Inventory {
        YarnLock::inventory_with_gaps(
            &bytes("# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version \"1.5.0\"\n"),
            &bytes(r#"{"dependencies": {"left": "^1.0.0"}}"#),
            &Limits::DEFAULT,
        )
        .unwrap()
    }

    fn advisory(id: &str, fixed: &str) -> Value {
        json!({"id": id, "summary": "Bad input", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "left"}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]})
    }

    struct Desk {
        _dirs: [tempfile::TempDir; 2],
        project: Project,
        store: Store,
        source: SourceId,
    }

    impl Desk {
        fn new() -> Self {
            let dirs = [(); 2].map(|()| tempfile::tempdir().unwrap());
            let project = Store::describe_project(dirs[0].path()).unwrap();
            let mut store = Store::open(dirs[1].path()).unwrap();
            let kind = SourceKind::Assessments {
                source: "local".into(),
            };
            let source = store.add_source(&project, kind).unwrap().id;
            let schedule = Schedule {
                repeat: Repeat::EveryHours { hours: 1 },
                time_zone: "UTC".into(),
                enabled: true,
            };
            store.set_schedule(&source, schedule).unwrap();
            Self {
                _dirs: dirs,
                project,
                store,
                source,
            }
        }

        fn offer(
            &mut self,
            set: &Value,
            published: Option<Timestamp>,
            now: Timestamp,
        ) -> Result<AdvisorySnapshot> {
            let set = set.to_string();
            let info = json!({"schema_version": 1, "source": "local", "format": "osv-json",
                "ecosystem": "npm", "sha256": sha256_hex(set.as_bytes()), "complete": true,
                "published_at": published});
            let info = bytes(&info.to_string());
            let (snapshot, outcome) =
                self.store
                    .accept_advisories(Ok(info), Ok(bytes(&set)), now)?;
            self.store.queue_assessments(&snapshot, outcome, now)?;
            Ok(snapshot)
        }

        fn start(&mut self, snapshot: &AdvisorySnapshot, now: Timestamp) {
            let new = NewAssessment {
                scope: "web",
                revision: None,
                inventory: &inventory(),
                snapshot,
                is_reassessment: false,
                now,
            };
            self.store.save_assessment(&self.project, &new).unwrap();
        }

        fn trigger(&mut self, now: Timestamp) -> usize {
            self.store.enqueue_due(now).unwrap();
            let reports = self.store.run_jobs(now, &Offline, None).unwrap();
            reports.iter().map(|report| report.notices).sum()
        }

        fn events(&self) -> Vec<NoticeEvent> {
            let notices = self.store.notices(false).unwrap();
            notices.iter().rev().map(|notice| notice.event).collect()
        }

        fn watch(&self, now: Timestamp) -> Monitoring {
            self.store
                .monitoring(&self.project.id, now, DAY)
                .unwrap()
                .remove(0)
        }
    }

    #[test]
    fn a_whole_advisory_life_is_attributed_to_the_data() {
        let mut desk = Desk::new();
        let id = "GHSA-aaaa-bbbb-0001";
        let mut withdrawn = advisory(id, "1.2.1");
        withdrawn["withdrawn"] = json!("2026-06-03T12:00:00Z");
        let a = desk
            .offer(&json!([]), Some(at("01T00:00")), at("01T00:10"))
            .unwrap();
        desk.start(&a, at("01T00:20"));
        assert_eq!(desk.trigger(at("01T01:00")), 0);
        let steps = [
            (advisory(id, "2.0.0"), 1),
            (advisory(id, "2.1.0"), 1),
            (withdrawn, 1),
        ];
        for (day, (record, expected)) in (2..).zip(steps) {
            let time = |hour: &str| at(&format!("0{day}T{hour}"));
            desk.offer(&json!([record]), Some(time("00:00")), time("00:30"))
                .unwrap();
            assert_eq!(desk.trigger(time("01:00")), expected, "{day}");
            assert_eq!(desk.trigger(time("01:10")), 0, "{day}");
            assert_eq!(desk.trigger(time("02:00")), 0, "{day}");
        }
        use NoticeEvent::{AdvisoryAdded, AdvisoryCorrected, AdvisoryWithdrawn};
        assert_eq!(
            desk.events(),
            [AdvisoryAdded, AdvisoryCorrected, AdvisoryWithdrawn]
        );
        let history = desk.store.history(&desk.project.id).unwrap();
        assert_eq!(history.len(), 4);
        let digest = desk
            .store
            .digest(&desk.project.id, at("03T12:00"), at("04T12:00"));
        let digest: Digest = digest.unwrap();
        assert_eq!(
            (digest.data_changed.len(), digest.absent_in_comparable.len()),
            (1, 0)
        );
    }

    #[test]
    fn a_stop_between_saving_and_telling_is_made_up_for_once() {
        let mut desk = Desk::new();
        let a = desk
            .offer(&json!([]), Some(at("01T00:00")), at("01T00:10"))
            .unwrap();
        desk.start(&a, at("01T00:20"));
        let set = json!([advisory("GHSA-aaaa-bbbb-0001", "2.0.0")]);
        let b = desk
            .offer(&set, Some(at("02T00:00")), at("02T00:10"))
            .unwrap();
        let new = NewAssessment {
            scope: "web",
            revision: None,
            inventory: &inventory(),
            snapshot: &b,
            is_reassessment: true,
            now: at("02T00:20"),
        };
        desk.store.save_assessment(&desk.project, &new).unwrap();
        assert!(desk.events().is_empty());
        assert_eq!(desk.watch(at("02T00:21")).undelivered, 1);
        let later = json!([
            advisory("GHSA-aaaa-bbbb-0001", "2.0.0"),
            advisory("GHSA-aaaa-bbbb-0002", "1.9.0")
        ]);
        desk.offer(&later, Some(at("02T00:30")), at("02T00:40"))
            .unwrap();
        assert_eq!(desk.trigger(at("02T01:00")), 2);
        assert_eq!(desk.trigger(at("02T02:00")), 0);
        assert_eq!(desk.events(), [NoticeEvent::AdvisoryAdded; 2]);
        assert_eq!(desk.watch(at("02T02:00")).undelivered, 0);
    }

    #[test]
    fn a_direct_assessment_leaves_the_news_for_the_inbox() {
        let mut desk = Desk::new();
        let a = desk
            .offer(&json!([]), Some(at("01T00:00")), at("01T00:10"))
            .unwrap();
        desk.start(&a, at("01T00:20"));
        let set = json!([advisory("GHSA-aaaa-bbbb-0001", "2.0.0")]);
        let b = desk
            .offer(&set, Some(at("02T00:00")), at("02T00:10"))
            .unwrap();
        desk.start(&b, at("02T00:20"));
        assert_eq!(desk.trigger(at("02T01:00")), 1);
        assert_eq!(desk.trigger(at("02T02:00")), 0);
        assert_eq!(desk.events(), [NoticeEvent::AdvisoryAdded]);
    }

    #[test]
    fn one_damaged_scope_does_not_stop_the_others() {
        let mut desk = Desk::new();
        let a = desk
            .offer(&json!([]), Some(at("01T00:00")), at("01T00:10"))
            .unwrap();
        desk.start(&a, at("01T00:20"));
        let other = YarnLock::inventory_with_gaps(
            &bytes("# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version \"1.6.0\"\n"),
            &bytes(r#"{"dependencies": {"left": "^1.0.0"}}"#),
            &Limits::DEFAULT,
        )
        .unwrap();
        let new = NewAssessment {
            scope: "api",
            revision: None,
            inventory: &other,
            snapshot: &a,
            is_reassessment: false,
            now: at("01T00:20"),
        };
        desk.store.save_assessment(&desk.project, &new).unwrap();
        desk.store
            .connection
            .execute(
                "UPDATE inventories SET record = '{}' WHERE fingerprint = ?1",
                [other.fingerprint()],
            )
            .unwrap();
        desk.store.inventories.borrow_mut().clear();
        let set = json!([advisory("GHSA-aaaa-bbbb-0001", "2.0.0")]);
        desk.offer(&set, Some(at("02T00:00")), at("02T00:10"))
            .unwrap();
        desk.store.enqueue_due(at("02T01:00")).unwrap();
        let reports = desk.store.run_jobs(at("02T01:00"), &Offline, None).unwrap();
        assert!(
            reports
                .iter()
                .any(|report| report.state == JobState::Failed)
        );
        assert_eq!(desk.events(), [NoticeEvent::AdvisoryAdded]);
    }

    #[test]
    fn a_problem_that_becomes_critical_is_a_critical_notice() {
        let mut desk = Desk::new();
        let mut record = advisory("GHSA-aaaa-bbbb-0001", "2.0.0");
        record["database_specific"]["severity"] = json!("LOW");
        let a = desk
            .offer(&json!([record]), Some(at("01T00:00")), at("01T00:10"))
            .unwrap();
        desk.start(&a, at("01T00:20"));
        record["database_specific"]["severity"] = json!("CRITICAL");
        desk.offer(&json!([record]), Some(at("02T00:00")), at("02T00:10"))
            .unwrap();
        desk.trigger(at("02T01:00"));
        assert_eq!(desk.events(), [NoticeEvent::NewCritical]);
    }

    #[test]
    fn a_late_job_uses_the_newest_data_and_never_goes_back() {
        let mut desk = Desk::new();
        let a = desk
            .offer(&json!([]), Some(at("01T00:00")), at("01T00:10"))
            .unwrap();
        desk.start(&a, at("01T00:20"));
        let first = json!([advisory("GHSA-aaaa-bbbb-0001", "2.0.0")]);
        desk.offer(&first, Some(at("02T00:00")), at("02T00:10"))
            .unwrap();
        let second = json!([advisory("GHSA-aaaa-bbbb-0001", "2.2.0")]);
        let c = desk
            .offer(&second, Some(at("03T00:00")), at("03T00:10"))
            .unwrap();
        assert_eq!(desk.trigger(at("03T01:00")), 1);
        let latest = desk
            .store
            .latest_assessment(&desk.project.id, "web")
            .unwrap()
            .unwrap();
        assert_eq!(latest.snapshot.id, c.id);
        assert_eq!(desk.store.history(&desk.project.id).unwrap().len(), 2);
        let old = NewAssessment {
            scope: "web",
            revision: None,
            inventory: &inventory(),
            snapshot: &a,
            is_reassessment: true,
            now: at("03T02:00"),
        };
        assert!(desk.store.save_assessment(&desk.project, &old).is_err());
    }

    #[test]
    fn times_failures_and_missed_triggers_stay_apart() {
        let mut desk = Desk::new();
        let a = desk.offer(&json!([]), None, at("01T00:10")).unwrap();
        desk.start(&a, at("01T00:20"));
        desk.trigger(at("01T01:00"));
        let watch = desk.watch(at("01T01:01"));
        assert_eq!(watch.last_reassessment_at, None);
        assert_eq!(watch.last_completed_run_at, Some(at("01T01:00")));
        assert_eq!(
            (watch.is_overdue, watch.next_due_at),
            (false, Some(at("01T02:00")))
        );
        assert!(
            desk.offer(&json!({"bad": 1}), None, at("01T01:30"))
                .is_err()
        );
        let set = json!([advisory("GHSA-aaaa-bbbb-0001", "2.0.0")]);
        desk.offer(&set, Some(at("01T00:40")), at("01T01:40"))
            .unwrap();
        let watch = desk.watch(at("01T02:04"));
        assert_eq!(
            (watch.is_overdue, watch.next_due_at),
            (false, Some(at("01T02:00")))
        );
        let watch = desk.watch(at("01T02:06"));
        assert!(watch.is_overdue);
        assert_eq!(watch.last_refresh_at, Some(at("01T01:40")));
        assert_eq!(watch.last_reassessment_at, None);
        assert_eq!(
            watch.last_failed_refresh.unwrap().attempted_at,
            at("01T01:30")
        );
        desk.trigger(at("01T02:10"));
        let watch = desk.watch(at("03T02:11"));
        assert_eq!(watch.last_reassessment_at, Some(at("01T02:10")));
        assert!(watch.last_failed_refresh.is_some());
        assert_eq!(watch.data_age.unwrap().freshness, Freshness::Stale);
        let latest = desk
            .store
            .latest_assessment(&desk.project.id, "web")
            .unwrap()
            .unwrap();
        assert_eq!(
            latest.delays().publication_to_acquisition_seconds,
            Some(3600)
        );
        assert_eq!(latest.delays().acquisition_to_assessment_seconds, 1800);
        let first = latest.previous.unwrap();
        let first = desk
            .store
            .assessment(&desk.project.id, &first)
            .unwrap()
            .unwrap();
        assert_eq!(first.delays().publication_to_acquisition_seconds, None);
        assert_eq!(watch.source_id, desk.source);
    }

    #[test]
    fn hourly_triggers_show_new_advisories_within_the_time_limit() {
        const EVENTS: i64 = 120;
        let mut desk = Desk::new();
        let start = at("01T00:00");
        let minutes = |count: i64| start + SignedDuration::from_mins(count);
        let a = desk.offer(&json!([]), Some(start), start).unwrap();
        desk.start(&a, start);
        let mut records = Vec::new();
        let mut available: Vec<Timestamp> = Vec::new();
        let (mut failed, mut missed) = (0, 0);
        let last = EVENTS * 37 + 120;
        for minute in 1..=last {
            let now = minutes(minute);
            if minute % 37 == 0 && (available.len() as i64) < EVENTS {
                let number = available.len();
                records.push(advisory(&format!("GHSA-aaaa-bbbb-{number:04}"), "2.0.0"));
                if number % 10 == 3 {
                    assert!(desk.offer(&json!({"cut": "off"}), Some(now), now).is_err());
                    failed += 1;
                }
                desk.offer(&json!(records), Some(now), now).unwrap();
                available.push(now);
            }
            if minute % 60 == 2 {
                if minute / 60 == 40 {
                    missed += 1;
                    continue;
                }
                desk.trigger(now);
            }
        }
        let notices = desk.store.notices(false).unwrap();
        assert_eq!(notices.len() as i64, EVENTS);
        let mut delays: Vec<_> = notices
            .iter()
            .rev()
            .zip(&available)
            .map(|(notice, from)| notice.created_at.duration_since(*from).as_mins())
            .collect();
        delays.sort_unstable();
        let in_time = delays.iter().filter(|delay| **delay <= 65).count();
        let measured = (
            in_time,
            delays[delays.len() / 2],
            delays[delays.len() - 1],
            failed,
            missed,
        );
        assert_eq!(measured, (119, 30, 94, 12, 1));
        assert!(in_time * 100 >= delays.len() * 95, "{delays:?}");
    }
}
