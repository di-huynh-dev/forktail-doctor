use std::{collections::HashSet, sync::Arc};

use jiff::Timestamp;
use rusqlite::{Connection, params};

use crate::{
    Error, Result,
    detect::{AdvisorySet, MATCHER, State},
    evidence::{Compared, Evidence},
    feed::AdvisorySnapshot,
    identity::digest_text,
    input::Limits,
    inventory::Inventory,
    model::{Project, ProjectId, Revision, RunId, scope_name},
    policy::Policy,
    review::{Cause, Change, diff},
    saved::{
        ChangedInput, DataEvent, OutcomeCounts, PRODUCER, SavedAssessment, Subject, Transition,
        evidence,
    },
    store::{
        Store, damaged_record, mark_noted, review::records, save_project, save_run, storage_error,
        to_json,
    },
    text::SafeText,
};

pub(super) const FORMAT: &str = "assessment";
const LATEST: &str = "SELECT a.record FROM assessments a JOIN runs r ON r.id = a.run_id
    WHERE a.project_id = ?1 AND a.scope = ?2 ORDER BY r.order_ms DESC, r.import_seq DESC LIMIT 1";

pub struct NewAssessment<'a> {
    pub scope: &'a str,
    pub revision: Option<Revision>,
    pub inventory: &'a Inventory,
    pub snapshot: &'a AdvisorySnapshot,
    pub is_reassessment: bool,
    pub now: Timestamp,
}

fn latest(
    connection: &Connection,
    project: &ProjectId,
    scope: &str,
) -> Result<Option<SavedAssessment>> {
    let found = records(connection, LATEST, params![project.as_str(), scope])?;
    Ok(found.into_iter().next())
}

fn data_event(
    change: Change,
    causes: &[Cause],
    package: &str,
    ids: &[SafeText],
    set: &AdvisorySet,
) -> Option<DataEvent> {
    if !causes.contains(&Cause::AdvisoryData) {
        return None;
    }
    Some(match change {
        Change::New | Change::Reopened => DataEvent::Added,
        Change::NoLongerMatched if set.is_withdrawn(ids) => DataEvent::Withdrawn,
        Change::NoLongerMatched if !set.lists(package, ids) => DataEvent::Omitted,
        _ => DataEvent::Corrected,
    })
}

fn transitions(
    before: &Evidence,
    after: &Evidence,
    seen: &HashSet<String>,
    set: &AdvisorySet,
) -> Vec<Transition> {
    let found = diff(
        std::slice::from_ref(before),
        std::slice::from_ref(after),
        seen,
    );
    let changed = found.findings.into_iter();
    changed
        .filter(|changed| changed.change != Change::Persistent || !changed.causes.is_empty())
        .map(|changed| {
            let finding = changed.finding;
            let package = finding.component.as_ref().map(|component| {
                let name = component.as_str().trim_start_matches("pkg:npm/");
                SafeText::new(&name.replacen("%40", "@", 1))
            });
            Transition {
                data_event: data_event(
                    changed.change,
                    &changed.causes,
                    package.as_ref().map_or("", SafeText::as_str),
                    &finding.advisories,
                    set,
                ),
                finding_id: finding.id,
                finding_key: finding.key.value,
                title: finding.title,
                severity: finding.severity,
                rule: finding.rule_id,
                package,
                version: finding.installed_version,
                change: changed.change,
                causes: changed.causes,
            }
        })
        .collect()
}

fn changed_inputs(before: &SavedAssessment, after: &SavedAssessment) -> Vec<ChangedInput> {
    [
        (
            before.fingerprint != after.fingerprint,
            ChangedInput::Inventory,
        ),
        (
            before.snapshot.id != after.snapshot.id,
            ChangedInput::AdvisoryData,
        ),
        (before.matcher != after.matcher, ChangedInput::Matcher),
        (
            before.policy_version != after.policy_version,
            ChangedInput::Policy,
        ),
    ]
    .into_iter()
    .filter_map(|(applies, input)| applies.then_some(input))
    .collect()
}

fn compared(saved: &SavedAssessment, inventory: Arc<Inventory>) -> Compared {
    let open = saved
        .rows
        .iter()
        .filter(|row| row.state == State::Unresolved);
    Compared {
        unresolved: open
            .map(|row| (row.name.clone(), row.version.clone()))
            .collect(),
        inventory,
    }
}

impl Store {
    pub(super) fn inventory(
        &self,
        project: &ProjectId,
        fingerprint: &str,
    ) -> Result<Arc<Inventory>> {
        let key = format!("{} {fingerprint}", project.as_str());
        if let Some(known) = self.inventories.borrow().get(&key) {
            return Ok(known.clone());
        }
        let found: Vec<Inventory> = records(
            &self.connection,
            "SELECT record FROM inventories WHERE project_id = ?1 AND fingerprint = ?2",
            params![project.as_str(), fingerprint],
        )?;
        let found = found.into_iter().next().ok_or_else(|| damaged_record(()))?;
        let found = Arc::new(found);
        self.inventories.borrow_mut().insert(key, found.clone());
        Ok(found)
    }

    fn stored_assessment(
        &self,
        project: &ProjectId,
        id: &RunId,
    ) -> Result<Option<SavedAssessment>> {
        let found = records(
            &self.connection,
            "SELECT record FROM assessments WHERE project_id = ?1 AND run_id = ?2",
            params![project.as_str(), id.as_str()],
        )?;
        Ok(found.into_iter().next())
    }

    pub(super) fn add_compared(&self, evidence: Evidence) -> Result<Evidence> {
        let run = evidence.run();
        let Some(saved) = self.stored_assessment(&run.project_id, &run.id)? else {
            return Ok(evidence);
        };
        let inventory = self.inventory(&run.project_id, &saved.fingerprint)?;
        Ok(evidence.with_compared(compared(&saved, inventory)))
    }

    pub fn assessment(&self, project: &ProjectId, id: &RunId) -> Result<Option<SavedAssessment>> {
        let Some(mut saved) = self.stored_assessment(project, id)? else {
            return Ok(None);
        };
        saved.fill(&*self.inventory(project, &saved.fingerprint)?);
        Ok(Some(saved))
    }

    pub fn latest_assessment(
        &self,
        project: &ProjectId,
        scope: &str,
    ) -> Result<Option<SavedAssessment>> {
        let Some(mut saved) = latest(&self.connection, project, scope)? else {
            return Ok(None);
        };
        saved.fill(&*self.inventory(project, &saved.fingerprint)?);
        Ok(Some(saved))
    }

    pub fn assessed_scopes(&self, project: &ProjectId) -> Result<Vec<String>> {
        let mut statement = self
            .connection
            .prepare("SELECT DISTINCT scope FROM assessments WHERE project_id = ?1 ORDER BY scope")
            .map_err(storage_error)?;
        statement
            .query_map([project.as_str()], |row| row.get(0))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)
    }

    pub fn save_assessment(
        &mut self,
        project: &Project,
        new: &NewAssessment<'_>,
    ) -> Result<(SavedAssessment, bool)> {
        let bytes = self.advisory_content(&new.snapshot.id)?;
        let set = AdvisorySet::parse(&bytes, &Limits::DEFAULT)?;
        self.save_assessment_with(project, new, &set)
    }

    pub(super) fn save_assessment_with(
        &mut self,
        project: &Project,
        new: &NewAssessment<'_>,
        set: &AdvisorySet,
    ) -> Result<(SavedAssessment, bool)> {
        let scope = scope_name(new.scope)?;
        let policy_version = Policy::named("dependencies").map_or(0, |policy| policy.version);
        let fingerprint = new.inventory.fingerprint();
        let last = latest(&self.connection, &project.id, scope.as_str())?;
        let is_same = |last: &&SavedAssessment| {
            last.fingerprint == fingerprint
                && last.snapshot.id == new.snapshot.id
                && last.matcher == MATCHER
                && last.policy_version == policy_version
                && last.revision == new.revision
        };
        if let Some(known) = last.as_ref().filter(is_same) {
            let mut known = known.clone();
            known.fill(new.inventory);
            return Ok((known, false));
        }
        if last.as_ref().is_some_and(|last| {
            last.snapshot.source == new.snapshot.source
                && new.snapshot.is_older_than(&last.snapshot)
        }) {
            return Err(Error::Conflict(
                "this scope was already assessed with newer advisory data from the same source, so the older snapshot was not used",
            ));
        }
        let key = digest_text([
            FORMAT,
            project.id.as_str(),
            scope.as_str(),
            &fingerprint,
            &new.snapshot.id,
            MATCHER,
            &policy_version.to_string(),
            new.revision.as_ref().map_or("none", Revision::id),
            last.as_ref().map_or("first", |last| last.id.as_str()),
        ]);
        let id = RunId::parse(&format!("run-{}", &digest_text([&key, "0"])[..16]))?;
        let previous = last
            .as_ref()
            .map(|last| self.load_run(&project.id, &last.id))
            .transpose()?;
        let subject = Subject {
            id: id.clone(),
            project_id: project.id.clone(),
            scope: scope.clone(),
            revision: new.revision.clone(),
            inventory: new.inventory,
            snapshot: new.snapshot,
            now: new.now,
        };
        let found = set.assess(new.inventory);
        let made = evidence(&subject, &found, previous.as_ref())?;
        let mut saved = SavedAssessment {
            id: id.clone(),
            project_id: project.id.clone(),
            scope: scope.clone(),
            revision: new.revision.clone(),
            assessed_at: new.now,
            is_reassessment: new.is_reassessment,
            matcher: MATCHER.into(),
            policy_version,
            snapshot: new.snapshot.clone(),
            inventory: new.inventory.summary.clone(),
            fingerprint: fingerprint.clone(),
            counts: OutcomeCounts::of(&found),
            excluded: found.excluded,
            previous: last.as_ref().map(|last| last.id.clone()),
            changed_inputs: Vec::new(),
            transitions: Vec::new(),
            rows: found
                .rows
                .into_iter()
                .filter(|row| row.state != State::NotAffected)
                .map(Into::into)
                .collect(),
        };
        if let (Some(last), Some(previous)) = (&last, &previous) {
            let seen = self.keys_of_slot(&project.id, scope.as_str())?;
            let made = made
                .clone()
                .with_compared(compared(&saved, Arc::new(new.inventory.clone())));
            saved.changed_inputs = changed_inputs(last, &saved);
            saved.transitions = transitions(previous, &made, &seen, set);
        }
        self.write(|transaction| {
            save_project(transaction, project)?;
            let newest = latest(transaction, &project.id, scope.as_str())?;
            if newest.map(|newest| newest.id) != saved.previous {
                return Err(Error::Conflict(
                    "another assessment of this scope was saved at the same time. Try again",
                ));
            }
            transaction
                .execute(
                    "INSERT INTO inventories (project_id, fingerprint, record) VALUES (?1, ?2, ?3)
                     ON CONFLICT DO NOTHING",
                    params![project.id.as_str(), fingerprint, to_json(new.inventory)?],
                )
                .map_err(storage_error)?;
            transaction
                .execute(
                    "INSERT INTO imports (project_id, key, format, imported_ms) VALUES (?1, ?2, ?3, ?4)",
                    params![project.id.as_str(), key, FORMAT, new.now.as_millisecond()],
                )
                .map_err(storage_error)?;
            let seq = transaction.last_insert_rowid();
            if new.is_reassessment {
                mark_noted(transaction, seq, false)?;
            }
            save_run(transaction, seq, 0, &made)?;
            transaction
                .execute(
                    "INSERT INTO assessments (run_id, project_id, scope, fingerprint, snapshot_id, reassessed, record)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        id.as_str(),
                        project.id.as_str(),
                        scope.as_str(),
                        fingerprint,
                        new.snapshot.id,
                        new.is_reassessment,
                        to_json(&saved)?
                    ],
                )
                .map_err(storage_error)?;
            Ok(())
        })?;
        saved.fill(new.inventory);
        Ok((saved, true))
    }

    fn keys_of_slot(&self, project: &ProjectId, scope: &str) -> Result<HashSet<String>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT DISTINCT f.key FROM runs r JOIN findings f ON f.run_id = r.id
                 WHERE r.project_id = ?1 AND r.tool = ?2 AND r.scope = ?3",
            )
            .map_err(storage_error)?;
        statement
            .query_map(params![project.as_str(), PRODUCER, scope], |row| row.get(0))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        identity::sha256_hex, input::ReportBytes, model::Severity, review::Reason,
        saved::SavedAssessment, yarn_lock::YarnLock,
    };

    fn at(text: &str) -> Timestamp {
        format!("2026-06-{text}:00Z").parse().unwrap()
    }

    fn bytes(text: &str) -> ReportBytes {
        ReportBytes::stored(text.as_bytes().to_vec())
    }

    fn inventory(items: &[(&str, Option<&str>)]) -> Inventory {
        let mut lock = String::from("# yarn lockfile v1\n\n");
        let mut wanted = serde_json::Map::new();
        for (index, (name, version)) in items.iter().enumerate() {
            let range = format!("^{index}.0.0");
            lock.push_str(&format!("{name}@{range}:\n"));
            if let Some(version) = version {
                lock.push_str(&format!("  version \"{version}\"\n"));
            }
            lock.push_str(&format!(
                "  resolved \"https://registry.yarnpkg.com/{name}/-/{name}-{index}.tgz\"\n\n"
            ));
            let name = match index {
                0 => (*name).to_owned(),
                _ => format!("{name}-{index}"),
            };
            wanted.insert(name, json!(range));
        }
        let manifest = json!({"name": "app", "dependencies": wanted});
        YarnLock::inventory_with_gaps(
            &bytes(&lock),
            &bytes(&manifest.to_string()),
            &Limits::DEFAULT,
        )
        .unwrap()
    }

    fn advisory(id: &str, aliases: &[&str], fixed: &str) -> Value {
        json!({"id": id, "aliases": aliases, "summary": "Bad input",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "left"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]})
    }

    struct Desk {
        _dirs: [tempfile::TempDir; 2],
        project: Project,
        store: Store,
    }

    fn desk() -> Desk {
        let dirs = [(); 2].map(|()| tempfile::tempdir().unwrap());
        Desk {
            project: Store::describe_project(dirs[0].path()).unwrap(),
            store: Store::open(dirs[1].path()).unwrap(),
            _dirs: dirs,
        }
    }

    impl Desk {
        fn snapshot(&mut self, content: &Value, time: Timestamp) -> AdvisorySnapshot {
            let content = content.to_string();
            let info = json!({"schema_version": 1, "source": "local", "format": "osv-json",
                "ecosystem": "npm", "sha256": sha256_hex(content.as_bytes()), "complete": true,
                "published_at": time});
            let found = self.store.accept_advisories(
                Ok(bytes(&info.to_string())),
                Ok(bytes(&content)),
                time,
            );
            found.unwrap().0
        }

        fn assess(
            &mut self,
            inventory: &Inventory,
            snapshot: &AdvisorySnapshot,
            now: Timestamp,
        ) -> Result<(SavedAssessment, bool)> {
            self.store.save_assessment(
                &self.project,
                &NewAssessment {
                    scope: "web",
                    revision: None,
                    inventory,
                    snapshot,
                    is_reassessment: false,
                    now,
                },
            )
        }

        fn rows(&self, table: &str) -> i64 {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            self.store
                .connection
                .query_row(&sql, [], |row| row.get(0))
                .unwrap()
        }
    }

    #[test]
    fn each_component_keeps_its_outcome_and_both_equal_ids() {
        let mut desk = desk();
        let set = json!([
            advisory("GHSA-aaaa-aaaa-aaaa", &["CVE-2026-1"], "2.0.0"),
            advisory("CVE-2026-1", &["GHSA-aaaa-aaaa-aaaa"], "2.0.0"),
        ]);
        let snapshot = desk.snapshot(&set, at("01T00:00"));
        let inventory = inventory(&[
            ("left", Some("1.0.0")),
            ("left", Some("2.0.0")),
            ("right", None),
        ]);
        let (saved, is_new) = desk.assess(&inventory, &snapshot, at("01T01:00")).unwrap();
        assert!(is_new);
        let counts = OutcomeCounts {
            components: 3,
            assessed: 2,
            affected: 1,
            not_affected: 1,
            unresolved: 1,
        };
        assert_eq!(saved.counts, counts);
        let states: Vec<_> = saved.rows.iter().map(|row| row.state).collect();
        assert_eq!(states.len(), 3);
        let affected = saved
            .rows
            .iter()
            .find(|row| row.state == State::Affected)
            .unwrap();
        assert_eq!(affected.version.as_deref(), Some("1.0.0"));
        assert_eq!(affected.issues.len(), 1);
        let ids: Vec<_> = affected.issues[0].ids.iter().map(String::as_str).collect();
        assert_eq!(ids, ["CVE-2026-1", "GHSA-aaaa-aaaa-aaaa"]);
        let loaded = desk.store.assessment(&desk.project.id, &saved.id).unwrap();
        assert_eq!(loaded.as_ref(), Some(&saved));
        let text = serde_json::to_string(&saved).unwrap();
        assert_eq!(
            serde_json::from_str::<SavedAssessment>(&text).unwrap(),
            saved
        );
        let run = desk.store.load_run(&desk.project.id, &saved.id).unwrap();
        assert_eq!(run.findings().len(), 1);
        assert_eq!(run.findings()[0].severity, Severity::High);
        assert_eq!(run.findings()[0].advisories.len(), 2);
        assert_eq!(run.compared().unwrap().unresolved.len(), 1);
        assert_eq!(run.run().status, crate::model::RunStatus::Partial);
    }

    #[test]
    fn advisory_changes_are_never_reported_as_a_source_fix() {
        let mut desk = desk();
        let inventory = inventory(&[("left", Some("1.5.0"))]);
        let id = "GHSA-aaaa-aaaa-aaaa";
        let mut withdrawn = advisory(id, &[], "2.0.0");
        withdrawn["withdrawn"] = json!("2026-06-04T00:00:00Z");
        let steps = [
            (json!([]), None),
            (json!([advisory(id, &[], "2.0.0")]), Some(DataEvent::Added)),
            (
                json!([advisory(id, &[], "1.2.0")]),
                Some(DataEvent::Corrected),
            ),
            (json!([advisory(id, &[], "2.0.1")]), Some(DataEvent::Added)),
            (json!([withdrawn]), Some(DataEvent::Withdrawn)),
        ];
        for (day, (set, event)) in (1..).zip(steps) {
            let snapshot = desk.snapshot(&set, at(&format!("0{day}T00:00")));
            let now = at(&format!("0{day}T01:00"));
            let saved = desk.assess(&inventory, &snapshot, now);
            let (saved, is_new) = saved.unwrap();
            assert!(is_new, "{day}");
            let events: Vec<_> = saved.transitions.iter().map(|t| t.data_event).collect();
            assert_eq!(
                events,
                event.map(Some).into_iter().collect::<Vec<_>>(),
                "{day}"
            );
            for transition in &saved.transitions {
                assert_eq!(transition.causes, [Cause::AdvisoryData], "{day}");
                assert_ne!(transition.change, Change::AbsentFromComparable, "{day}");
            }
        }
        let history = desk.store.history(&desk.project.id).unwrap();
        assert_eq!(history.len(), 5);
    }

    #[test]
    fn data_that_leaves_an_advisory_out_does_not_confirm_a_fix() {
        let mut desk = desk();
        let id = "GHSA-aaaa-aaaa-aaaa";
        let set = json!([advisory(id, &[], "2.0.0")]);
        let first = desk.snapshot(&set, at("01T00:00"));
        let old = inventory(&[("left", Some("1.5.0"))]);
        let (before, _) = desk.assess(&old, &first, at("01T01:00")).unwrap();
        let finding = desk
            .store
            .load_run(&desk.project.id, &before.id)
            .unwrap()
            .findings()[0]
            .clone();
        let empty = desk.snapshot(&json!([]), at("02T00:00"));
        let (after, _) = desk.assess(&old, &empty, at("02T01:00")).unwrap();
        assert_eq!(after.transitions[0].data_event, Some(DataEvent::Omitted));
        assert_eq!(after.transitions[0].change, Change::NoLongerMatched);
        let run = desk.store.load_run(&desk.project.id, &after.id).unwrap();
        let earlier = desk.store.load_run(&desk.project.id, &before.id).unwrap();
        let found = diff(&[earlier], &[run], &HashSet::new());
        assert_eq!(found.findings[0].reason, Some(Reason::AdvisoryDataChanged));
        assert_eq!(found.findings[0].finding.key, finding.key);
    }

    #[test]
    fn an_upgrade_is_attributed_to_the_inventory() {
        let mut desk = desk();
        let set = json!([advisory("GHSA-aaaa-aaaa-aaaa", &[], "2.0.0")]);
        let snapshot = desk.snapshot(&set, at("01T00:00"));
        desk.assess(
            &inventory(&[("left", Some("1.5.0"))]),
            &snapshot,
            at("01T01:00"),
        )
        .unwrap();
        let fixed = inventory(&[("left", Some("2.0.0"))]);
        let (after, _) = desk.assess(&fixed, &snapshot, at("01T02:00")).unwrap();
        assert_eq!(after.changed_inputs, [ChangedInput::Inventory]);
        assert_eq!(after.transitions[0].change, Change::AbsentFromComparable);
        assert_eq!(after.transitions[0].causes, [Cause::Inventory]);
    }

    #[test]
    fn repeats_return_the_same_record_and_older_data_is_refused() {
        let mut desk = desk();
        let (one, two) = (
            inventory(&[("left", Some("1.5.0"))]),
            inventory(&[("left", Some("2.0.0"))]),
        );
        let a = desk.snapshot(&json!([]), at("01T00:00"));
        let set = json!([advisory("GHSA-aaaa-aaaa-aaaa", &[], "2.0.0")]);
        let b = desk.snapshot(&set, at("02T00:00"));
        let (first, _) = desk.assess(&one, &b, at("02T01:00")).unwrap();
        let (again, is_new) = desk.assess(&one, &b, at("02T02:00")).unwrap();
        assert!(!is_new);
        assert_eq!(again, first);
        assert!(matches!(
            desk.assess(&one, &a, at("02T03:00")),
            Err(Error::Conflict(_))
        ));
        desk.assess(&two, &b, at("02T04:00")).unwrap();
        let (back, is_new) = desk.assess(&one, &b, at("02T05:00")).unwrap();
        assert!(is_new);
        let latest = desk
            .store
            .latest_assessment(&desk.project.id, "web")
            .unwrap();
        assert_eq!(latest.map(|latest| latest.id), Some(back.id));
        assert_eq!(desk.rows("inventories"), 2);
    }

    #[test]
    fn a_failed_write_leaves_nothing_behind() {
        let mut desk = desk();
        let snapshot = desk.snapshot(&json!([]), at("01T00:00"));
        desk.store
            .connection
            .execute_batch(
                "CREATE TRIGGER stop BEFORE INSERT ON assessments BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        let inventory = inventory(&[("left", Some("1.5.0"))]);
        assert!(desk.assess(&inventory, &snapshot, at("01T01:00")).is_err());
        for table in ["projects", "imports", "runs", "inventories", "assessments"] {
            assert_eq!(desk.rows(table), 0, "{table}");
        }
    }

    #[test]
    fn deleting_the_history_removes_its_inventories() {
        let mut desk = desk();
        let snapshot = desk.snapshot(&json!([]), at("01T00:00"));
        let inventory = inventory(&[("left", Some("1.5.0"))]);
        desk.assess(&inventory, &snapshot, at("01T01:00")).unwrap();
        let project = desk.project.id.clone();
        desk.store.delete_history(&project, None).unwrap();
        assert_eq!(desk.rows("assessments") + desk.rows("inventories"), 0);
        assert!(desk.store.assessed_scopes(&project).unwrap().is_empty());
    }
}
