use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use jiff::Timestamp;
use rusqlite::{Connection, params};

use crate::{
    Error, Result,
    detect::{AdvisorySet, MATCHER, State},
    evidence::{Compared, Evidence},
    feed::AdvisorySnapshot,
    identity::digest_text,
    input::Limits,
    inventory::{Inventory, PackageSource},
    model::{Finding, Project, ProjectId, Revision, RunId, scope_name},
    policy::Policy,
    review::{Cause, Change, ChangedFinding, diff},
    saved::{
        ChangedInput, DataEvent, Outcome, OutcomeCounts, PRODUCER, SavedAssessment, Subject,
        Transition, evidence,
    },
    store::{
        Store, damaged_record, feed::current, mark_noted, monitor::SourceKind, review::records,
        save_project, save_run, storage_error, to_json,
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

fn check_in_use(connection: &Connection, snapshot: &AdvisorySnapshot) -> Result<()> {
    let in_use = current(connection, snapshot.source.as_str())?;
    if in_use.is_none_or(|in_use| in_use.id == snapshot.id) {
        return Ok(());
    }
    Err(Error::Conflict(
        "another advisory file from this source is in use, so this one was not compared. Use a newer file, or another source name for a separate comparison",
    ))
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

fn place_of(finding: &Finding) -> [Option<&str>; 2] {
    [&finding.component, &finding.installed_version].map(|text| Some(text.as_ref()?.as_str()))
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
    let mut listed: HashMap<_, HashSet<&str>> = HashMap::new();
    for finding in after.findings() {
        let ids = finding.advisories.iter().map(SafeText::as_str);
        listed.entry(place_of(finding)).or_default().extend(ids);
    }
    let is_joined = |changed: &ChangedFinding| {
        let finding = &changed.finding;
        let listed = listed.get(&place_of(finding));
        changed.change == Change::NoLongerMatched
            && listed.is_some_and(|listed| {
                let mut ids = finding.advisories.iter();
                ids.any(|id| listed.contains(id.as_str()))
            })
    };
    let changed = found.findings.into_iter();
    changed
        .filter(|changed| changed.change != Change::Persistent || !changed.causes.is_empty())
        .filter(|changed| !is_joined(changed))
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
    let files = |saved: &SavedAssessment| {
        let inventory = &saved.inventory;
        [&inventory.lockfile_sha256, &inventory.manifest_sha256].map(String::clone)
    };
    [
        (files(before) != files(after), ChangedInput::Inventory),
        (
            before.inventory.parser != after.inventory.parser,
            ChangedInput::Parser,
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
    let is_registry = |source| source == Some(PackageSource::Registry);
    let open = || saved.rows.iter().filter(|row| row.has_gap());
    let open_copies: HashSet<_> = open()
        .filter(|row| is_registry(row.source))
        .map(|row| (&row.name, &row.version))
        .collect();
    let checked: HashSet<_> = inventory
        .components
        .iter()
        .filter(|item| is_registry(item.source) && item.version.is_some())
        .map(|item| (&item.name, &item.version))
        .filter(|item| !open_copies.contains(item))
        .collect();
    let has_checked_copy = |row: &Outcome| {
        row.source
            .is_some_and(|source| source != PackageSource::Registry)
            && checked.contains(&(&row.name, &row.version))
    };
    let unresolved = open()
        .filter(|row| !has_checked_copy(row))
        .map(|row| (row.name.clone(), row.version.clone()))
        .collect();
    Compared {
        unresolved,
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

    pub(super) fn stored_assessment(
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

    pub(super) fn last_assessment(
        &self,
        project: &ProjectId,
        scope: &str,
    ) -> Result<Option<SavedAssessment>> {
        latest(&self.connection, project, scope)
    }

    pub fn latest_assessment(
        &self,
        project: &ProjectId,
        scope: &str,
    ) -> Result<Option<SavedAssessment>> {
        let Some(mut saved) = self.last_assessment(project, scope)? else {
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
        let set = AdvisorySet::parse(&bytes, &Limits::DEFAULT, new.snapshot.acquired_at)?;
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
        check_in_use(&self.connection, new.snapshot)?;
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
        let found = set.assess(new.inventory)?;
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
        let mut changes = saved.transitions.iter();
        let has_news = new.is_reassessment
            || changes.any(|change| change.causes.contains(&Cause::AdvisoryData))
                && self.is_watched(&project.id, new.snapshot)?;
        self.write(|transaction| {
            save_project(transaction, project)?;
            check_in_use(transaction, new.snapshot)?;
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
            if has_news {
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

    fn is_watched(&self, project: &ProjectId, snapshot: &AdvisorySnapshot) -> Result<bool> {
        let sources = self.sources()?;
        Ok(sources.iter().any(|watched| {
            let name = snapshot.source.as_str();
            watched.project_id == *project
                && matches!(&watched.source, SourceKind::Assessments { source } if source == name)
        }))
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
        feed::AttemptOutcome, identity::sha256_hex, input::ReportBytes, model::Severity,
        review::Reason, saved::SavedAssessment, yarn_lock::YarnLock,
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
            self.offer(content, Some(time), time).0
        }

        fn offer(
            &mut self,
            content: &Value,
            published: Option<Timestamp>,
            time: Timestamp,
        ) -> (AdvisorySnapshot, AttemptOutcome) {
            let content = content.to_string();
            let info = json!({"schema_version": 1, "source": "local", "format": "osv-json",
                "ecosystem": "npm", "sha256": sha256_hex(content.as_bytes()), "complete": true,
                "published_at": published});
            let found = self.store.accept_advisories(
                Ok(bytes(&info.to_string())),
                Ok(bytes(&content)),
                time,
            );
            found.unwrap()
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
            incomplete: 1,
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
    fn data_of_unknown_age_does_not_let_older_data_back_in() {
        let mut desk = desk();
        let left = inventory(&[("left", Some("1.5.0"))]);
        let set = json!([advisory("GHSA-aaaa-aaaa-aaaa", &[], "2.0.0")]);
        desk.snapshot(&set, at("02T00:00"));
        let (unknown, outcome) = desk.offer(&json!([]), None, at("02T01:00"));
        assert_eq!(outcome, AttemptOutcome::Accepted);
        let old = json!([advisory("GHSA-aaaa-aaaa-bbbb", &[], "1.0.0")]);
        let (old, outcome) = desk.offer(&old, Some(at("01T20:00")), at("02T02:00"));
        assert_eq!(outcome, AttemptOutcome::Older);
        let current = desk.store.current_advisories("local").unwrap();
        assert_eq!(current.map(|current| current.id), Some(unknown.id.clone()));
        assert!(matches!(
            desk.assess(&left, &old, at("02T03:00")),
            Err(Error::Conflict(_))
        ));
        desk.assess(&left, &unknown, at("02T03:00")).unwrap();
    }

    #[test]
    fn a_new_package_is_not_blamed_on_unrelated_data() {
        let mut desk = desk();
        let bad = advisory("GHSA-aaaa-aaaa-aaaa", &[], "2.0.0");
        let first = desk.snapshot(&json!([bad]), at("01T00:00"));
        let old = inventory(&[("left", Some("2.0.0"))]);
        desk.assess(&old, &first, at("01T01:00")).unwrap();
        let mut other = advisory("GHSA-aaaa-aaaa-bbbb", &[], "2.0.0");
        other["affected"][0]["package"]["name"] = json!("other");
        let second = desk.snapshot(&json!([bad, other]), at("02T00:00"));
        let new = inventory(&[("left", Some("1.5.0"))]);
        let (saved, _) = desk.assess(&new, &second, at("02T01:00")).unwrap();
        assert_eq!(saved.transitions.len(), 1);
        assert_eq!(saved.transitions[0].change, Change::New);
        assert_eq!(saved.transitions[0].causes, [Cause::Inventory]);
        assert_eq!(saved.transitions[0].data_event, None);
    }

    #[test]
    fn a_range_that_moves_to_another_installed_version_is_two_data_changes() {
        let mut desk = desk();
        let id = "GHSA-aaaa-aaaa-aaaa";
        let first = desk.snapshot(&json!([advisory(id, &[], "1.4.1")]), at("01T00:00"));
        let both = inventory(&[("left", Some("1.4.0")), ("left", Some("1.5.0"))]);
        desk.assess(&both, &first, at("01T01:00")).unwrap();
        let mut moved = advisory(id, &[], "2.0.0");
        moved["affected"][0]["ranges"][0]["events"][0] = json!({"introduced": "1.4.1"});
        let second = desk.snapshot(&json!([moved]), at("02T00:00"));
        let (saved, _) = desk.assess(&both, &second, at("02T01:00")).unwrap();
        let mut found: Vec<_> = saved
            .transitions
            .iter()
            .map(|t| {
                let version = t.version.as_ref().unwrap().to_string();
                (version, t.change, t.causes.clone())
            })
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        let data = vec![Cause::AdvisoryData];
        assert_eq!(
            found,
            [
                ("1.4.0".into(), Change::NoLongerMatched, data.clone()),
                ("1.5.0".into(), Change::New, data)
            ]
        );
    }

    #[test]
    fn advisories_that_become_aliases_are_not_reported_as_gone() {
        let mut desk = desk();
        let (a, b) = ("GHSA-aaaa-aaaa-aaaa", "GHSA-aaaa-aaaa-bbbb");
        let apart = json!([advisory(a, &[], "2.0.0"), advisory(b, &[], "2.0.0")]);
        let first = desk.snapshot(&apart, at("01T00:00"));
        let left = inventory(&[("left", Some("1.5.0"))]);
        desk.assess(&left, &first, at("01T01:00")).unwrap();
        let joined = json!([advisory(a, &[b], "2.0.0"), advisory(b, &[a], "2.0.0")]);
        let second = desk.snapshot(&joined, at("02T00:00"));
        let (saved, _) = desk.assess(&left, &second, at("02T01:00")).unwrap();
        assert_eq!(saved.counts.affected, 1);
        assert_eq!(saved.transitions, []);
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

    #[test]
    fn an_assessment_of_an_earlier_matcher_is_not_current_evidence() {
        let mut desk = desk();
        let snapshot = desk.snapshot(&json!([]), at("01T10:00"));
        let left = inventory(&[("left", Some("1.0.0"))]);
        let (saved, _) = desk.assess(&left, &snapshot, at("01T11:00")).unwrap();
        let policy = Policy::named("dependencies").unwrap();
        let limits = |desk: &Desk| {
            let run = desk.store.load_run(&desk.project.id, &saved.id).unwrap();
            crate::saved::limits_of(&run, at("01T12:00"), &policy)
        };
        assert_eq!(limits(&desk), []);
        let sql = "UPDATE runs SET record = replace(record, ?1, 'yarn_classic/osv/2')";
        assert_eq!(desk.store.connection.execute(sql, [MATCHER]).unwrap(), 1);
        assert_eq!(limits(&desk), [Reason::CoverageIncomplete]);
        let (again, is_new) = desk.assess(&left, &snapshot, at("01T12:00")).unwrap();
        assert_eq!((again.matcher.as_str(), is_new), (MATCHER, false));
    }
}
