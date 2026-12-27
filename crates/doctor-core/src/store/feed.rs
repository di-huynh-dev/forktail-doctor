use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;

use crate::{
    Error, Result,
    data_info::DataAge,
    feed::{AdvisorySnapshot, Attempt, AttemptOutcome, read_info},
    input::ReportBytes,
    store::{Store, damaged_record, review::records, storage_error, stored_name, to_json},
    text::SafeText,
};

const KEPT_FILES: i64 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeedStatus {
    pub source: SafeText,
    pub current: Option<AdvisorySnapshot>,
    pub age: Option<DataAge>,
    pub last_refresh_at: Option<Timestamp>,
    pub last_failure: Option<Attempt>,
}

fn save_attempt(transaction: &Transaction<'_>, attempt: &Attempt) -> Result<()> {
    transaction
        .execute(
            "INSERT INTO advisory_attempts (source, attempted_ms, outcome, record) VALUES (?1, ?2, ?3, ?4)",
            params![
                attempt.source.as_ref().map(SafeText::as_str),
                attempt.attempted_at.as_millisecond(),
                stored_name(&attempt.outcome)?,
                to_json(attempt)?
            ],
        )
        .map_err(storage_error)?;
    Ok(())
}

pub(super) fn current(connection: &Connection, source: &str) -> Result<Option<AdvisorySnapshot>> {
    let found = records(
        connection,
        "SELECT s.record FROM current_advisories c JOIN advisory_snapshots s ON s.id = c.snapshot_id
         WHERE c.source = ?1",
        [source],
    )?;
    Ok(found.into_iter().next())
}

fn accept(
    transaction: &Transaction<'_>,
    offered: &AdvisorySnapshot,
    content: &ReportBytes,
) -> Result<(AdvisorySnapshot, AttemptOutcome)> {
    let source = offered.source.as_str();
    let known: Vec<AdvisorySnapshot> = records(
        transaction,
        "SELECT record FROM advisory_snapshots WHERE id = ?1",
        [&offered.id],
    )?;
    let known = known.into_iter().next();
    if let Some(known) = known {
        if current(transaction, source)?.is_some_and(|current| current.id == known.id) {
            transaction
                .execute(
                    "UPDATE advisory_snapshots SET content = ?2 WHERE id = ?1",
                    params![known.id, content.as_slice()],
                )
                .map_err(storage_error)?;
        }
        return Ok((known, AttemptOutcome::Known));
    }
    let of_source: Vec<AdvisorySnapshot> = records(
        transaction,
        "SELECT record FROM advisory_snapshots WHERE source = ?1",
        [source],
    )?;
    transaction
        .execute(
            "INSERT INTO advisory_snapshots (id, source, record, content) VALUES (?1, ?2, ?3, ?4)",
            params![offered.id, source, to_json(offered)?, content.as_slice()],
        )
        .map_err(storage_error)?;
    if of_source.iter().any(|known| offered.is_older_than(known)) {
        return Ok((offered.clone(), AttemptOutcome::Older));
    }
    transaction
        .execute(
            "INSERT INTO current_advisories (source, snapshot_id) VALUES (?1, ?2)
             ON CONFLICT (source) DO UPDATE SET snapshot_id = excluded.snapshot_id",
            params![source, offered.id],
        )
        .map_err(storage_error)?;
    transaction
        .execute(
            "UPDATE advisory_snapshots SET content = NULL WHERE source = ?1
                AND id NOT IN (SELECT snapshot_id FROM current_advisories)
                AND seq NOT IN (SELECT seq FROM advisory_snapshots WHERE source = ?1 ORDER BY seq DESC LIMIT ?2)",
            params![source, KEPT_FILES],
        )
        .map_err(storage_error)?;
    Ok((offered.clone(), AttemptOutcome::Accepted))
}

impl Store {
    pub fn accept_advisories(
        &mut self,
        info: Result<ReportBytes>,
        content: Result<ReportBytes>,
        now: Timestamp,
    ) -> Result<(AdvisorySnapshot, AttemptOutcome)> {
        let info = info.and_then(|bytes| read_info(&bytes));
        let source = info.as_ref().ok().map(|info| info.source.clone());
        let checked = info.and_then(|info| {
            let content = content?;
            Ok((AdvisorySnapshot::check(info, &content, now)?, content))
        });
        let attempt = |outcome, snapshot_id, reason| Attempt {
            source: source.clone(),
            attempted_at: now,
            outcome,
            snapshot_id,
            reason,
        };
        match checked {
            Ok((offered, content)) => self.write(|transaction| {
                let (snapshot, outcome) = accept(transaction, &offered, &content)?;
                save_attempt(
                    transaction,
                    &attempt(outcome, Some(snapshot.id.clone()), None),
                )?;
                Ok((snapshot, outcome))
            }),
            Err(error) => {
                let failed = attempt(AttemptOutcome::Rejected, None, Some(error.to_string()));
                self.write(|transaction| save_attempt(transaction, &failed))?;
                Err(error)
            }
        }
    }

    pub fn current_advisories(&self, source: &str) -> Result<Option<AdvisorySnapshot>> {
        current(&self.connection, source)
    }

    pub fn advisory_snapshot(&self, id: &str) -> Result<Option<AdvisorySnapshot>> {
        let found = records(
            &self.connection,
            "SELECT record FROM advisory_snapshots WHERE id = ?1",
            [id],
        )?;
        Ok(found.into_iter().next())
    }

    pub fn advisory_content(&self, id: &str) -> Result<ReportBytes> {
        let content: Option<Option<Vec<u8>>> = self
            .connection
            .query_row(
                "SELECT content FROM advisory_snapshots WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_error)?;
        content.flatten().map(ReportBytes::stored).ok_or(Error::NotFound(
            "the file of this advisory snapshot is no longer stored. Add a newer one with advisories add",
        ))
    }

    pub fn advisory_attempts(&self, limit: u32) -> Result<Vec<Attempt>> {
        records(
            &self.connection,
            "SELECT record FROM advisory_attempts ORDER BY seq DESC LIMIT ?1",
            [limit],
        )
    }

    pub fn feeds(&self, now: Timestamp, max_age: SignedDuration) -> Result<Vec<FeedStatus>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT DISTINCT source FROM advisory_attempts WHERE source IS NOT NULL ORDER BY source",
            )
            .map_err(storage_error)?;
        let sources: Vec<String> = statement
            .query_map([], |row| row.get(0))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage_error)?;
        sources
            .into_iter()
            .map(|source| self.feed(&source, now, max_age))
            .collect()
    }

    pub fn feed(
        &self,
        source: &str,
        now: Timestamp,
        max_age: SignedDuration,
    ) -> Result<FeedStatus> {
        let last = |sql: &str| -> Result<Option<Attempt>> {
            Ok(records(&self.connection, sql, [source])?.into_iter().next())
        };
        let current = self.current_advisories(source)?;
        Ok(FeedStatus {
            source: SafeText::exact(source).ok_or_else(|| damaged_record(()))?,
            age: current
                .as_ref()
                .map(|snapshot| snapshot.data().age(now, Some(now), max_age)),
            current,
            last_refresh_at: last(
                "SELECT record FROM advisory_attempts WHERE source = ?1 AND outcome <> 'rejected'
                 ORDER BY seq DESC LIMIT 1",
            )?
            .map(|attempt| attempt.attempted_at),
            last_failure: last(
                "SELECT record FROM advisory_attempts WHERE source = ?1 AND outcome = 'rejected'
                 ORDER BY seq DESC LIMIT 1",
            )?,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{assessment::Freshness, identity::sha256_hex};

    fn at(text: &str) -> Timestamp {
        format!("2026-06-{text}:00Z").parse().unwrap()
    }

    fn advisory(id: &str) -> Value {
        json!([{"id": id, "affected": [{"package": {"ecosystem": "npm", "name": "left"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}])
    }

    fn info(content: &Value, published: Option<Timestamp>) -> Value {
        json!({"schema_version": 1, "source": "local", "format": "osv-json", "ecosystem": "npm",
            "sha256": sha256_hex(content.to_string().as_bytes()), "complete": true, "published_at": published})
    }

    fn offer(
        store: &mut Store,
        info: &Value,
        content: &Value,
        now: Timestamp,
    ) -> Result<(AdvisorySnapshot, AttemptOutcome)> {
        let bytes = |value: &Value| Ok(ReportBytes::stored(value.to_string().into_bytes()));
        store.accept_advisories(bytes(info), bytes(content), now)
    }

    const DAY: SignedDuration = SignedDuration::from_hours(24);

    #[test]
    fn a_rejected_file_never_replaces_the_last_usable_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let (a, c) = (advisory("A"), advisory("C"));
        let first = offer(
            &mut store,
            &info(&a, Some(at("01T08:00"))),
            &a,
            at("01T09:00"),
        )
        .unwrap();
        assert_eq!(first.1, AttemptOutcome::Accepted);
        let broken = json!({"not": "a list"});
        for (info, content) in [
            (info(&broken, None), &broken),
            (info(&a, None), &c),
            (info(&c, Some(at("09T00:00"))), &c),
            (json!({"schema_version": 1}), &c),
        ] {
            assert!(offer(&mut store, &info, content, at("02T09:00")).is_err());
        }
        let feed = store.feed("local", at("02T10:00"), DAY).unwrap();
        assert_eq!(feed.current.as_ref(), Some(&first.0));
        assert_eq!(feed.last_refresh_at, Some(at("01T09:00")));
        assert_eq!(feed.last_failure.unwrap().attempted_at, at("02T09:00"));
        let age = feed.age.unwrap();
        assert_eq!((age.freshness, age.age_hours), (Freshness::Stale, Some(26)));
        let c_info = info(&c, Some(at("02T08:00")));
        let next = offer(&mut store, &c_info, &c, at("02T11:00")).unwrap();
        let again = offer(&mut store, &c_info, &c, at("03T11:00")).unwrap();
        assert_eq!(again, (next.0.clone(), AttemptOutcome::Known));
        assert_eq!(again.0.acquired_at, at("02T11:00"));
        let feed = store.feed("local", at("03T12:00"), DAY).unwrap();
        assert_eq!(feed.current, Some(next.0));
        assert!(feed.last_failure.is_some());
        let stored: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM advisory_snapshots", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored, 2);
        assert_eq!(store.advisory_attempts(20).unwrap().len(), 7);
    }

    #[test]
    fn known_data_keeps_its_first_times_and_unknown_times_stay_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let a = advisory("A");
        let (first, _) = offer(&mut store, &info(&a, None), &a, at("01T09:00")).unwrap();
        assert_eq!(first.published_at, None);
        let later = info(&a, Some(at("05T00:00")));
        let (again, outcome) = offer(&mut store, &later, &a, at("05T09:00")).unwrap();
        assert_eq!((&again, outcome), (&first, AttemptOutcome::Known));
        let age = store.feed("local", at("05T10:00"), DAY).unwrap().age;
        let age = age.unwrap();
        assert_eq!((age.freshness, age.age_hours), (Freshness::Unknown, None));
        assert_eq!(age.reason, "The publication time is unknown");
    }

    #[test]
    fn an_older_publication_is_kept_without_becoming_current() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let (a, b) = (advisory("A"), advisory("B"));
        let new = info(&b, Some(at("03T00:00")));
        let (current, _) = offer(&mut store, &new, &b, at("03T01:00")).unwrap();
        let old = info(&a, Some(at("01T00:00")));
        let (older, outcome) = offer(&mut store, &old, &a, at("03T02:00")).unwrap();
        assert_eq!(outcome, AttemptOutcome::Older);
        assert_eq!(store.current_advisories("local").unwrap(), Some(current));
        assert_eq!(store.advisory_snapshot(&older.id).unwrap(), Some(older));
    }

    #[test]
    fn a_stop_before_the_new_file_is_active_keeps_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let (a, b) = (advisory("A"), advisory("B"));
        let first = info(&a, Some(at("01T00:00")));
        let (first, _) = offer(&mut store, &first, &a, at("01T01:00")).unwrap();
        let second = info(&b, Some(at("02T00:00")));
        let bytes = ReportBytes::stored(b.to_string().into_bytes());
        let described = read_info(&ReportBytes::stored(second.to_string().into_bytes())).unwrap();
        let checked = AdvisorySnapshot::check(described, &bytes, at("02T01:00")).unwrap();
        let transaction = store.connection.transaction().unwrap();
        accept(&transaction, &checked, &bytes).unwrap();
        drop(transaction);
        drop(store);
        let mut store = Store::open(dir.path()).unwrap();
        assert_eq!(store.current_advisories("local").unwrap(), Some(first));
        assert_eq!(store.advisory_snapshot(&checked.id).unwrap(), None);
        let (next, outcome) = offer(&mut store, &second, &b, at("02T02:00")).unwrap();
        assert_eq!(outcome, AttemptOutcome::Accepted);
        assert_eq!(store.current_advisories("local").unwrap(), Some(next));
    }

    #[test]
    fn only_recent_files_are_kept_and_the_records_stay() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let mut ids = Vec::new();
        for day in 1..=7 {
            let content = advisory(&format!("A-{day}"));
            let time = at(&format!("0{day}T00:00"));
            let (snapshot, _) =
                offer(&mut store, &info(&content, Some(time)), &content, time).unwrap();
            ids.push(snapshot.id);
        }
        let kept: Vec<_> = ids
            .iter()
            .map(|id| store.advisory_content(id).is_ok())
            .collect();
        assert_eq!(kept, [false, false, true, true, true, true, true]);
        assert!(store.advisory_snapshot(&ids[0]).unwrap().is_some());
    }
}
