mod assessment;
mod feed;
mod migrations;
mod monitor;
mod query;
mod reassess;
mod release;
mod review;
mod scan;
mod scope;
mod trust;

use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
    env, fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use jiff::Timestamp;
use rusqlite::{
    Connection, ErrorCode, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::Serialize;

use crate::{
    Error, Result,
    evidence::{Counts, Evidence, EvidenceDraft, Warning},
    identity::digest_text,
    import::ImportBatch,
    installed::Versions,
    inventory::Inventory,
    model::{Coverage, Finding, Origin, Project, ProjectId, Run, RunId, WorkspaceId},
    text::SafeText,
};

pub use assessment::NewAssessment;
pub use feed::FeedStatus;
pub use monitor::{Digest, Job, JobReport, Notice, NoticeEvent, ProjectStatus, Source, SourceKind};
pub use query::{FindingFilter, FindingPage, FindingRow};
pub use reassess::{FailedJob, Monitoring};
pub use release::ReleaseItem;
pub use review::NewDecision;

const DATABASE: &str = "doctor.db";
const HIDES_TITLES: &str = "(COALESCE(json_extract(r.record, '$[0].titles_are_checked'), 0) = 0
    AND EXISTS (SELECT 1 FROM imports i WHERE i.seq = r.import_seq AND i.format = 'sarif'))";
const DAMAGED: &str = "the local database is damaged and was left unchanged. Restore a .bak file from the data folder, or move the database away to start again";

pub struct Store {
    connection: Connection,
    path: PathBuf,
    inventories: RefCell<HashMap<String, Arc<Inventory>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedImport {
    pub run_ids: Vec<RunId>,
    pub duplicate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunSummary {
    pub run: Run,
    pub coverage: Vec<Coverage>,
    pub warnings: Vec<Warning>,
    pub counts: Counts,
    pub pinned: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DeletionPreview {
    pub imports: u64,
    pub runs: u64,
    pub findings: u64,
    pub snapshots: u64,
    pub decisions: u64,
    pub scans: u64,
    pub approximate_bytes: u64,
}

pub(crate) fn storage_error(error: rusqlite::Error) -> Error {
    match error.sqlite_error_code() {
        Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt) => Error::Storage(DAMAGED),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
            Error::Storage("the local database is in use by another process. Try again in a moment")
        }
        Some(ErrorCode::DiskFull) => {
            Error::Storage("the disk is full, so nothing was saved. Free some space and try again")
        }
        Some(ErrorCode::ReadOnly | ErrorCode::PermissionDenied | ErrorCode::CannotOpen) => {
            Error::Storage(
                "the local database cannot be opened for writing. Check the data folder permissions",
            )
        }
        _ => {
            Error::Storage("the local database could not complete the operation. Nothing was saved")
        }
    }
}

fn damaged_record<E>(_: E) -> Error {
    Error::Storage(DAMAGED)
}

#[cfg(unix)]
fn restrict_to_owner(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(Error::from)
}

#[cfg(not(unix))]
fn restrict_to_owner(_: &Path, _: u32) -> Result<()> {
    Ok(())
}

fn to_json(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| Error::Storage("a record could not be stored"))
}

fn stored_name(value: &impl Serialize) -> Result<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => Ok(name),
        _ => Err(Error::Storage("a record could not be stored")),
    }
}

pub fn default_data_dir() -> Option<PathBuf> {
    let from_env = |name: &str| {
        env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let base = if cfg!(windows) {
        from_env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        env::home_dir().map(|home| home.join("Library/Application Support"))
    } else {
        from_env("XDG_DATA_HOME").or_else(|| env::home_dir().map(|home| home.join(".local/share")))
    };
    Some(base?.join("forktail-doctor"))
}

impl Store {
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_with(data_dir, migrations::MIGRATIONS)
    }

    fn open_with(data_dir: &Path, steps: &[&str]) -> Result<Self> {
        if !data_dir.exists() {
            fs::create_dir_all(data_dir)?;
            restrict_to_owner(data_dir, 0o700)?;
        }
        let path = data_dir.join(DATABASE);
        let is_new = match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.is_file() => return Err(Error::NotRegularFile),
            Ok(_) => false,
            Err(error) if error.kind() == io::ErrorKind::NotFound => true,
            Err(error) => return Err(error.into()),
        };
        let mut connection = Connection::open(&path).map_err(storage_error)?;
        if is_new {
            restrict_to_owner(&path, 0o600)?;
        }
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(storage_error)?;
        connection
            .pragma_update(None, "foreign_keys", true)
            .map_err(storage_error)?;
        migrations::migrate(&mut connection, &path, steps)?;
        Ok(Self {
            connection,
            path,
            inventories: RefCell::default(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn write<T>(
        &mut self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let outcome = work(&transaction)?;
        transaction.commit().map_err(storage_error)?;
        Ok(outcome)
    }

    pub fn describe_project(root: &Path) -> Result<Project> {
        let approved_root = root.canonicalize()?;
        if !approved_root.is_dir() {
            return Err(Error::Io(io::ErrorKind::NotADirectory));
        }
        let text = approved_root.to_str().ok_or(Error::InvalidRecord(
            "the project folder name is not valid Unicode",
        ))?;
        let name = approved_root
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("project");
        Ok(Project {
            id: ProjectId::parse(&format!("prj-{}", &digest_text([text])[..16]))?,
            workspace_id: WorkspaceId::parse("local")?,
            name: SafeText::new(name),
            approved_root,
            remotes: Vec::new(),
        })
    }

    pub fn projects(&self) -> Result<Vec<Project>> {
        let mut statement = self
            .connection
            .prepare("SELECT id, workspace_id, name, root FROM projects ORDER BY name, id")
            .map_err(storage_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(storage_error)?;
        rows.map(|row| {
            let (id, workspace, name, root) = row.map_err(storage_error)?;
            Ok(Project {
                id: ProjectId::parse(&id).map_err(damaged_record)?,
                workspace_id: WorkspaceId::parse(&workspace).map_err(damaged_record)?,
                name: SafeText::new(&name),
                approved_root: root.into(),
                remotes: Vec::new(),
            })
        })
        .collect()
    }

    pub fn save_import(&mut self, project: &Project, batch: &ImportBatch) -> Result<SavedImport> {
        self.save_import_seen(project, batch, batch.imported_at, true)
    }

    pub(crate) fn save_import_seen(
        &mut self,
        project: &Project,
        batch: &ImportBatch,
        seen_at: Timestamp,
        noted: bool,
    ) -> Result<SavedImport> {
        if batch.project_id != project.id {
            return Err(Error::Conflict("the report belongs to another project"));
        }
        self.write(|transaction| {
            save_project(transaction, project)?;
            let existing: Option<i64> = transaction
                .query_row(
                    "SELECT seq FROM imports WHERE project_id = ?1 AND key = ?2",
                    params![project.id.as_str(), batch.key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?;
            if let Some(seq) = existing {
                let returned = transaction
                    .execute(
                        "UPDATE runs SET order_ms = ?2 WHERE import_seq = ?1 AND order_ms < ?2
                            AND json_extract(record, '$[0].observed_at') IS NULL",
                        params![seq, seen_at.as_millisecond()],
                    )
                    .map_err(storage_error)?;
                if returned > 0 && !noted {
                    mark_noted(transaction, seq, false)?;
                }
                return Ok(SavedImport {
                    run_ids: run_ids_of_import(transaction, seq)?,
                    duplicate: true,
                });
            }
            transaction
                .execute(
                    "INSERT INTO imports (project_id, key, format, imported_ms) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        project.id.as_str(),
                        batch.key,
                        batch.format.name(),
                        batch.imported_at.as_millisecond()
                    ],
                )
                .map_err(storage_error)?;
            let seq = transaction.last_insert_rowid();
            if !noted {
                mark_noted(transaction, seq, false)?;
            }
            for (index, evidence) in batch.runs.iter().enumerate() {
                save_run(transaction, seq, index, evidence)?;
            }
            if let Some(installed) = batch.runs.iter().find_map(Evidence::installed) {
                transaction
                    .execute(
                        "INSERT INTO installed_packages (import_seq, record) VALUES (?1, ?2)",
                        params![seq, to_json(installed.as_ref())?],
                    )
                    .map_err(storage_error)?;
            }
            Ok(SavedImport {
                run_ids: batch.runs.iter().map(|e| e.run().id.clone()).collect(),
                duplicate: false,
            })
        })
    }

    pub fn load_run(&self, project: &ProjectId, id: &RunId) -> Result<Evidence> {
        let stored: Option<(String, String, bool)> = self
            .connection
            .query_row(
                &format!(
                    "SELECT record, components, {HIDES_TITLES} FROM runs r WHERE id = ?1 AND project_id = ?2"
                ),
                params![id.as_str(), project.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_error)?;
        let (record, components, hides_titles) = stored.ok_or(Error::NotFound(
            "no such run in this project. Use history to list its runs",
        ))?;
        let (run, coverage, mut warnings): (_, _, BTreeSet<Warning>) =
            serde_json::from_str(&record).map_err(damaged_record)?;
        let mut statement = self
            .connection
            .prepare("SELECT record FROM findings WHERE run_id = ?1")
            .map_err(storage_error)?;
        let mut findings: Vec<Finding> = statement
            .query_map([id.as_str()], |row| row.get::<_, String>(0))
            .map_err(storage_error)?
            .map(|row| serde_json::from_str(&row.map_err(storage_error)?).map_err(damaged_record))
            .collect::<Result<_>>()?;
        if hides_titles {
            let hidden = findings.iter_mut().map(Finding::hide_title);
            if hidden.filter(|is_hidden| *is_hidden).count() > 0 {
                warnings.insert(Warning::TitlesHidden);
            }
        }
        let is_assessment = matches!(
            &run,
            Run {
                origin: Origin::Doctor,
                ..
            }
        );
        let evidence = Evidence::new(EvidenceDraft {
            run,
            coverage,
            findings,
            components: serde_json::from_str(&components).map_err(damaged_record)?,
            warnings,
        })
        .map_err(damaged_record)?;
        if is_assessment {
            return self.add_compared(evidence);
        }
        if evidence.run().lockfile_digest.is_none() {
            return Ok(evidence);
        }
        let installed: Vec<Versions> = review::records(
            &self.connection,
            "SELECT p.record FROM installed_packages p JOIN runs r ON r.import_seq = p.import_seq
             WHERE r.id = ?1",
            [id.as_str()],
        )?;
        Ok(evidence.with_installed(installed.into_iter().next().map(Arc::new)))
    }

    pub fn latest_import(&self, project: &ProjectId) -> Result<Vec<RunId>> {
        let seq: Option<i64> = self
            .connection
            .query_row(
                "SELECT import_seq FROM runs WHERE project_id = ?1 ORDER BY order_ms DESC, import_seq DESC LIMIT 1",
                [project.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_error)?;
        let seq = seq.ok_or(Error::NotFound(
            "no reports have been imported for this project. Use import to add one",
        ))?;
        run_ids_of_import(&self.connection, seq)
    }

    pub fn sibling_runs(&self, id: &RunId) -> Result<Vec<RunId>> {
        let seq: i64 = self
            .connection
            .query_row(
                "SELECT import_seq FROM runs WHERE id = ?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        run_ids_of_import(&self.connection, seq)
    }

    pub fn latest_runs(&self, project: &ProjectId) -> Result<Vec<RunId>> {
        let sql = format!("{} ORDER BY tool, scope", query::LATEST_RUNS);
        let mut statement = self.connection.prepare(&sql).map_err(storage_error)?;
        let rows = statement
            .query_map([project.as_str()], |row| row.get::<_, String>(0))
            .map_err(storage_error)?;
        rows.map(|row| RunId::parse(&row.map_err(storage_error)?).map_err(damaged_record))
            .collect()
    }

    pub fn first_reported_before(
        &self,
        project: &ProjectId,
        limit: Timestamp,
    ) -> Result<HashMap<String, Timestamp>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT f.key, MIN(r.order_ms) FROM runs r JOIN findings f ON f.run_id = r.id
                 WHERE r.project_id = ?1 AND r.order_ms < ?2 GROUP BY f.key",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(params![project.as_str(), limit.as_millisecond()], |row| {
                Ok((row.get(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(storage_error)?;
        rows.map(|row| {
            let (key, at) = row.map_err(storage_error)?;
            let at = Timestamp::from_millisecond(at)
                .map_err(|_| storage_error(rusqlite::Error::InvalidQuery))?;
            Ok((key, at))
        })
        .collect()
    }

    pub fn history(&self, project: &ProjectId) -> Result<Vec<RunSummary>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT r.record, r.pinned,
                    (SELECT json_group_array(json_array(severity, total)) FROM
                        (SELECT severity, COUNT(*) AS total FROM findings WHERE run_id = r.id GROUP BY severity))
                 FROM runs r WHERE r.project_id = ?1
                 ORDER BY r.order_ms DESC, r.import_seq DESC, r.run_index",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map([project.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(storage_error)?;
        rows.map(|row| {
            let (record, pinned, counts) = row.map_err(storage_error)?;
            let (run, coverage, warnings) =
                serde_json::from_str(&record).map_err(damaged_record)?;
            let counts: Vec<(usize, u64)> =
                serde_json::from_str(&counts).map_err(damaged_record)?;
            Ok(RunSummary {
                run,
                coverage,
                warnings,
                counts: Counts::from_ranks(counts),
                pinned,
            })
        })
        .collect()
    }

    pub fn preview_deletion(
        &self,
        project: &ProjectId,
        before: Option<Timestamp>,
    ) -> Result<DeletionPreview> {
        preview(&self.connection, project, before)
    }

    pub fn delete_history(
        &mut self,
        project: &ProjectId,
        before: Option<Timestamp>,
    ) -> Result<DeletionPreview> {
        self.write(|transaction| {
            let affected = preview(transaction, project, before)?;
            transaction
                .execute("DELETE FROM baselines WHERE project_id = ?1 AND ?2 IS NULL", params![
                    project.as_str(),
                    before.map(Timestamp::as_millisecond)
                ])
                .map_err(storage_error)?;
            transaction
                .execute(
                    &format!("DELETE FROM snapshots WHERE id IN (SELECT snapshot_id FROM snapshot_runs WHERE run_id IN (SELECT id FROM runs WHERE import_seq IN ({EXPIRED})))"),
                    params![project.as_str(), before.map(Timestamp::as_millisecond)],
                )
                .map_err(storage_error)?;
            transaction
                .execute(
                    "DELETE FROM scans WHERE project_id = ?1 AND (?2 IS NULL OR scanned_ms < ?2)",
                    params![project.as_str(), before.map(Timestamp::as_millisecond)],
                )
                .map_err(storage_error)?;
            transaction
                .execute(
                    &format!("DELETE FROM assessments WHERE run_id IN (SELECT id FROM runs WHERE import_seq IN ({EXPIRED}))"),
                    params![project.as_str(), before.map(Timestamp::as_millisecond)],
                )
                .map_err(storage_error)?;
            transaction
                .execute(
                    "DELETE FROM inventories WHERE project_id = ?1 AND fingerprint NOT IN
                        (SELECT fingerprint FROM assessments WHERE project_id = ?1)",
                    [project.as_str()],
                )
                .map_err(storage_error)?;
            let statement = match before {
                Some(_) => DELETE_OLD,
                None => "DELETE FROM projects WHERE id = ?1 AND ?2 IS NULL",
            };
            transaction
                .execute(
                    statement,
                    params![project.as_str(), before.map(Timestamp::as_millisecond)],
                )
                .map_err(storage_error)?;
            Ok(affected)
        })
    }
}

const EXPIRED: &str =
    "SELECT i.seq FROM imports i WHERE i.project_id = ?1 AND (?2 IS NULL OR (i.imported_ms < ?2
    AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.import_seq = i.seq AND r.pinned = 1)))";
const DELETE_OLD: &str = "DELETE FROM imports WHERE project_id = ?1 AND imported_ms < ?2
    AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.import_seq = imports.seq AND r.pinned = 1)";

fn preview(
    connection: &Connection,
    project: &ProjectId,
    before: Option<Timestamp>,
) -> Result<DeletionPreview> {
    let sql = format!(
        "WITH expired AS ({EXPIRED}), doomed AS (SELECT id, record, components FROM runs WHERE import_seq IN expired)
         SELECT (SELECT COUNT(*) FROM expired), (SELECT COUNT(*) FROM doomed),
            (SELECT COUNT(*) FROM findings WHERE run_id IN (SELECT id FROM doomed)),
            (SELECT COUNT(DISTINCT snapshot_id) FROM snapshot_runs WHERE run_id IN (SELECT id FROM doomed)),
            (SELECT COUNT(*) FROM decisions WHERE project_id = ?1 AND ?2 IS NULL),
            (SELECT COUNT(*) FROM scans WHERE project_id = ?1 AND (?2 IS NULL OR scanned_ms < ?2)),
            (SELECT COALESCE(SUM(LENGTH(record) + LENGTH(components)), 0) FROM doomed)
            + (SELECT COALESCE(SUM(LENGTH(record)), 0) FROM findings WHERE run_id IN (SELECT id FROM doomed))"
    );
    connection
        .query_row(
            &sql,
            params![project.as_str(), before.map(Timestamp::as_millisecond)],
            |row| {
                Ok(DeletionPreview {
                    imports: row.get(0)?,
                    runs: row.get(1)?,
                    findings: row.get(2)?,
                    snapshots: row.get(3)?,
                    decisions: row.get(4)?,
                    scans: row.get(5)?,
                    approximate_bytes: row.get(6)?,
                })
            },
        )
        .map_err(storage_error)
}

fn save_project(transaction: &Transaction<'_>, project: &Project) -> Result<()> {
    let root = project.approved_root.to_str().ok_or(Error::InvalidRecord(
        "the project folder name is not valid Unicode",
    ))?;
    transaction
        .execute(
            "INSERT INTO projects (id, workspace_id, name, root) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (id) DO NOTHING",
            params![
                project.id.as_str(),
                project.workspace_id.as_str(),
                project.name.as_str(),
                root
            ],
        )
        .map_err(storage_error)?;
    Ok(())
}

fn mark_noted(transaction: &Transaction<'_>, seq: i64, noted: bool) -> Result<()> {
    transaction
        .execute(
            "UPDATE imports SET noted = ?2 WHERE seq = ?1",
            params![seq, noted],
        )
        .map_err(storage_error)?;
    Ok(())
}

fn save_run(
    transaction: &Transaction<'_>,
    import_seq: i64,
    index: usize,
    evidence: &Evidence,
) -> Result<()> {
    let run = evidence.run();
    let category = evidence
        .coverage()
        .first()
        .map(|row| stored_name(&row.category))
        .transpose()?
        .unwrap_or_else(|| "unknown".into());
    transaction
        .execute(
            "INSERT INTO runs (id, import_seq, run_index, project_id, tool, scope, category, revision, order_ms, record, components)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                run.id.as_str(),
                import_seq,
                index as i64,
                run.project_id.as_str(),
                run.producer.name.as_str(),
                run.scope.as_str(),
                category,
                run.revision.as_ref().map(|revision| revision.id()),
                run.ordered_at().as_millisecond(),
                to_json(&(run, evidence.coverage(), evidence.warnings()))?,
                to_json(&evidence.components())?,
            ],
        )
        .map_err(storage_error)?;
    let mut insert = transaction
        .prepare(
            "INSERT INTO findings (run_id, id, project_id, key, category, severity, no_path, path, no_line, line, record)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .map_err(storage_error)?;
    for finding in evidence.findings() {
        let path = finding
            .location
            .as_ref()
            .map(|location| location.path.as_str());
        let line = finding.location.as_ref().and_then(|location| location.line);
        insert
            .execute(params![
                run.id.as_str(),
                finding.id.as_str(),
                run.project_id.as_str(),
                finding.key.value,
                stored_name(&finding.category)?,
                finding.severity as i64,
                path.is_none(),
                path.unwrap_or_default(),
                line.is_none(),
                line.unwrap_or_default(),
                to_json(finding)?,
            ])
            .map_err(storage_error)?;
    }
    Ok(())
}

fn run_ids_of_import(connection: &Connection, seq: i64) -> Result<Vec<RunId>> {
    let mut statement = connection
        .prepare("SELECT id FROM runs WHERE import_seq = ?1 ORDER BY run_index")
        .map_err(storage_error)?;
    let rows = statement
        .query_map([seq], |row| row.get::<_, String>(0))
        .map_err(storage_error)?;
    rows.map(|row| RunId::parse(&row.map_err(storage_error)?).map_err(damaged_record))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        import::{ImportContext, ImportOptions, ReportFormat, import_report},
        input::{Limits, read_report},
        model::{Category, Severity},
    };

    struct Desk {
        _dirs: [tempfile::TempDir; 2],
        data: PathBuf,
        project: Project,
    }

    fn desk() -> Desk {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        Desk {
            data: dirs[0].path().join("data"),
            project: Store::describe_project(dirs[1].path()).unwrap(),
            _dirs: dirs,
        }
    }

    fn sarif(ended: &str, scores: &[&str]) -> Value {
        let results: Vec<_> = scores
            .iter()
            .enumerate()
            .map(|(index, score)| {
                json!({"ruleId": format!("R{index}"), "properties": {"security-severity": score},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": format!("f{index}.ts")}, "region": {"startLine": 3}}}]})
            })
            .collect();
        json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": results,
            "invocations": [{"executionSuccessful": true, "endTimeUtc": ended}]}]})
    }

    fn batch(desk: &Desk, report: &Value, imported_at: &str) -> ImportBatch {
        let path = desk.project.approved_root.join("report.sarif");
        fs::write(&path, report.to_string()).unwrap();
        let context = ImportContext {
            root: &desk.project.approved_root,
            project_id: desk.project.id.clone(),
            imported_at: imported_at.parse().unwrap(),
            options: ImportOptions::default(),
        };
        let bytes = read_report(&path, &Limits::DEFAULT).unwrap();
        import_report(&bytes, ReportFormat::Sarif, &context, &Limits::DEFAULT).unwrap()
    }

    #[test]
    fn a_saved_run_loads_back_unchanged() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        let batch = batch(
            &desk,
            &sarif("2026-01-01T00:00:00Z", &["9.1", "5"]),
            "2026-01-02T00:00:00Z",
        );
        let saved = store.save_import(&desk.project, &batch).unwrap();
        assert!(!saved.duplicate);
        drop(store);
        let store = Store::open(&desk.data).unwrap();
        assert_eq!(
            store.load_run(&desk.project.id, &saved.run_ids[0]).unwrap(),
            batch.runs[0]
        );
        assert_eq!(
            store.projects().unwrap(),
            std::slice::from_ref(&desk.project)
        );
    }

    #[test]
    fn importing_twice_keeps_the_first_run_and_time() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        let report = sarif("2026-01-01T00:00:00Z", &["9.1"]);
        let first = store
            .save_import(
                &desk.project,
                &batch(&desk, &report, "2026-01-02T00:00:00Z"),
            )
            .unwrap();
        let again = store
            .save_import(
                &desk.project,
                &batch(&desk, &report, "2026-03-02T00:00:00Z"),
            )
            .unwrap();
        assert!(again.duplicate);
        assert_eq!(again.run_ids, first.run_ids);
        let history = store.history(&desk.project.id).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(
            history[0].run.imported_at,
            "2026-01-02T00:00:00Z".parse().unwrap()
        );
        assert_eq!(history[0].counts.critical, 1);
    }

    #[test]
    fn an_old_report_imported_later_is_not_the_latest() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        let new = store
            .save_import(
                &desk.project,
                &batch(
                    &desk,
                    &sarif("2026-05-01T00:00:00Z", &["1"]),
                    "2026-05-01T00:00:00Z",
                ),
            )
            .unwrap();
        store
            .save_import(
                &desk.project,
                &batch(
                    &desk,
                    &sarif("2026-01-01T00:00:00Z", &["2"]),
                    "2026-05-02T00:00:00Z",
                ),
            )
            .unwrap();
        assert_eq!(store.latest_import(&desk.project.id).unwrap(), new.run_ids);
        assert_eq!(store.latest_runs(&desk.project.id).unwrap(), new.run_ids);
    }

    #[test]
    fn a_failed_write_leaves_nothing_behind() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        let mut broken = batch(
            &desk,
            &sarif("2026-01-01T00:00:00Z", &["9.1"]),
            "2026-01-02T00:00:00Z",
        );
        broken.runs.push(broken.runs[0].clone());
        assert!(matches!(
            store.save_import(&desk.project, &broken),
            Err(Error::Storage(_))
        ));
        assert!(store.projects().unwrap().is_empty());
        assert_eq!(
            store
                .search(&FindingFilter {
                    limit: 10,
                    ..Default::default()
                })
                .unwrap()
                .total,
            0
        );
    }

    #[test]
    fn upgrades_after_a_backup_and_rolls_back_a_failed_upgrade() {
        let desk = desk();
        let first = &migrations::MIGRATIONS[..1];
        let mut store = Store::open_with(&desk.data, first).unwrap();
        let batch = batch(
            &desk,
            &sarif("2026-01-01T00:00:00Z", &["9.1"]),
            "2026-01-02T00:00:00Z",
        );
        let run = store
            .save_import(&desk.project, &batch)
            .unwrap()
            .run_ids
            .remove(0);
        drop(store);

        let failing = [
            first[0],
            "CREATE TABLE extra (id INTEGER); SELECT broken FROM nowhere;",
        ];
        assert!(Store::open_with(&desk.data, &failing).is_err());
        let store = Store::open_with(&desk.data, first).unwrap();
        assert_eq!(
            store.load_run(&desk.project.id, &run).unwrap(),
            batch.runs[0]
        );
        drop(store);

        let next = [first[0], "CREATE TABLE extra (id INTEGER);"];
        let store = Store::open_with(&desk.data, &next).unwrap();
        assert_eq!(
            store.load_run(&desk.project.id, &run).unwrap(),
            batch.runs[0]
        );
        drop(store);
        assert!(matches!(
            Store::open_with(&desk.data, first),
            Err(Error::NewerDatabase {
                found: 2,
                supported: 1
            })
        ));

        let restored = tempfile::tempdir().unwrap();
        fs::copy(
            desk.data.join("doctor.v1.1.bak"),
            restored.path().join(DATABASE),
        )
        .unwrap();
        let store = Store::open_with(restored.path(), first).unwrap();
        assert_eq!(
            store.load_run(&desk.project.id, &run).unwrap(),
            batch.runs[0]
        );
    }

    #[test]
    fn a_version_5_database_still_opens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DATABASE);
        let old = Connection::open(&path).unwrap();
        old.execute_batch(include_str!("../../../fixtures/doctor-v5.sql"))
            .unwrap();
        let count = |connection: &Connection| -> i64 {
            let sql =
                "SELECT (SELECT COUNT(*) FROM runs) * 100 + (SELECT COUNT(*) FROM decisions) * 10
                + (SELECT COUNT(*) FROM evaluations)";
            connection.query_row(sql, [], |row| row.get(0)).unwrap()
        };
        assert_eq!(count(&old), 211);
        drop(old);
        let mut store = Store::open(dir.path()).unwrap();
        assert!(dir.path().join("doctor.v5.bak").exists());
        assert_eq!(count(&store.connection), 211);
        let project = store.projects().unwrap().remove(0);
        assert_eq!(store.scope(&project.id).unwrap(), None);
        assert_eq!(project.name.as_str(), "shop");
        let runs = store.history(&project.id).unwrap();
        for run in &runs {
            let evidence = store.load_run(&project.id, &run.run.id).unwrap();
            let run = evidence.run();
            assert_eq!(run.status, crate::model::RunStatus::Complete);
            assert_eq!(run.origin, crate::model::Origin::Imported);
            assert_eq!((&run.input_sha256, &run.data), (&None, &None));
        }
        assert!(store.baseline(&project.id).unwrap().is_some());
        let id: String = store
            .connection
            .query_row("SELECT id FROM evaluations", [], |row| row.get(0))
            .unwrap();
        let (_, report) = store
            .evaluation(&crate::model::EvaluationId::parse(&id).unwrap())
            .unwrap();
        assert_eq!(report.verdict, crate::review::Verdict::Block);
        store.delete_history(&project.id, None).unwrap();
        assert!(store.projects().unwrap().is_empty());
    }

    #[test]
    fn a_declared_scope_is_kept_until_the_project_is_forgotten() {
        use crate::assessment::ExpectedUnit;
        let desk = desk();
        let project = &desk.project;
        let mut store = Store::open(&desk.data).unwrap();
        let unit = |scope: &str| ExpectedUnit::new(Category::Dependencies, scope, None).unwrap();
        let time = |text: &str| text.parse::<Timestamp>().unwrap();
        let (first_day, second_day) = (time("2026-01-01T00:00:00Z"), time("2026-01-02T00:00:00Z"));
        assert!(store.set_scope(project, vec![], first_day).is_err());
        assert_eq!(store.scope(&project.id).unwrap(), None);
        let units = vec![unit("web"), unit("api")];
        let first = store.set_scope(project, units.clone(), first_day).unwrap();
        let second = store
            .set_scope(project, vec![unit("web")], second_day)
            .unwrap();
        assert_ne!(first.id, second.id);
        let again = store.set_scope(project, units, second_day).unwrap();
        assert_ne!(first.id, again.id);
        drop(store);
        let mut store = Store::open(&desk.data).unwrap();
        assert_eq!(store.scope(&project.id).unwrap(), Some(again.clone()));
        assert_eq!(
            store.scope_history(&project.id).unwrap(),
            [again, second, first.clone()]
        );
        let earlier = store.scope_at(&project.id, first_day).unwrap();
        assert_eq!(earlier, Some(first));
        let cutoff = Some(time("2026-06-01T00:00:00Z"));
        store.delete_history(&project.id, cutoff).unwrap();
        assert_eq!(store.scope_history(&project.id).unwrap().len(), 3);
        store.delete_history(&project.id, None).unwrap();
        assert!(store.scope_history(&project.id).unwrap().is_empty());
    }

    #[test]
    fn a_stored_name_that_may_have_changed_never_completes_a_scope() {
        use crate::{
            assessment::{ExpectedUnit, ScopeCoverage, UnitState},
            model::{Revision, RevisionConfidence, RevisionSource},
            policy::Policy,
            review::{ExpectedRevision, Reason, Verdict},
        };
        let desk = desk();
        let path = desk.project.approved_root.join("report.sarif");
        let report = sarif("2026-01-02T00:00:00Z", &[]);
        fs::write(&path, report.to_string()).unwrap();
        let bytes = read_report(&path, &Limits::DEFAULT).unwrap();
        let revision = Revision::new(&"a".repeat(40), RevisionConfidence::UserStated).unwrap();
        let now: Timestamp = "2026-01-02T01:00:00Z".parse().unwrap();
        let mut store = Store::open(&desk.data).unwrap();
        let import = |store: &mut Store, name: &str| {
            let context = ImportContext {
                root: &desk.project.approved_root,
                project_id: desk.project.id.clone(),
                imported_at: now,
                options: ImportOptions {
                    scope: Some(name.into()),
                    revision: Some(revision.clone()),
                    ruleset: Some("r1".into()),
                    ..Default::default()
                },
            };
            let batch =
                import_report(&bytes, ReportFormat::Sarif, &context, &Limits::DEFAULT).unwrap();
            store.save_import(&desk.project, &batch).unwrap().run_ids
        };
        let declare = |store: &mut Store, name: &str| {
            let unit = ExpectedUnit::new(Category::SourceSecurity, name, None).unwrap();
            store.set_scope(&desk.project, vec![unit], now).unwrap();
        };
        let forget = |store: &Store, table: &str, path: &str| {
            let sql = format!("UPDATE {table} SET record = json_remove(record, '{path}')");
            assert!(store.connection.execute(&sql, []).unwrap() > 0);
        };
        let gate = |store: &mut Store, runs: &[RunId]| {
            let project = &desk.project.id;
            let snapshot = store
                .create_snapshot(project, runs.iter().cloned().collect(), now)
                .unwrap();
            let expected = ExpectedRevision {
                revision: revision.clone(),
                source: RevisionSource::UserStated,
            };
            let policy = Policy::named("security").unwrap();
            store
                .gate(project, snapshot.id(), None, &expected, now, Some(&policy))
                .unwrap()
        };
        for (name, is_clear) in [("web", true), ("a b", false)] {
            for (table, field) in [
                ("runs", "$[0].scope_is_exact"),
                ("expected_scopes", "$.units[0].scope_is_exact"),
            ] {
                store.delete_history(&desk.project.id, None).unwrap();
                declare(&mut store, name);
                let runs = import(&mut store, name);
                assert_eq!(gate(&mut store, &runs).verdict, Verdict::Pass);
                forget(&store, table, field);
                let report = gate(&mut store, &runs);
                let found = report.assessment.unwrap();
                assert_eq!(found.coverage == ScopeCoverage::Complete, is_clear);
                assert_eq!(report.verdict == Verdict::Pass, is_clear, "{table} {name}");
                if !is_clear {
                    assert_eq!(found.units[0].state, UnitState::Indeterminate);
                    assert_eq!(report.gaps[0].code, Reason::ExpectedUnitIncomplete);
                    let detail = report.gaps[0].detail.as_deref().unwrap();
                    assert!(detail.contains("older version"), "{detail}");
                }
            }
        }
    }

    #[test]
    fn titles_stored_by_an_older_version_are_hidden_but_kept() {
        const MARKER: &str = "SYNTHETIC-MARKER-7Q";
        const ORDINARY: &str = "Synthetic open port";
        let dir = tempfile::tempdir().unwrap();
        let old = Connection::open(dir.path().join(DATABASE)).unwrap();
        old.execute_batch(include_str!("../../../fixtures/doctor-v6-titles.sql"))
            .unwrap();
        drop(old);
        let mut store = Store::open(dir.path()).unwrap();
        let records = |store: &Store| -> Vec<String> {
            let sql = "SELECT record FROM runs UNION ALL SELECT record FROM findings
                UNION ALL SELECT record FROM notices";
            let mut statement = store.connection.prepare(sql).unwrap();
            let rows = statement.query_map([], |row| row.get(0)).unwrap();
            rows.collect::<std::result::Result<_, _>>().unwrap()
        };
        let before = records(&store);
        assert!(before.iter().any(|record| record.contains(MARKER)));
        let project = store.projects().unwrap().remove(0);
        let report = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/titles.sarif");
        let bytes = read_report(&report, &Limits::DEFAULT).unwrap();
        let everything = FindingFilter {
            limit: 10,
            ..Default::default()
        };
        let import = |store: &mut Store, options: ImportOptions| {
            let context = ImportContext {
                root: &project.approved_root,
                project_id: project.id.clone(),
                imported_at: "2026-06-03T00:00:00Z".parse().unwrap(),
                options,
            };
            let batch =
                import_report(&bytes, ReportFormat::Sarif, &context, &Limits::DEFAULT).unwrap();
            store.save_import(&project, &batch).unwrap()
        };
        for is_again in [false, true] {
            if is_again {
                assert!(import(&mut store, ImportOptions::default()).duplicate);
            }
            let id = store.latest_runs(&project.id).unwrap().remove(0);
            let run = store.load_run(&project.id, &id).unwrap();
            assert!(run.warnings().contains(&Warning::TitlesHidden));
            let rules: Vec<_> = run.findings().iter().map(|f| f.title.as_str()).collect();
            assert_eq!(rules, ["two-kinds", "open-port"]);
            let notices = store.notices(false).unwrap();
            assert_eq!(notices[0].title, "two-kinds");
            let found = store.search(&everything).unwrap();
            assert_eq!(found.rows.len(), 2);
            for shown in [
                to_json(&run).unwrap(),
                to_json(&found).unwrap(),
                to_json(&notices).unwrap(),
            ] {
                assert!(!shown.contains(MARKER), "{shown}");
                assert!(!shown.contains(ORDINARY), "{shown}");
            }
            assert_eq!(records(&store), before);
        }

        let options = ImportOptions {
            ruleset: Some("r2".into()),
            ..Default::default()
        };
        let new = import(&mut store, options);
        assert!(!new.duplicate);
        let run = store.load_run(&project.id, &new.run_ids[0]).unwrap();
        assert!(!run.warnings().contains(&Warning::TitlesHidden));
        let shown = to_json(&run).unwrap();
        assert!(shown.contains(ORDINARY) && !shown.contains(MARKER));
        let found = store.search(&everything).unwrap();
        assert!(to_json(&found).unwrap().contains(ORDINARY));
    }

    #[test]
    fn a_damaged_database_is_reported_and_kept() {
        let desk = desk();
        fs::create_dir_all(&desk.data).unwrap();
        let path = desk.data.join(DATABASE);
        fs::write(
            &path,
            "not a database, but long enough to be read as one".repeat(100),
        )
        .unwrap();
        let before = fs::read(&path).unwrap();
        assert_eq!(Store::open(&desk.data).err(), Some(Error::Storage(DAMAGED)));
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn filters_and_orders_findings() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        store
            .save_import(
                &desk.project,
                &batch(
                    &desk,
                    &sarif("2026-01-01T00:00:00Z", &["9.1", "4", "bad"]),
                    "2026-01-02T00:00:00Z",
                ),
            )
            .unwrap();
        store
            .save_import(
                &desk.project,
                &batch(
                    &desk,
                    &sarif("2026-02-01T00:00:00Z", &["4", "9.1", "bad"]),
                    "2026-02-02T00:00:00Z",
                ),
            )
            .unwrap();
        let search = |filter: FindingFilter| {
            store
                .search(&FindingFilter {
                    limit: 100,
                    ..filter
                })
                .unwrap()
        };
        let all = search(FindingFilter::default());
        assert_eq!((all.total, all.unknown_severity), (6, 2));
        let latest = search(FindingFilter {
            latest_only: true,
            ..Default::default()
        });
        let order: Vec<_> = latest.rows.iter().map(|row| row.finding.severity).collect();
        assert_eq!(
            order,
            [Severity::Critical, Severity::Medium, Severity::Unknown]
        );
        assert_eq!(
            search(FindingFilter {
                severity: Some(Severity::Medium),
                ..Default::default()
            })
            .total,
            2
        );
        assert_eq!(
            search(FindingFilter {
                tool: Some("semgrep".into()),
                ..Default::default()
            })
            .total,
            6
        );
        assert_eq!(
            search(FindingFilter {
                category: Some(Category::Secrets),
                ..Default::default()
            })
            .total,
            0
        );
        let page = store
            .search(&FindingFilter {
                limit: 2,
                offset: 5,
                ..Default::default()
            })
            .unwrap();
        assert_eq!((page.total, page.rows.len()), (6, 1));
    }

    #[test]
    fn deletes_only_what_the_preview_counted() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        store
            .save_import(
                &desk.project,
                &batch(
                    &desk,
                    &sarif("2026-01-01T00:00:00Z", &["9.1", "4"]),
                    "2026-01-02T00:00:00Z",
                ),
            )
            .unwrap();
        store
            .save_import(
                &desk.project,
                &batch(
                    &desk,
                    &sarif("2026-05-01T00:00:00Z", &["4"]),
                    "2026-05-02T00:00:00Z",
                ),
            )
            .unwrap();
        let cutoff = Some("2026-03-01T00:00:00Z".parse().unwrap());
        let preview = store.preview_deletion(&desk.project.id, cutoff).unwrap();
        assert_eq!((preview.imports, preview.runs, preview.findings), (1, 1, 2));
        assert_eq!(
            store.delete_history(&desk.project.id, cutoff).unwrap(),
            preview
        );
        assert_eq!(store.history(&desk.project.id).unwrap().len(), 1);
        let rest = store.delete_history(&desk.project.id, None).unwrap();
        assert_eq!((rest.imports, rest.runs, rest.findings), (1, 1, 1));
        assert!(store.projects().unwrap().is_empty());
        assert!(desk.project.approved_root.join("report.sarif").exists());
    }

    #[cfg(unix)]
    #[test]
    fn keeps_the_database_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let desk = desk();
        let store = Store::open(&desk.data).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&desk.data), mode(store.path())), (0o700, 0o600));
        drop(store);
        let steps = [
            migrations::MIGRATIONS,
            &["CREATE TABLE extra (id INTEGER);"],
        ]
        .concat();
        drop(Store::open_with(&desk.data, &steps).unwrap());
        let backup = format!("doctor.v{}.bak", migrations::MIGRATIONS.len());
        assert_eq!(mode(&desk.data.join(backup)), 0o600);
    }

    #[test]
    fn a_baseline_survives_retention_and_decisions_survive_reimport() {
        let desk = desk();
        let project = &desk.project;
        let mut store = Store::open(&desk.data).unwrap();
        let time = |text: &str| text.parse::<Timestamp>().unwrap();
        let old = store
            .save_import(
                project,
                &batch(
                    &desk,
                    &sarif("2026-01-01T00:00:00Z", &["9.1"]),
                    "2026-01-02T00:00:00Z",
                ),
            )
            .unwrap();
        let base = store
            .create_snapshot(
                &project.id,
                old.run_ids.iter().cloned().collect(),
                time("2026-01-02T00:00:00Z"),
            )
            .unwrap();
        store.set_baseline(&project.id, base.id()).unwrap();
        let run = store.load_run(&project.id, &old.run_ids[0]).unwrap();
        let key = run.findings()[0].key.value.clone();
        let mut decide = |disposition, day: &str| {
            store
                .decide(
                    &project.id,
                    &NewDecision {
                        run: &run,
                        finding_key: &key,
                        disposition,
                        rationale: "checked",
                        actor: "me",
                        created_at: time(day),
                        expires_at: None,
                    },
                )
                .unwrap()
        };
        decide(
            crate::model::Disposition::Acknowledged,
            "2026-01-03T00:00:00Z",
        );
        let last = decide(
            crate::model::Disposition::FalsePositive,
            "2026-01-04T00:00:00Z",
        );
        assert_eq!(store.decision_history(&project.id, &key).unwrap().len(), 2);
        assert_eq!(store.current_decisions(&project.id).unwrap()[&key], last);

        let cutoff = Some(time("2026-06-01T00:00:00Z"));
        assert_eq!(
            store.delete_history(&project.id, cutoff).unwrap(),
            DeletionPreview::default()
        );
        assert_eq!(
            store.baseline(&project.id).unwrap().as_ref(),
            Some(base.id())
        );
        assert_eq!(store.snapshot(&project.id, base.id()).unwrap(), base);

        let all = store.delete_history(&project.id, None).unwrap();
        assert_eq!((all.snapshots, all.decisions), (1, 2));
        assert_eq!(store.baseline(&project.id).unwrap(), None);
        assert!(store.snapshots(&project.id).unwrap().is_empty());
    }

    #[test]
    fn a_finding_seen_before_the_baseline_is_reopened() {
        let desk = desk();
        let project = &desk.project;
        let mut store = Store::open(&desk.data).unwrap();
        let mut snapshot = |day: u8, scores: &[&str]| {
            let time = format!("2026-01-{day:02}T00:00:00Z");
            let saved = store
                .save_import(project, &batch(&desk, &sarif(&time, scores), &time))
                .unwrap();
            let runs = saved.run_ids.into_iter().collect();
            store
                .create_snapshot(&project.id, runs, time.parse().unwrap())
                .unwrap()
                .id()
                .clone()
        };
        snapshot(1, &["9.1"]);
        let base = snapshot(2, &[]);
        let head = snapshot(3, &["9.1", "4"]);
        let changes: Vec<_> = store
            .diff(&project.id, &base, &head)
            .unwrap()
            .findings
            .iter()
            .map(|f| f.change)
            .collect();
        assert_eq!(
            changes,
            [crate::review::Change::New, crate::review::Change::Reopened]
        );
    }

    fn save(store: &mut Store, desk: &Desk, report: &Value, imported_at: &str) -> SavedImport {
        store
            .save_import(&desk.project, &batch(desk, report, imported_at))
            .unwrap()
    }

    #[test]
    fn a_report_from_the_future_does_not_hide_later_ones() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        save(
            &mut store,
            &desk,
            &sarif("2099-01-01T00:00:00Z", &[]),
            "2026-01-02T00:00:00Z",
        );
        let real = save(
            &mut store,
            &desk,
            &sarif("2026-01-03T00:00:00Z", &["9.9"]),
            "2026-01-03T01:00:00Z",
        );
        assert_eq!(store.latest_runs(&desk.project.id).unwrap(), real.run_ids);
    }

    #[test]
    fn an_undated_report_that_returns_is_the_latest_again() {
        let desk = desk();
        let mut store = Store::open(&desk.data).unwrap();
        let undated = |scores: &[&str]| {
            let mut report = sarif("2026-01-01T00:00:00Z", scores);
            report["runs"][0]
                .as_object_mut()
                .unwrap()
                .remove("invocations");
            report
        };
        let bad = save(
            &mut store,
            &desk,
            &undated(&["9.9"]),
            "2026-01-01T00:00:00Z",
        );
        save(&mut store, &desk, &undated(&[]), "2026-01-02T00:00:00Z");
        let again = save(
            &mut store,
            &desk,
            &undated(&["9.9"]),
            "2026-01-03T00:00:00Z",
        );
        assert!(again.duplicate);
        assert_eq!(again.run_ids, bad.run_ids);
        assert_eq!(store.latest_runs(&desk.project.id).unwrap(), bad.run_ids);
        let run = store.load_run(&desk.project.id, &bad.run_ids[0]).unwrap();
        assert_eq!(
            run.run().imported_at,
            "2026-01-01T00:00:00Z".parse().unwrap()
        );
    }

    #[test]
    fn retention_leaves_other_projects_and_passports_alone() {
        let mine = desk();
        let theirs = Desk {
            data: mine.data.clone(),
            ..desk()
        };
        let mut store = Store::open(&mine.data).unwrap();
        let old = "2026-01-02T00:00:00Z";
        let kept = save(
            &mut store,
            &mine,
            &sarif("2026-01-01T00:00:00Z", &["9.1"]),
            old,
        );
        save(
            &mut store,
            &theirs,
            &sarif("2026-01-01T00:00:00Z", &["9.1"]),
            old,
        );
        let now = "2026-06-01T00:00:00Z".parse().unwrap();
        let cutoff = Some(now);
        let snapshot = store
            .create_snapshot(&mine.project.id, kept.run_ids.into_iter().collect(), now)
            .unwrap();
        let item = ReleaseItem {
            project: mine.project.clone(),
            expected: crate::review::ExpectedRevision {
                revision: crate::model::Revision::new(
                    &"a".repeat(40),
                    crate::model::RevisionConfidence::UserStated,
                )
                .unwrap(),
                source: crate::model::RevisionSource::UserStated,
            },
            snapshot: snapshot.id().clone(),
            baseline: None,
            policy: crate::policy::Policy::named("security"),
            evaluation: None,
            scope: None,
        };
        store
            .create_passport("v1", "production", &[item], now, false)
            .unwrap();
        assert_eq!(
            store.delete_history(&mine.project.id, cutoff).unwrap(),
            DeletionPreview::default()
        );
        assert_eq!(store.history(&theirs.project.id).unwrap().len(), 1);
    }

    #[test]
    fn an_evaluation_ignores_decisions_made_after_it() {
        let desk = desk();
        let project = &desk.project.id;
        let mut store = Store::open(&desk.data).unwrap();
        let time = |text: &str| text.parse::<Timestamp>().unwrap();
        let saved = save(
            &mut store,
            &desk,
            &sarif("2026-01-01T00:00:00Z", &["8"]),
            "2026-01-01T00:00:00Z",
        );
        let run = store.load_run(project, &saved.run_ids[0]).unwrap();
        for (day, disposition) in [
            (1, crate::model::Disposition::Acknowledged),
            (3, crate::model::Disposition::Open),
        ] {
            let new = NewDecision {
                run: &run,
                finding_key: &run.findings()[0].key.value,
                disposition,
                rationale: "",
                actor: "me",
                created_at: time(&format!("2026-01-0{day}T01:00:00Z")),
                expires_at: None,
            };
            store.decide(project, &new).unwrap();
        }
        let at = |day: &str| store.decisions_at(project, time(day)).unwrap();
        let disposition = |day: &str| at(day).values().next().map(|d| d.disposition);
        assert_eq!(disposition("2026-01-01T00:00:00Z"), None);
        assert_eq!(
            disposition("2026-01-02T00:00:00Z"),
            Some(crate::model::Disposition::Acknowledged)
        );
        assert_eq!(
            disposition("2026-01-04T00:00:00Z"),
            Some(crate::model::Disposition::Open)
        );
    }

    #[test]
    fn a_fix_stays_verified_only_while_the_evidence_holds() {
        let desk = desk();
        let project = &desk.project.id;
        let mut store = Store::open(&desk.data).unwrap();
        let time = |text: &str| text.parse::<Timestamp>().unwrap();
        let import = |store: &mut Store, day: u8, scores: &[&str]| {
            let at = format!("2026-01-{day:02}T00:00:00Z");
            let mut report = sarif(&at, scores);
            report["runs"][0]["tool"]["driver"]["rules"] = json!([{"id": "R0"}]);
            save(store, &desk, &report, &at).run_ids.remove(0)
        };
        let first = import(&mut store, 1, &["8"]);
        let run = store.load_run(project, &first).unwrap();
        let key = &run.findings()[0].key.value;
        let mark = |store: &mut Store, disposition, day: u8| {
            let new = NewDecision {
                run: &run,
                finding_key: key,
                disposition,
                rationale: "checked",
                actor: "me",
                created_at: time(&format!("2026-01-{day:02}T01:00:00Z")),
                expires_at: None,
            };
            store.decide(project, &new)
        };
        let fixed = crate::model::Disposition::VerifiedFixed;
        let count = |store: &Store| {
            let filter = FindingFilter {
                disposition: Some(fixed),
                limit: 10,
                ..FindingFilter::default()
            };
            store.search(&filter).unwrap().total
        };
        assert!(mark(&mut store, fixed, 1).is_err());
        mark(&mut store, crate::model::Disposition::Acknowledged, 1).unwrap();
        store
            .connection
            .execute(
                "UPDATE decisions SET disposition = 'verified_fixed',
                    record = json_set(record, '$.disposition', 'verified_fixed')",
                [],
            )
            .unwrap();
        assert_eq!(count(&store), 0);
        let clean = import(&mut store, 2, &[]);
        assert_eq!(count(&store), 0);
        assert_eq!(mark(&mut store, fixed, 2).unwrap().confirmed_by, [clean]);
        assert_eq!(count(&store), 1);
        import(&mut store, 3, &["8"]);
        assert_eq!(count(&store), 0);
        import(&mut store, 4, &[]);
        assert_eq!(count(&store), 0);
        mark(&mut store, fixed, 4).unwrap();
        assert_eq!(count(&store), 2);
    }

    #[test]
    fn a_database_from_before_assessments_opens_without_made_up_history() {
        let desk = desk();
        let project = &desk.project.id;
        let mut store = Store::open_with(&desk.data, &migrations::MIGRATIONS[..7]).unwrap();
        let day = "2026-01-02T00:00:00Z";
        let saved = save(&mut store, &desk, &sarif(day, &["9.1"]), day);
        let before = store.load_run(project, &saved.run_ids[0]).unwrap();
        drop(store);
        let store = Store::open(&desk.data).unwrap();
        assert_eq!(store.load_run(project, &saved.run_ids[0]).unwrap(), before);
        assert_eq!(before.compared(), None);
        assert_eq!(store.assessed_scopes(project).unwrap(), [""; 0]);
        assert_eq!(store.latest_assessment(project, "project").unwrap(), None);
        let now: Timestamp = "2026-01-03T00:00:00Z".parse().unwrap();
        let day = jiff::SignedDuration::from_hours(24);
        assert_eq!(store.monitoring(project, now, day).unwrap(), []);
        assert!(store.feeds(now, day).unwrap().is_empty());
        let backups = desk.data.read_dir().unwrap().filter(|file| {
            let name = file.as_ref().unwrap().file_name();
            name.to_string_lossy().ends_with(".v7.bak")
        });
        assert_eq!(backups.count(), 1);
    }

    #[test]
    fn records_from_before_the_upgrade_stay_readable_and_unverified() {
        let desk = desk();
        let project = &desk.project;
        let mut store = Store::open_with(&desk.data, &migrations::MIGRATIONS[..4]).unwrap();
        let early = "2026-01-02T00:00:00Z";
        let saved = save(
            &mut store,
            &desk,
            &sarif("2099-01-01T00:00:00Z", &["9.1"]),
            early,
        );
        let evidence = crate::model::DeploymentEvidence {
            project_id: project.id.clone(),
            environment: SafeText::new("production"),
            target: crate::model::DeploymentTarget::Artifact(SafeText::new("app:1")),
            includes: vec![],
            occurred_at: early.parse().unwrap(),
            status: crate::model::DeploymentStatus::Succeeded,
            provider: SafeText::new("ci"),
            link: None,
            attestation: None,
        };
        store.add_deployment(&evidence).unwrap();
        let passport = json!({"schema_version": 1, "id": "pass-1", "release": {"text": "v1"},
            "environment": {"text": "production"}, "generated_at": early, "ready": true,
            "statement": "s", "projects": [{"project_id": project.id, "name": {"text": "web"},
                "decision": {"verdict": "pass", "policy": "default-1", "max_age_hours": 24,
                    "evaluated_at": early, "expected_revision": "a", "snapshot": "snap-1",
                    "baseline": null, "evidence": [], "violations": [], "gaps": []},
                "coverage_gaps": [], "exceptions": [], "deployment": "deployed",
                "deployed_target": null, "deployed_at": null, "deployment_provider": null,
                "deployment_link": null, "fixes": [], "blockers": []}]});
        store
            .connection
            .execute(
                "INSERT INTO passports (id, record) VALUES ('pass-1', ?1)",
                [passport.to_string()],
            )
            .unwrap();
        store
            .connection
            .execute_batch(
                "UPDATE runs SET record = json_remove(record, '$[0].attestation'), order_ms = 4000000000000;
                 UPDATE deployments SET record = json_remove(record, '$.attestation');",
            )
            .unwrap();
        drop(store);

        let mut store = Store::open(&desk.data).unwrap();
        let run = store.load_run(&project.id, &saved.run_ids[0]).unwrap();
        assert_eq!(
            crate::trust::provenance(run.run(), &Default::default()),
            crate::model::Provenance::Unknown
        );
        assert_eq!(store.deployments(&project.id).unwrap(), [evidence]);
        let old = store.passport("pass-1").unwrap();
        assert!(old.ready && !old.projects[0].deployment_verified);
        let shown = crate::release::to_markdown(&old);
        assert!(shown.contains("recorded before policies and evidence origin were stored"));
        let next = save(
            &mut store,
            &desk,
            &sarif("2026-01-03T00:00:00Z", &[]),
            "2026-01-03T01:00:00Z",
        );
        assert_eq!(store.latest_runs(&project.id).unwrap(), next.run_ids);
    }
}
