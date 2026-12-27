use jiff::Timestamp;
use rusqlite::types::Value;
use serde::Serialize;

use crate::{
    Result,
    model::{Category, DependencyUse, Disposition, Finding, ProjectId, RunId, Severity},
    store::{HIDES_TITLES, Store, damaged_record, storage_error, stored_name},
    text::SafeText,
};

pub(super) const LATEST_RUNS: &str = "SELECT id FROM (SELECT id, tool, scope,
    ROW_NUMBER() OVER (PARTITION BY project_id, tool, scope ORDER BY order_ms DESC, import_seq DESC, run_index) AS age
    FROM runs WHERE project_id = ?1) WHERE age = 1";
const LATEST_OF_EVERY_PROJECT: &str = "SELECT id FROM (SELECT id,
    ROW_NUMBER() OVER (PARTITION BY project_id, tool, scope ORDER BY order_ms DESC, import_seq DESC, run_index) AS age
    FROM runs) WHERE age = 1";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilter {
    pub project: Option<ProjectId>,
    pub run: Option<RunId>,
    pub latest_only: bool,
    pub revision: Option<String>,
    pub tool: Option<String>,
    pub category: Option<Category>,
    pub severity: Option<Severity>,
    pub dependency_use: Option<DependencyUse>,
    pub finding_id: Option<String>,
    pub disposition: Option<Disposition>,
    pub now: Timestamp,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingRow {
    pub project_id: ProjectId,
    pub run_id: RunId,
    pub tool: SafeText,
    pub scope: SafeText,
    pub revision: Option<String>,
    pub disposition: Disposition,
    pub finding: Finding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingPage {
    pub total: u64,
    pub unknown_severity: u64,
    pub rows: Vec<FindingRow>,
}

impl Store {
    pub fn search(&self, filter: &FindingFilter) -> Result<FindingPage> {
        let mut conditions = vec!["1 = 1".to_string()];
        let mut values: Vec<Value> = Vec::new();
        let mut require = |condition: &str, value: String| {
            conditions.push(condition.to_string());
            values.push(Value::Text(value));
        };
        if let Some(project) = &filter.project {
            require("f.project_id = ?", project.as_str().to_string());
        }
        if let Some(run) = &filter.run {
            require("f.run_id = ?", run.as_str().to_string());
        }
        if let Some(revision) = &filter.revision {
            require("r.revision = ?", revision.to_ascii_lowercase());
        }
        if let Some(tool) = &filter.tool {
            require("r.tool = ? COLLATE NOCASE", tool.clone());
        }
        if let Some(category) = &filter.category {
            require("f.category = ?", stored_name(category)?);
        }
        if let Some(wanted) = &filter.dependency_use {
            require(
                "COALESCE(json_extract(f.record, '$.dependency_use'), 'unknown') = ?",
                stored_name(wanted)?,
            );
            require("f.category = ?", stored_name(&Category::Dependencies)?);
        }
        if let Some(id) = &filter.finding_id {
            require("f.id = ?", id.clone());
        }
        let disposition_now = format!(
            "COALESCE((SELECT CASE WHEN d.expires_ms <= {} THEN 'open'
                WHEN d.disposition = 'verified_fixed' AND (json_extract(d.record, '$.confirmed_by') IS NULL
                    OR EXISTS (SELECT 1 FROM findings again JOIN runs later ON later.id = again.run_id
                        WHERE again.project_id = f.project_id AND again.key = f.key
                            AND (later.order_ms > unixepoch(json_extract(d.record, '$.created_at'), 'subsec') * 1000
                                OR later.id IN ({LATEST_OF_EVERY_PROJECT})))) THEN 'open'
                ELSE d.disposition END FROM decisions d
                WHERE d.project_id = f.project_id AND d.finding_key = f.key ORDER BY d.seq DESC LIMIT 1), 'open')",
            filter.now.as_millisecond()
        );
        if let Some(disposition) = &filter.disposition {
            require(&format!("{disposition_now} = ?"), stored_name(disposition)?);
        }
        if let Some(severity) = filter.severity {
            conditions.push(format!("f.severity = {}", severity as i64));
        }
        if filter.latest_only {
            conditions.push(format!("f.run_id IN ({LATEST_OF_EVERY_PROJECT})"));
        }
        let source = format!(
            "FROM findings f JOIN runs r ON r.id = f.run_id WHERE {}",
            conditions.join(" AND ")
        );
        let (total, unknown_severity) = self
            .connection
            .query_row(
                &format!(
                    "SELECT COUNT(*), COALESCE(SUM(f.severity = {}), 0) {source}",
                    Severity::Unknown as i64
                ),
                rusqlite::params_from_iter(&values),
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(storage_error)?;
        let mut statement = self
            .connection
            .prepare(&format!(
                "SELECT f.project_id, f.run_id, r.tool, r.scope, r.revision, f.record, {disposition_now}, {HIDES_TITLES} {source}
                 ORDER BY f.severity, f.project_id, f.no_path, f.path, f.no_line, f.line, f.id, f.run_id
                 LIMIT {} OFFSET {}",
                filter.limit, filter.offset
            ))
            .map_err(storage_error)?;
        let rows = statement
            .query_map(rusqlite::params_from_iter(&values), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, bool>(7)?,
                ))
            })
            .map_err(storage_error)?
            .map(|row| {
                let (project, run, tool, scope, revision, record, disposition, hides_title) =
                    row.map_err(storage_error)?;
                let mut finding: Finding = serde_json::from_str(&record).map_err(damaged_record)?;
                if hides_title {
                    finding.hide_title();
                }
                Ok(FindingRow {
                    project_id: ProjectId::parse(&project).map_err(damaged_record)?,
                    run_id: RunId::parse(&run).map_err(damaged_record)?,
                    tool: SafeText::new(&tool),
                    scope: SafeText::new(&scope),
                    revision,
                    disposition: serde_json::from_value(disposition.into())
                        .map_err(damaged_record)?,
                    finding,
                })
            })
            .collect::<Result<_>>()?;
        Ok(FindingPage {
            total,
            unknown_severity,
            rows,
        })
    }
}
