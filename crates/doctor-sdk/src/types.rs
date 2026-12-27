use std::collections::BTreeMap;

use crate::{
    AdvisoryData, Assessment, Attempt, Category, Change, ChangedInput, Counts, Crosscheck, DataAge,
    Delays, DependencyUse, Disposition, Excluded, FindingId, FixState, Freshness, Monitoring,
    Origin, Outcome, OutcomeCounts, Policy, Provenance, Reason, ScanState, Severity,
    SeveritySource, Step, Transition, Verdict,
};
use jiff::Timestamp;
use serde::Serialize;

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct ProjectList {
    pub schema_version: u64,
    pub projects: Vec<ProjectSummary>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct ProjectSummary {
    // Latest report per producer and scope, including set-aside items.
    pub reported: Option<Counts>,
    pub set_aside: Option<usize>,
    pub counted: Vec<CountedReport>,
    pub coverage: Vec<CoverageRow>,
    pub saved: Vec<SavedCheck>,
    pub id: String,
    pub name: String,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub checked_at: Option<Timestamp>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct Project {
    pub id: String,
    pub name: String,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u64,
    pub project: Project,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub checked_at: Option<Timestamp>,
    pub revision: Option<String>,
    pub has_uncommitted_changes: Option<bool>,
    // A null category has no evidence. The total counts open findings only.
    pub summary: BTreeMap<String, Option<Counts>>,
    pub set_aside: usize,
    pub counted: Vec<CountedReport>,
    pub steps: Vec<Step>,
    pub coverage: Vec<CoverageRow>,
    pub assessment: Assessment,
    pub coverage_policy: Policy,
    pub gate: Option<Gate>,
    pub saved: Vec<SavedCheck>,
    pub crosschecks: Vec<Crosscheck>,
    pub monitoring: Vec<Monitoring>,
    pub history: Vec<Event>,
    pub history_is_shortened: bool,
    pub findings: Vec<FindingRow>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct Gate {
    pub verdict: Verdict,
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub evaluated_at: Timestamp,
    pub revision: String,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Default, Serialize)]
pub struct Changes {
    pub new: usize,
    pub reopened: usize,
    pub still_reported: usize,
    pub absent_in_comparable: usize,
    pub resolved: usize,
    pub no_longer_reported: usize,
    pub data_changed: usize,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct CountedReport {
    pub run_id: String,
    pub tool: String,
    pub scope: String,
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub at: Timestamp,
    pub state: ScanState,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct Event {
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub at: Timestamp,
    pub is_scan: bool,
    pub revision: Option<String>,
    pub tools: Vec<String>,
    pub gaps: Option<usize>,
    pub changes: Option<Changes>,
    pub reported: Counts,
    pub counted: Vec<CountedReport>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    Excluded,
    NotEvaluated,
    #[serde(untagged)]
    Scan(ScanState),
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct CoverageRow {
    pub run_id: Option<String>,
    pub category: Category,
    pub tool: Option<String>,
    pub scope: Option<String>,
    pub state: CoverageState,
    pub data: Option<AdvisoryData>,
    pub data_freshness: Option<Freshness>,
    pub data_gaps: Vec<Reason>,
    pub next_actions: Vec<&'static str>,
    pub detail: Option<String>,
    pub checked: Option<u64>,
    pub skipped: Option<u64>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub at: Option<Timestamp>,
    pub is_old: bool,
    pub origin: Option<Origin>,
    pub scope_state: Option<CoverageState>,
    pub scope_note: Option<String>,
    pub scope_reasons: Vec<Reason>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    IgnoredByTool,
    #[serde(untagged)]
    Decision(Disposition),
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct FindingRow {
    pub id: FindingId,
    pub review_key: String,
    pub category: Category,
    pub tool: String,
    pub scope: String,
    pub severity: Severity,
    pub reported_level: Option<String>,
    pub severity_source: Option<SeveritySource>,
    pub rule: String,
    pub title: String,
    pub package: Option<String>,
    pub installed: Option<String>,
    pub affected: Option<String>,
    pub fixes: Vec<String>,
    pub fix: Option<FixState>,
    pub advisories: Vec<String>,
    #[serde(rename = "use")]
    pub usage: DependencyUse,
    pub brought_in_by: Option<String>,
    pub place: Option<String>,
    pub reference: Option<String>,
    pub is_open: bool,
    pub status: FindingStatus,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub marked_fixed_at: Option<Timestamp>,
    pub reason: Option<String>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub expires_at: Option<Timestamp>,
    pub change: Option<Change>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub first_reported: Option<Timestamp>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentState {
    Fresh,
    Stale,
    UnknownAge,
    Incomplete,
    Unavailable,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct SavedCheck {
    pub scope: String,
    pub state: AssessmentState,
    pub is_enabled: bool,
    pub reasons: Vec<Reason>,
    pub next_actions: Vec<&'static str>,
    pub details: Option<SavedDetails>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Serialize)]
pub struct SavedDetails {
    pub run_id: String,
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub assessed_at: Timestamp,
    pub is_reassessment: bool,
    pub revision: Option<String>,
    pub matcher: String,
    pub parser: Option<String>,
    pub source: String,
    pub snapshot_id: String,
    pub is_current_snapshot: bool,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub published_at: Option<Timestamp>,
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub acquired_at: Timestamp,
    pub metadata: Provenance,
    pub is_complete_snapshot: bool,
    pub age: DataAge,
    pub delays: Delays,
    pub counts: OutcomeCounts,
    pub excluded: Excluded,
    pub unresolved: Vec<Outcome>,
    pub unresolved_total: usize,
    pub changed_inputs: Vec<ChangedInput>,
    pub transitions: Vec<Transition>,
    pub transitions_total: usize,
    pub last_failed_refresh: Option<Attempt>,
}
