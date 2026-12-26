use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    context::ProjectContext,
    evidence::Evidence,
    model::{Category, Completeness, Revision, RunId, RunStatus},
};

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScanState {
    Checked,
    Unconfirmed,
    Incomplete,
    Failed,
    NotScanned,
    NothingToCheck,
}

impl ScanState {
    pub fn of(evidence: &Evidence) -> Self {
        if evidence.run().status == RunStatus::Failed {
            return Self::Failed;
        }
        match evidence.coverage().first().map(|row| row.completeness) {
            Some(Completeness::Complete) => Self::Checked,
            Some(Completeness::Partial) => Self::Incomplete,
            Some(Completeness::Failed) => Self::Failed,
            _ => Self::Unconfirmed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanCheck {
    pub category: Category,
    pub tool: Option<String>,
    pub scope: String,
    pub state: ScanState,
    pub detail: Option<String>,
    pub checked: Option<u64>,
    pub skipped: Option<u64>,
    pub run_id: Option<RunId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRecord {
    pub scanned_at: Timestamp,
    pub revision: Option<Revision>,
    pub has_changes: Option<bool>,
    pub checks: Vec<ScanCheck>,
    #[serde(default)]
    pub context: ProjectContext,
}
