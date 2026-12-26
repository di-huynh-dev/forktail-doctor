//! Read saved Doctor results without starting the CLI or an HTTP server.
//! Opening the data directory initializes or migrates its local database.
//! Use a blocking worker when calling from an async desktop application.
mod live;
mod report;
mod types;

use doctor_core::store::Store;
pub use doctor_core::{
    Error, Result,
    assessment::{Assessment, Freshness, ScopeCoverage, UnitResult, UnitState, UnitTotals},
    evidence::Counts,
    model::{AdvisoryData, Category, DependencyUse, Disposition, FindingId, Origin, Severity},
    plan::{Step, StepKind, Target, TargetSource},
    policy::Policy,
    review::{Change, Reason, Verdict},
    scan::ScanState,
};
use std::path::Path;
pub use types::*;

pub struct Doctor {
    store: Store,
}

impl Doctor {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            store: Store::open(data_dir.as_ref())?,
        })
    }

    /// Resolve the same local repository identifier as the CLI without registering it.
    pub fn project_id(path: impl AsRef<Path>) -> Result<String> {
        Ok(Store::describe_project(path.as_ref())?.id.as_str().into())
    }

    pub fn projects(&self) -> Result<ProjectList> {
        report::projects(&self.store)
    }

    /// Return saved evidence and recalculate coverage at the current time.
    pub fn report(&self, id: &str) -> Result<Report> {
        report::project(&self.store, id, jiff::Timestamp::now())
    }

    pub fn report_for_path(&self, path: impl AsRef<Path>) -> Result<Report> {
        self.report(&Self::project_id(path)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn looking_up_an_unknown_project_does_not_register_it() {
        let dir = tempfile::tempdir().unwrap();
        let doctor = Doctor::open(dir.path().join("data")).unwrap();
        assert!(matches!(
            doctor.report_for_path(dir.path()),
            Err(Error::NotFound(_))
        ));
        assert!(doctor.projects().unwrap().projects.is_empty());
    }
}
