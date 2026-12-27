//! Read saved Doctor results without starting the CLI or an HTTP server.
//! Opening the data directory initializes or migrates its local database.
//! Use a blocking worker when calling from an async desktop application.
mod live;
mod report;
mod saved;
#[cfg(feature = "scan")]
mod scan;
mod types;

pub use doctor_core::{
    Error, Result,
    assessment::{Assessment, Freshness, ScopeCoverage, UnitResult, UnitState, UnitTotals},
    crosscheck::{
        Agreement, Alignment, Compared, ComparedPackage, Crosscheck, Difference, DifferenceKind,
        Identities, ReportedState, SharedInput,
    },
    data_info::DataAge,
    detect::{Excluded, FixState, Gap, Issue, State, UnreadAdvisory, UnreadReason},
    evidence::Counts,
    feed::{Attempt, AttemptOutcome},
    inventory::{LockEntry, PackageSource},
    model::{
        AdvisoryData, Category, DependencyUse, Disposition, FindingId, Origin, Provenance,
        Severity, SeveritySource,
    },
    plan::{Step, StepKind, Target, TargetSource},
    policy::Policy,
    review::{Cause, Change, Reason, Verdict},
    saved::{ChangedInput, DataEvent, Delays, Outcome, OutcomeCounts, Transition},
    scan::ScanState,
    store::Monitoring,
    tool_run::{Diagnostic, DiagnosticCode, ToolOutcome, ToolRun},
};
use doctor_core::{
    model::ProjectId,
    store::{FindingFilter, NewDecision, Store},
};
#[cfg(feature = "scan")]
pub use scan::*;
use std::path::{Path, PathBuf};
pub use types::*;

pub struct Choice<'a> {
    pub disposition: Disposition,
    pub reason: &'a str,
    pub actor: &'a str,
    pub expires_at: Option<jiff::Timestamp>,
}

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
        report::projects(&self.store, jiff::Timestamp::now())
    }

    /// Return saved evidence and recalculate coverage at the current time.
    pub fn report(&self, id: &str) -> Result<Report> {
        report::project(&self.store, id, jiff::Timestamp::now())
    }

    pub fn default_data_dir() -> Option<PathBuf> {
        doctor_core::store::default_data_dir()
    }

    pub fn decide(&mut self, project: &str, finding: &str, choice: &Choice<'_>) -> Result<()> {
        let project = ProjectId::parse(project)?;
        let mut runs = self.store.latest_runs(&project)?;
        if choice.disposition == Disposition::VerifiedFixed {
            let earlier = self.store.search(&FindingFilter {
                project: Some(project.clone()),
                finding_id: Some(finding.into()),
                limit: 1,
                ..Default::default()
            })?;
            runs.extend(earlier.rows.into_iter().map(|row| row.run_id));
        }
        for id in runs {
            let run = self.store.load_run(&project, &id)?;
            let mut findings = run.findings().iter();
            let Some(found) = findings.find(|known| known.id.as_str() == finding) else {
                continue;
            };
            let decision = NewDecision {
                run: &run,
                finding_key: &found.key.value,
                disposition: choice.disposition,
                rationale: choice.reason,
                actor: choice.actor,
                created_at: jiff::Timestamp::now(),
                expires_at: choice.expires_at,
            };
            return self.store.decide(&project, &decision).map(|_| ());
        }
        Err(Error::NotFound(
            "The latest results do not have this finding",
        ))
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
