use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ToolOutcome {
    NothingReported,
    FindingsReported,
    NoPackages,
    EndedWithError,
    Failed,
    Unknown,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DiagnosticCode {
    MissingCache,
    UnreadableAdvisory,
    UnreadableFile,
    Other,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    #[serde(default)]
    pub ecosystem: Option<String>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRun {
    pub adapter: String,
    pub exit_code: Option<i32>,
    pub outcome: ToolOutcome,
    pub lists_all_packages: Option<bool>,
    pub ecosystems: Option<BTreeSet<String>>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ToolOutcome {
    pub fn problem(self) -> Option<&'static str> {
        match self {
            Self::NoPackages => Some("The tool found no packages to check"),
            Self::EndedWithError => Some("The tool ended with an error, so its report can be cut"),
            Self::Failed => Some("The tool did not finish its check"),
            Self::NothingReported | Self::FindingsReported | Self::Unknown => None,
        }
    }
}

impl Diagnostic {
    pub fn describe(&self) -> String {
        let what = match self.code {
            DiagnosticCode::MissingCache => "The tool had no advisory data",
            DiagnosticCode::UnreadableAdvisory => "The tool could not read some advisories",
            DiagnosticCode::UnreadableFile => "The tool could not read a file",
            DiagnosticCode::Other => "The tool reported another problem",
        };
        match &self.ecosystem {
            Some(ecosystem) => format!("{what} for {ecosystem}"),
            None => what.to_owned(),
        }
    }
}
