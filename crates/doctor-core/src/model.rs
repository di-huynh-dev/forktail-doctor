use std::{collections::BTreeSet, path::PathBuf};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    installed::Package,
    location::Location,
    remote::{HttpUrl, RemoteUrl},
    text::SafeText,
    trust::Attestation,
};

const MAX_ID_BYTES: usize = 128;

macro_rules! string_ids {
    ($($name:ident),+ $(,)?) => {$(
        #[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            pub fn parse(raw: &str) -> Result<Self> {
                Self::try_from(raw.to_string())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(raw: String) -> Result<Self> {
                if is_valid_id(&raw) {
                    Ok(Self(raw))
                } else {
                    Err(Error::InvalidRecord(concat!(stringify!($name), " is not a valid ID")))
                }
            }
        }
    )+};
}

string_ids!(
    ProjectId,
    WorkspaceId,
    RunId,
    FindingId,
    DecisionId,
    SnapshotId,
    SourceId,
    TrustedKeyId,
    EvaluationId,
    ScopeId,
);

fn is_valid_id(raw: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

macro_rules! record_enums {
    ($($name:ident { $($variant:ident),+ $(,)? })+) => {$(
        #[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        #[non_exhaustive]
        pub enum $name { $($variant),+ }
    )+};
}

record_enums! {
    Category { SourceSecurity, Secrets, Dependencies, Container, Infrastructure, CodeQuality, Unknown }
    Severity { Critical, High, Medium, Low, Info, Unknown }
    Completeness { Complete, Partial, Failed, Unknown }
    RunStatus { Complete, Partial, Failed }
    RevisionConfidence { UserStated, ProducerReported }
    Provenance { Unknown, UserStated, ProducerReported, Verified }
    RevisionSource { UserStated, CiContext }
    Disposition { Open, Acknowledged, AcceptedRisk, FalsePositive, VerifiedFixed }
    JobState { Queued, Running, Completed, Partial, Failed, Cancelled }
    FixStage { FixProposed, Merged, VerifiedInBuild, VerifiedInEnvironment }
    KeyStrength { Strong, Weak }
    Relationship { Root, Direct, Transitive, Unknown }
    DeploymentStatus { Pending, Succeeded, Failed, RolledBack }
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DependencyUse {
    Runtime,
    Development,
    #[default]
    Unknown,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Origin {
    #[default]
    Imported,
    Provider,
    Doctor,
}

impl Severity {
    pub(crate) fn from_score(score: f64) -> Self {
        match score {
            s if s >= 9.0 => Self::Critical,
            s if s >= 7.0 => Self::High,
            s if s >= 4.0 => Self::Medium,
            s if s > 0.0 => Self::Low,
            _ => Self::Info,
        }
    }
}

impl Category {
    pub fn name(self) -> &'static str {
        match self {
            Self::SourceSecurity => "source_security",
            Self::Secrets => "secrets",
            Self::Dependencies => "dependencies",
            Self::Container => "container",
            Self::Infrastructure => "infrastructure",
            Self::CodeQuality => "code_quality",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StoredRevision")]
pub struct Revision {
    id: String,
    confidence: RevisionConfidence,
}

#[derive(Deserialize)]
struct StoredRevision {
    id: String,
    confidence: RevisionConfidence,
}

impl TryFrom<StoredRevision> for Revision {
    type Error = Error;

    fn try_from(stored: StoredRevision) -> Result<Self> {
        Self::new(&stored.id, stored.confidence)
    }
}

impl Revision {
    pub fn new(id: &str, confidence: RevisionConfidence) -> Result<Self> {
        if !matches!(id.len(), 40 | 64) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidRecord(
                "a revision must be a full commit hash of 40 or 64 hexadecimal digits",
            ));
        }
        Ok(Self {
            id: id.to_ascii_lowercase(),
            confidence,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn confidence(&self) -> RevisionConfidence {
        self.confidence
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Producer {
    pub name: SafeText,
    pub version: Option<SafeText>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryData {
    pub source: SafeText,
    pub revision: Option<SafeText>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub published_at: Option<Timestamp>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub acquired_at: Option<Timestamp>,
    #[serde(default = "unknown_provenance")]
    pub metadata: Provenance,
}

fn unknown_provenance() -> Provenance {
    Provenance::Unknown
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    pub id: ProjectId,
    pub workspace_id: WorkspaceId,
    pub name: SafeText,
    #[serde(skip)]
    pub approved_root: PathBuf,
    pub remotes: Vec<RemoteUrl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub id: RunId,
    pub project_id: ProjectId,
    pub scope: SafeText,
    pub revision: Option<Revision>,
    pub producer: Producer,
    pub ruleset: Option<SafeText>,
    pub observed_at: Option<Timestamp>,
    pub imported_at: Timestamp,
    pub status: RunStatus,
    #[serde(default)]
    pub attestation: Option<Attestation>,
    #[serde(default)]
    pub origin: Origin,
    #[serde(default)]
    pub input_sha256: Option<String>,
    #[serde(default)]
    pub data: Option<AdvisoryData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<crate::inventory::InventorySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_run: Option<crate::tool_run::ToolRun>,
    #[serde(default)]
    pub scope_is_exact: bool,
    #[serde(default)]
    pub titles_are_checked: bool,
}

pub fn scope_name(raw: &str) -> Result<SafeText> {
    if raw.trim().is_empty() {
        return Err(Error::InvalidRecord(
            "a scope name cannot be blank. Give it a name, or leave out --scope to use project",
        ));
    }
    SafeText::exact(raw).ok_or(Error::InvalidRecord(
        "a scope name must be kept exactly, together with the part name that a report adds to it. Use at most 8192 bytes, without tabs, line breaks, control characters or web addresses that hold a password or query",
    ))
}

impl Finding {
    pub(crate) fn hide_title(&mut self) -> bool {
        let is_shown = self.title != self.rule_id;
        self.title = self.rule_id.clone();
        is_shown
    }
}

impl Run {
    pub fn age_at(&self, now: Timestamp) -> Option<SignedDuration> {
        self.observed_at
            .filter(|observed| *observed <= now)
            .map(|observed| now.duration_since(observed))
    }

    pub fn ordered_at(&self) -> Timestamp {
        self.observed_at
            .filter(|observed| *observed <= self.imported_at)
            .unwrap_or(self.imported_at)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub category: Category,
    pub scope: SafeText,
    pub checked: Option<u64>,
    pub skipped: Option<u64>,
    pub completeness: Completeness,
    pub reasons: Vec<SafeText>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FindingKey {
    pub value: String,
    pub strength: KeyStrength,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SeveritySource {
    AdvisoryDatabase,
    CvssVector,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub key: FindingKey,
    pub rule_id: SafeText,
    pub category: Category,
    pub original_severity: Option<SafeText>,
    pub severity: Severity,
    #[serde(default)]
    pub severity_source: Option<SeveritySource>,
    pub title: SafeText,
    pub location: Option<Location>,
    pub component: Option<SafeText>,
    pub installed_version: Option<SafeText>,
    pub affected_range: Option<SafeText>,
    #[serde(default)]
    pub reported_fixes: Vec<SafeText>,
    #[serde(default)]
    pub advisories: Vec<SafeText>,
    pub reference: Option<HttpUrl>,
    #[serde(default)]
    pub suppressed_by_tool: bool,
    #[serde(default)]
    pub dependency_use: DependencyUse,
    #[serde(default)]
    pub brought_in_by: Option<SafeText>,
}

impl Finding {
    pub fn new(id: FindingId, key: FindingKey, rule_id: SafeText, category: Category) -> Self {
        Self {
            id,
            key,
            title: rule_id.clone(),
            rule_id,
            category,
            original_severity: None,
            severity: Severity::Unknown,
            severity_source: None,
            location: None,
            component: None,
            installed_version: None,
            affected_range: None,
            reported_fixes: Vec::new(),
            advisories: Vec::new(),
            reference: None,
            suppressed_by_tool: false,
            dependency_use: DependencyUse::Unknown,
            brought_in_by: None,
        }
    }

    pub(crate) fn set_package(&mut self, package: &Package) {
        self.installed_version = Some(SafeText::new(&package.version));
        self.dependency_use = package.dependency_use;
        self.brought_in_by = package.brought_in_by.as_deref().map(SafeText::new);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub reference: SafeText,
    pub name: SafeText,
    pub version: Option<SafeText>,
    pub purl: Option<SafeText>,
    pub relationship: Relationship,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<SafeText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::inventory::PackageSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<crate::detect::Gap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub id: DecisionId,
    pub project_id: ProjectId,
    pub finding_key: String,
    pub disposition: Disposition,
    pub rationale: SafeText,
    pub actor: SafeText,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    #[serde(default)]
    pub reviewed: Option<Reviewed>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_by: Vec<RunId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reviewed {
    pub severity: Severity,
    pub instances: usize,
    pub lines: BTreeSet<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DeploymentTarget {
    Revision(Revision),
    Artifact(SafeText),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentEvidence {
    pub project_id: ProjectId,
    pub environment: SafeText,
    pub target: DeploymentTarget,
    #[serde(default)]
    pub includes: Vec<Revision>,
    pub occurred_at: Timestamp,
    pub status: DeploymentStatus,
    pub provider: SafeText,
    pub link: Option<HttpUrl>,
    #[serde(default)]
    pub attestation: Option<Attestation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixStep {
    pub finding_id: FindingId,
    pub rule_id: SafeText,
    pub severity: Severity,
    pub stage: FixStage,
    pub target: Option<DeploymentTarget>,
    pub environment: Option<SafeText>,
    pub occurred_at: Timestamp,
    pub link: Option<HttpUrl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    id: SnapshotId,
    run_ids: BTreeSet<RunId>,
    policy_version: Option<SafeText>,
    evaluated_at: Timestamp,
}

impl Snapshot {
    pub fn new(
        id: SnapshotId,
        run_ids: BTreeSet<RunId>,
        policy_version: Option<SafeText>,
        evaluated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            run_ids,
            policy_version,
            evaluated_at,
        }
    }

    pub fn id(&self) -> &SnapshotId {
        &self.id
    }

    pub fn run_ids(&self) -> &BTreeSet<RunId> {
        &self.run_ids
    }

    pub fn policy_version(&self) -> Option<&SafeText> {
        self.policy_version.as_ref()
    }

    pub fn evaluated_at(&self) -> Timestamp {
        self.evaluated_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ids_and_revisions() {
        assert!(RunId::parse("run-001").is_ok());
        for bad in ["", "a b", "a/b", &"a".repeat(129)] {
            assert!(RunId::parse(bad).is_err());
        }
        let revision = Revision::new(&"AB".repeat(20), RevisionConfidence::UserStated).unwrap();
        assert_eq!(revision.id(), "ab".repeat(20));
        assert!(Revision::new(&"a".repeat(64), RevisionConfidence::UserStated).is_ok());
        for bad in ["main", "d2f4e62", &"g".repeat(40)] {
            assert!(Revision::new(bad, RevisionConfidence::UserStated).is_err());
        }
    }

    #[test]
    fn a_decision_holds_no_evidence_fields() {
        let decision = Decision {
            id: DecisionId::parse("d1").unwrap(),
            project_id: ProjectId::parse("p1").unwrap(),
            finding_key: "k1".into(),
            disposition: Disposition::Acknowledged,
            rationale: SafeText::new("tracked"),
            actor: SafeText::new("reviewer"),
            created_at: "2026-01-02T00:00:00Z".parse().unwrap(),
            expires_at: None,
            reviewed: None,
            confirmed_by: Vec::new(),
        };
        let json = serde_json::to_value(&decision).unwrap();
        let mut keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "actor",
                "created_at",
                "disposition",
                "expires_at",
                "finding_key",
                "id",
                "project_id",
                "rationale",
                "reviewed"
            ]
        );
    }

    #[test]
    fn an_exported_project_hides_its_root() {
        let project = Project {
            id: ProjectId::parse("p1").unwrap(),
            workspace_id: WorkspaceId::parse("w1").unwrap(),
            name: SafeText::new("acme"),
            approved_root: "/home/someone/acme".into(),
            remotes: vec![],
        };
        assert!(!serde_json::to_string(&project).unwrap().contains("someone"));
    }
}
