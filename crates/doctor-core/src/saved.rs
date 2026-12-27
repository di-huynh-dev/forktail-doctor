use std::collections::{BTreeSet, HashMap, HashSet};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    Result,
    detect::{Assessed, Detection, Excluded, Gap, Issue, MATCHER, State, UnreadAdvisory},
    evidence::{Evidence, EvidenceDraft},
    feed::AdvisorySnapshot,
    identity::{FindingIds, digest_text},
    inventory::{Inventory, InventorySummary, LockEntry, PackageSource},
    model::{
        Category, Completeness, Coverage, DependencyUse, Finding, FindingId, FindingKey,
        KeyStrength, Origin, Producer, ProjectId, Relationship, Revision, Run, RunId, RunStatus,
        Severity,
    },
    policy::Policy,
    review::{Cause, Change, Reason, dependency_gaps},
    text::SafeText,
};

pub const PRODUCER: &str = "Forktail Doctor";

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub name: Option<String>,
    pub version: Option<String>,
    pub dependency_use: DependencyUse,
    pub relationship: Relationship,
    pub state: State,
    pub gap: Option<Gap>,
    #[serde(default)]
    pub gaps: Vec<Gap>,
    #[serde(default)]
    pub is_complete: Option<bool>,
    #[serde(default)]
    pub instance: Option<String>,
    #[serde(default)]
    pub raw_version: Option<String>,
    #[serde(default)]
    pub source: Option<PackageSource>,
    #[serde(default)]
    pub source_host: Option<String>,
    #[serde(default)]
    pub entries: Vec<LockEntry>,
    pub issues: Vec<Issue>,
    #[serde(default)]
    pub unread: Vec<UnreadAdvisory>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeCounts {
    pub components: usize,
    pub assessed: usize,
    pub affected: usize,
    pub not_affected: usize,
    pub unresolved: usize,
    #[serde(default)]
    pub incomplete: usize,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DataEvent {
    Added,
    Corrected,
    Withdrawn,
    Omitted,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    pub finding_id: FindingId,
    #[cfg_attr(feature = "bindings", ts(skip))]
    pub finding_key: String,
    pub title: SafeText,
    pub severity: Severity,
    pub rule: SafeText,
    pub package: Option<SafeText>,
    pub version: Option<SafeText>,
    pub change: Change,
    pub causes: Vec<Cause>,
    pub data_event: Option<DataEvent>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ChangedInput {
    Inventory,
    AdvisoryData,
    Matcher,
    Policy,
    Parser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAssessment {
    pub id: RunId,
    pub project_id: ProjectId,
    pub scope: SafeText,
    pub revision: Option<Revision>,
    pub assessed_at: Timestamp,
    pub is_reassessment: bool,
    pub matcher: String,
    pub policy_version: u32,
    pub snapshot: AdvisorySnapshot,
    pub inventory: InventorySummary,
    pub fingerprint: String,
    pub counts: OutcomeCounts,
    pub excluded: Excluded,
    pub previous: Option<RunId>,
    pub changed_inputs: Vec<ChangedInput>,
    pub transitions: Vec<Transition>,
    pub rows: Vec<Outcome>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Delays {
    pub publication_to_acquisition_seconds: Option<i64>,
    pub acquisition_to_assessment_seconds: i64,
}

impl From<Assessed> for Outcome {
    fn from(row: Assessed) -> Self {
        Self {
            name: row.name,
            version: row.version,
            dependency_use: row.dependency_use,
            relationship: row.relationship,
            state: row.state,
            gap: row.gap,
            gaps: row.gaps,
            is_complete: Some(row.is_complete),
            instance: row.instance,
            raw_version: row.raw_version,
            source: row.source,
            source_host: row.source_host,
            entries: row.entries,
            issues: row.details,
            unread: row.unread,
        }
    }
}

impl Outcome {
    pub fn has_gap(&self) -> bool {
        self.state == State::Unresolved || self.gap.is_some() || self.is_complete == Some(false)
    }
}

impl OutcomeCounts {
    pub(crate) fn of(found: &Detection) -> Self {
        Self {
            components: found.components,
            assessed: found.affected + found.not_affected,
            affected: found.affected,
            not_affected: found.not_affected,
            unresolved: found.unresolved,
            incomplete: found.incomplete,
        }
    }
}

impl SavedAssessment {
    pub fn delays(&self) -> Delays {
        let seconds = |from: Timestamp, to: Timestamp| to.duration_since(from).as_secs();
        let snapshot = &self.snapshot;
        Delays {
            publication_to_acquisition_seconds: snapshot
                .published_at
                .map(|published| seconds(published, snapshot.acquired_at)),
            acquisition_to_assessment_seconds: seconds(snapshot.acquired_at, self.assessed_at),
        }
    }

    pub(crate) fn fill(&mut self, inventory: &Inventory) {
        let known: HashSet<_> = self
            .rows
            .iter()
            .map(|row| (row.name.clone(), row.version.clone(), row.instance.clone()))
            .collect();
        let mut added = HashSet::new();
        for item in &inventory.components {
            let key = (
                item.name.clone(),
                item.version.clone(),
                item.instance.clone(),
            );
            if known.contains(&key) || !added.insert(key) {
                continue;
            }
            self.rows.push(Outcome {
                name: item.name.clone(),
                version: item.version.clone(),
                dependency_use: item.dependency_use,
                relationship: item.relationship,
                state: State::NotAffected,
                gap: None,
                gaps: Vec::new(),
                is_complete: Some(true),
                instance: item.instance.clone(),
                raw_version: item.raw_version.clone(),
                source: item.source,
                source_host: item.source_host.clone(),
                entries: item.entries.clone(),
                issues: Vec::new(),
                unread: Vec::new(),
            });
        }
        self.rows.sort_by(|a, b| {
            (a.state, &a.name, &a.version, a.source, &a.entries)
                .cmp(&(b.state, &b.name, &b.version, b.source, &b.entries))
        });
    }
}

pub(crate) fn is_from_another_matcher(run: &Run) -> bool {
    let is_own = run.origin == Origin::Doctor && run.producer.name.as_str() == PRODUCER;
    is_own && run.ruleset.as_ref().map(SafeText::as_str) != Some(MATCHER)
}

pub fn limits_of(evidence: &Evidence, now: Timestamp, policy: &Policy) -> Vec<Reason> {
    let run = evidence.run();
    let is_partial = run.status != RunStatus::Complete;
    let is_old = |limit: SignedDuration| run.age_at(now).is_none_or(|age| age > limit);
    [
        is_partial.then_some(Reason::CoverageIncomplete),
        is_old(policy.max_age()).then_some(Reason::Stale),
    ]
    .into_iter()
    .chain(dependency_gaps(run, now, policy))
    .flatten()
    .collect()
}

pub fn eligibility(evidence: &Evidence, now: Timestamp, policy: &Policy) -> Vec<Reason> {
    let is_unbound = evidence.run().revision.is_none();
    let unbound = is_unbound.then_some(Reason::RevisionUnknown);
    unbound
        .into_iter()
        .chain(limits_of(evidence, now, policy))
        .collect()
}

pub(crate) struct Subject<'a> {
    pub id: RunId,
    pub project_id: ProjectId,
    pub scope: SafeText,
    pub revision: Option<Revision>,
    pub inventory: &'a Inventory,
    pub snapshot: &'a AdvisorySnapshot,
    pub now: Timestamp,
}

fn component(name: &str) -> String {
    format!("pkg:npm/{}", name.replacen('@', "%40", 1))
}

type EarlierKeys<'a> = HashMap<(&'a str, &'a str), BTreeSet<&'a str>>;

fn earlier_keys(previous: Option<&Evidence>) -> EarlierKeys<'_> {
    let mut keys = EarlierKeys::new();
    for finding in previous.into_iter().flat_map(Evidence::findings) {
        let Some(package) = &finding.component else {
            continue;
        };
        for id in &finding.advisories {
            let known = keys.entry((package.as_str(), id.as_str())).or_default();
            known.insert(&finding.key.value);
        }
    }
    keys
}

fn key_of(
    issue: &Issue,
    package: &str,
    version: &str,
    earlier: &EarlierKeys<'_>,
    used: &mut HashSet<(String, String)>,
) -> FindingKey {
    let ids = issue.ids.iter();
    let kept: BTreeSet<_> = ids
        .filter_map(|id| earlier.get(&(package, id.as_str())))
        .flatten()
        .map(|key| (*key).to_owned())
        .collect();
    let own = digest_text([PRODUCER, &issue.rule, package]);
    let mut choices = kept.into_iter().chain([own.clone()]);
    let value = choices
        .find(|key| used.insert((key.clone(), version.to_owned())))
        .unwrap_or(own);
    FindingKey {
        value,
        strength: KeyStrength::Strong,
    }
}

fn findings(found: &Detection, previous: Option<&Evidence>) -> Result<Vec<Finding>> {
    let mut ids = FindingIds::default();
    let mut used = HashSet::new();
    let earlier = earlier_keys(previous);
    let mut findings = Vec::new();
    for row in found.rows.iter().filter(|row| row.state == State::Affected) {
        let package = component(row.name.as_deref().unwrap_or_default());
        let version = row.version.as_deref().unwrap_or_default();
        for issue in &row.details {
            let key = key_of(issue, &package, version, &earlier, &mut used);
            let rule = SafeText::new(&issue.rule);
            let mut finding = Finding::new(ids.next(&key)?, key, rule, Category::Dependencies);
            finding.title = issue.title.clone();
            finding.severity = issue.severity;
            finding.original_severity = issue.severity_label.clone();
            finding.severity_source = issue.severity_source;
            finding.component = Some(SafeText::new(&package));
            finding.installed_version = Some(SafeText::new(version));
            finding.affected_range = issue.affected_range.clone();
            finding.reported_fixes = issue
                .fixed_in
                .iter()
                .map(|fix| SafeText::new(fix))
                .collect();
            finding.advisories = issue.ids.iter().map(|id| SafeText::new(id)).collect();
            finding.reference = issue.reference.clone();
            finding.dependency_use = row.dependency_use;
            finding.brought_in_by = row.brought_in_by.as_deref().map(SafeText::new);
            findings.push(finding);
        }
    }
    Ok(findings)
}

fn coverage(subject: &Subject<'_>, found: &Detection) -> Coverage {
    let gaps = [
        (
            found.components == 0,
            "The lockfile lists no packages".to_owned(),
        ),
        (
            found.unresolved > 0,
            format!("Packages that could not be compared: {}", found.unresolved),
        ),
        (
            found.incomplete > found.unresolved,
            format!(
                "Affected packages with another advisory that could not be read: {}",
                found.incomplete.saturating_sub(found.unresolved)
            ),
        ),
        (
            found.missing_edges,
            "Some dependencies lack exact lockfile entries".to_owned(),
        ),
        (
            found.workspace,
            "Workspace membership is unknown".to_owned(),
        ),
        (
            !subject.snapshot.is_complete,
            "The advisory snapshot is described as incomplete".to_owned(),
        ),
    ];
    let reasons: Vec<_> = gaps
        .into_iter()
        .filter_map(|(applies, reason)| applies.then(|| SafeText::new(&reason)))
        .collect();
    Coverage {
        category: Category::Dependencies,
        scope: subject.scope.clone(),
        checked: Some((found.affected + found.not_affected) as u64),
        skipped: Some(found.unresolved as u64),
        completeness: if reasons.is_empty() {
            Completeness::Complete
        } else {
            Completeness::Partial
        },
        reasons,
    }
}

pub(crate) fn evidence(
    subject: &Subject<'_>,
    found: &Detection,
    previous: Option<&Evidence>,
) -> Result<Evidence> {
    let summary = &subject.inventory.summary;
    Evidence::new(EvidenceDraft {
        run: Run {
            id: subject.id.clone(),
            project_id: subject.project_id.clone(),
            scope: subject.scope.clone(),
            revision: subject.revision.clone(),
            producer: Producer {
                name: SafeText::new(PRODUCER),
                version: Some(SafeText::new(env!("CARGO_PKG_VERSION"))),
            },
            ruleset: Some(SafeText::new(MATCHER)),
            observed_at: Some(subject.now),
            imported_at: subject.now,
            status: RunStatus::Complete,
            attestation: None,
            origin: Origin::Doctor,
            input_sha256: Some(subject.snapshot.sha256.clone()),
            data: Some(subject.snapshot.data()),
            inventory: Some(summary.clone()),
            lockfile_digest: None,
            tool_run: None,
            scope_is_exact: true,
            titles_are_checked: true,
        },
        coverage: vec![coverage(subject, found)],
        findings: findings(found, previous)?,
        components: Vec::new(),
        warnings: BTreeSet::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_stored_result_without_provenance_opens_as_unknown() {
        let old = json!({
            "name": "left", "version": "1.0.0", "dependency_use": "runtime",
            "relationship": "direct", "state": "affected", "gap": null,
            "issues": [{"rule": "GHSA-1", "ids": ["GHSA-1"], "title": SafeText::new("Bad input"),
                "severity": "high", "severity_label": SafeText::new("HIGH"), "affected_range": SafeText::new(">=0"),
                "fix": "unavailable", "fixed_in": [], "reference": null}]
        });
        let row: Outcome = serde_json::from_value(old).unwrap();
        assert_eq!((row.source, row.is_complete), (None, None));
        assert_eq!(row.issues[0].severity_source, None);
        assert!(!row.has_gap() && row.entries.is_empty());
    }
}
