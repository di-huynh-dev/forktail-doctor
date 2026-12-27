use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashSet},
    sync::Arc,
};

use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    detect::FixState,
    installed::Versions,
    inventory::Inventory,
    model::{
        Category, Completeness, Component, Coverage, Finding, Origin, Run, RunStatus, Severity,
        SeveritySource,
    },
    schema::SCHEMA_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum Warning {
    SkippedInput,
    RevisionUnknown,
    ObservedTimeUnknown,
    ObservedTimeInFuture,
    CoverageUnknown,
    ProducerFailed,
    UnsafeLocation,
    TextTruncated,
    SkipCountUnknown,
    SuppressedByTool,
    ResultsExcluded,
    TitlesHidden,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub info: u64,
    pub unknown: u64,
}

impl Counts {
    pub fn from_findings<'a>(findings: impl Iterator<Item = &'a Finding>) -> Counts {
        Self::from_severities(findings.map(|finding| finding.severity))
    }

    pub fn from_severities(severities: impl Iterator<Item = Severity>) -> Counts {
        let mut counts = Counts::default();
        for severity in severities {
            *match severity {
                Severity::Critical => &mut counts.critical,
                Severity::High => &mut counts.high,
                Severity::Medium => &mut counts.medium,
                Severity::Low => &mut counts.low,
                Severity::Info => &mut counts.info,
                Severity::Unknown => &mut counts.unknown,
            } += 1;
        }
        counts
    }

    pub(crate) fn add(&mut self, other: Self) {
        self.critical += other.critical;
        self.high += other.high;
        self.medium += other.medium;
        self.low += other.low;
        self.info += other.info;
        self.unknown += other.unknown;
    }

    pub(crate) fn from_ranks(ranks: impl IntoIterator<Item = (usize, u64)>) -> Self {
        let mut counts = Self::default();
        for (rank, total) in ranks {
            let slot = match rank {
                0 => &mut counts.critical,
                1 => &mut counts.high,
                2 => &mut counts.medium,
                3 => &mut counts.low,
                4 => &mut counts.info,
                _ => &mut counts.unknown,
            };
            *slot += total;
        }
        counts
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EvidenceDraft {
    pub run: Run,
    pub coverage: Vec<Coverage>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub components: Vec<Component>,
    #[serde(default)]
    pub warnings: BTreeSet<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "EvidenceDraft")]
pub struct Evidence {
    schema_version: u64,
    run: Run,
    coverage: Vec<Coverage>,
    findings: Vec<Finding>,
    components: Vec<Component>,
    warnings: BTreeSet<Warning>,
    counts: Counts,
    #[serde(skip)]
    compared: Option<Arc<Compared>>,
    #[serde(skip)]
    installed: Option<Arc<Versions>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compared {
    pub inventory: Arc<Inventory>,
    pub unresolved: BTreeSet<(Option<String>, Option<String>)>,
}

impl TryFrom<EvidenceDraft> for Evidence {
    type Error = Error;

    fn try_from(draft: EvidenceDraft) -> Result<Self> {
        Self::new(draft)
    }
}

fn severity_source(run: &Run, finding: &Finding) -> Option<SeveritySource> {
    let is_report = run.origin == Origin::Imported && finding.original_severity.is_some();
    finding
        .severity_source
        .or(is_report.then_some(SeveritySource::Tool))
}

impl Evidence {
    pub fn severity_source(&self, finding: &Finding) -> Option<SeveritySource> {
        severity_source(&self.run, finding)
    }

    pub fn fix_state(&self, finding: &Finding) -> Option<FixState> {
        if !finding.reported_fixes.is_empty() {
            return Some(FixState::Available);
        }
        let is_known = self.run.origin == Origin::Doctor && finding.severity_source.is_some();
        is_known.then_some(FixState::Unavailable)
    }

    pub fn new(draft: EvidenceDraft) -> Result<Self> {
        let EvidenceDraft {
            mut run,
            coverage,
            mut findings,
            components,
            mut warnings,
        } = draft;
        let mut ids = HashSet::new();
        if !findings.iter().all(|finding| ids.insert(&finding.id)) {
            return Err(Error::InvalidRecord(
                "a run has two findings with the same ID",
            ));
        }
        for finding in &mut findings {
            finding.severity_source = severity_source(&run, finding);
            if finding.category == Category::Secrets {
                finding.title = finding.rule_id.clone();
                finding.component = None;
            }
        }
        findings.sort_by(compare);
        warnings.extend(derive_warnings(&run, &coverage, &findings));
        if run.status == RunStatus::Complete && !is_fully_covered(&coverage) {
            run.status = RunStatus::Partial;
        }
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            counts: Counts::from_ranks(
                findings
                    .iter()
                    .map(|finding| (finding.severity as usize, 1)),
            ),
            run,
            coverage,
            findings,
            components,
            warnings,
            compared: None,
            installed: None,
        })
    }

    pub(crate) fn with_compared(self, compared: Compared) -> Self {
        Self {
            compared: Some(Arc::new(compared)),
            ..self
        }
    }

    pub(crate) fn with_installed(self, installed: Option<Arc<Versions>>) -> Self {
        Self { installed, ..self }
    }

    pub(crate) fn installed(&self) -> Option<&Arc<Versions>> {
        self.installed.as_ref()
    }

    pub(crate) fn versions_of(&self, name: &str) -> Option<Vec<Option<&str>>> {
        if let Some(compared) = &self.compared {
            return Some(compared.inventory.versions_of(name).collect());
        }
        let installed = self.installed.as_ref()?;
        let versions = installed.get(name).into_iter().flatten();
        Some(versions.map(|version| Some(version.as_str())).collect())
    }

    pub fn compared(&self) -> Option<&Compared> {
        self.compared.as_deref()
    }

    pub fn run(&self) -> &Run {
        &self.run
    }

    pub fn coverage(&self) -> &[Coverage] {
        &self.coverage
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn components(&self) -> &[Component] {
        &self.components
    }

    pub fn warnings(&self) -> &BTreeSet<Warning> {
        &self.warnings
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }
}

fn compare(a: &Finding, b: &Finding) -> Ordering {
    fn key(finding: &Finding) -> impl Ord + '_ {
        let path = finding.location.as_ref().map(|location| &location.path);
        let line = finding.location.as_ref().and_then(|location| location.line);
        (
            finding.severity,
            path.is_none(),
            path,
            line.is_none(),
            line,
            &finding.id,
        )
    }
    key(a).cmp(&key(b))
}

fn has_skipped_input(row: &Coverage) -> bool {
    row.skipped.is_some_and(|skipped| skipped > 0)
}

fn is_fully_covered(coverage: &[Coverage]) -> bool {
    !coverage.is_empty()
        && coverage
            .iter()
            .all(|row| row.completeness == Completeness::Complete && !has_skipped_input(row))
}

fn derive_warnings(run: &Run, coverage: &[Coverage], findings: &[Finding]) -> BTreeSet<Warning> {
    let any_row = |wanted| coverage.iter().any(|row| row.completeness == wanted);
    [
        (
            Warning::SkippedInput,
            coverage.iter().any(has_skipped_input),
        ),
        (Warning::RevisionUnknown, run.revision.is_none()),
        (Warning::ObservedTimeUnknown, run.observed_at.is_none()),
        (
            Warning::ObservedTimeInFuture,
            run.observed_at
                .is_some_and(|observed| observed > run.imported_at),
        ),
        (
            Warning::CoverageUnknown,
            coverage.is_empty() || any_row(Completeness::Unknown),
        ),
        (
            Warning::ProducerFailed,
            run.status == RunStatus::Failed || any_row(Completeness::Failed),
        ),
        (
            Warning::SuppressedByTool,
            findings.iter().any(|finding| finding.suppressed_by_tool),
        ),
        (
            Warning::TextTruncated,
            findings.iter().any(|finding| finding.title.is_truncated()),
        ),
    ]
    .into_iter()
    .filter_map(|(warning, applies)| applies.then_some(warning))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{location::*, model::*, text::SafeText};

    fn draft() -> EvidenceDraft {
        EvidenceDraft {
            run: Run {
                id: RunId::parse("run-001").unwrap(),
                project_id: ProjectId::parse("p1").unwrap(),
                scope: SafeText::new("repository"),
                revision: Some(
                    Revision::new(&"a".repeat(40), RevisionConfidence::UserStated).unwrap(),
                ),
                producer: Producer {
                    name: SafeText::new("acme-scan"),
                    version: None,
                },
                ruleset: None,
                observed_at: Some("2026-01-02T00:00:00Z".parse().unwrap()),
                imported_at: "2026-06-01T00:00:00Z".parse().unwrap(),
                status: RunStatus::Complete,
                attestation: None,
                origin: Origin::Imported,
                input_sha256: None,
                data: None,
                inventory: None,
                lockfile_digest: None,
                tool_run: None,
                scope_is_exact: true,
                titles_are_checked: true,
            },
            coverage: vec![Coverage {
                category: Category::SourceSecurity,
                scope: SafeText::new("repository"),
                checked: Some(3),
                skipped: Some(0),
                completeness: Completeness::Complete,
                reasons: vec![],
            }],
            findings: vec![],
            components: vec![],
            warnings: BTreeSet::new(),
        }
    }

    fn finding(id: &str, severity: Severity, path: Option<&str>, line: Option<u32>) -> Finding {
        let key = FindingKey {
            value: id.to_string(),
            strength: KeyStrength::Strong,
        };
        let mut finding = Finding::new(
            FindingId::parse(id).unwrap(),
            key,
            SafeText::new("rule-1"),
            Category::SourceSecurity,
        );
        finding.severity = severity;
        finding.title = SafeText::new("Rule title");
        finding.location = path.map(|p| Location {
            path: RelativePath::parse(p).unwrap(),
            line,
        });
        finding
    }

    #[test]
    fn derives_partial_status_and_warnings_for_the_walkthrough_sample() {
        let mut d = draft();
        d.run.revision = None;
        d.coverage[0] = Coverage {
            checked: None,
            skipped: Some(1),
            completeness: Completeness::Partial,
            ..d.coverage[0].clone()
        };
        d.findings = vec![finding("f1", Severity::High, Some("a.rs"), Some(1))];
        let e = Evidence::new(d).unwrap();
        assert_eq!(e.run().status, RunStatus::Partial);
        assert_eq!(
            e.counts(),
            Counts {
                high: 1,
                ..Counts::default()
            }
        );
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(
            json["warnings"],
            serde_json::json!(["SKIPPED_INPUT", "REVISION_UNKNOWN"])
        );
        assert_eq!(json["schema_version"], 1);
    }

    #[test]
    fn never_reports_complete_without_complete_coverage() {
        assert_eq!(
            Evidence::new(draft()).unwrap().run().status,
            RunStatus::Complete
        );
        let mut empty = draft();
        empty.coverage.clear();
        let e = Evidence::new(empty).unwrap();
        assert_eq!(e.run().status, RunStatus::Partial);
        assert!(e.warnings().contains(&Warning::CoverageUnknown));
        let mut failed = draft();
        failed.run.status = RunStatus::Failed;
        let e = Evidence::new(failed).unwrap();
        assert_eq!(e.run().status, RunStatus::Failed);
        assert!(e.warnings().contains(&Warning::ProducerFailed));
    }

    #[test]
    fn age_comes_from_observation_not_import() {
        let now = "2026-06-01T00:00:01Z".parse().unwrap();
        let mut d = draft();
        assert_eq!(d.run.age_at(now).unwrap().as_hours(), 150 * 24);
        d.run.observed_at = None;
        assert_eq!(d.run.age_at(now), None);
        assert!(
            Evidence::new(d.clone())
                .unwrap()
                .warnings()
                .contains(&Warning::ObservedTimeUnknown)
        );
        d.run.observed_at = Some("2030-01-01T00:00:00Z".parse().unwrap());
        assert_eq!(d.run.age_at(now), None);
        assert!(
            Evidence::new(d)
                .unwrap()
                .warnings()
                .contains(&Warning::ObservedTimeInFuture)
        );
    }

    #[test]
    fn orders_by_severity_path_line_and_id() {
        let mut d = draft();
        d.findings = vec![
            finding("g", Severity::Unknown, Some("a.rs"), Some(1)),
            finding("f", Severity::High, None, None),
            finding("e", Severity::High, Some("b.rs"), Some(1)),
            finding("d", Severity::High, Some("a.rs"), None),
            finding("c", Severity::High, Some("a.rs"), Some(10)),
            finding("b", Severity::High, Some("a.rs"), Some(9)),
            finding("a", Severity::High, Some("a.rs"), Some(9)),
            finding("z", Severity::Critical, Some("z.rs"), Some(1)),
        ];
        let e = Evidence::new(d).unwrap();
        let ids: Vec<_> = e.findings().iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["z", "a", "b", "c", "d", "e", "f", "g"]);
    }

    #[test]
    fn reduces_secret_findings_to_rule_and_location() {
        let mut d = draft();
        let mut f = finding("f1", Severity::High, Some("a.env"), Some(3));
        f.category = Category::Secrets;
        f.title = SafeText::new("found FORKTAIL-FAKE-SECRET-7f3a");
        f.component = Some(SafeText::new("FORKTAIL-FAKE-SECRET-7f3a"));
        d.findings = vec![f];
        let e = Evidence::new(d).unwrap();
        assert_eq!(e.findings()[0].title.as_str(), "rule-1");
        assert_eq!(e.findings()[0].location.as_ref().unwrap().line, Some(3));
        assert!(!serde_json::to_string(&e).unwrap().contains("FAKE-SECRET"));
    }

    #[test]
    fn rejects_duplicate_finding_ids() {
        let mut d = draft();
        d.findings = vec![
            finding("a", Severity::Low, None, None),
            finding("a", Severity::High, None, None),
        ];
        assert!(matches!(Evidence::new(d), Err(Error::InvalidRecord(_))));
    }

    #[test]
    fn flags_truncated_titles() {
        let mut d = draft();
        let mut f = finding("a", Severity::Low, None, None);
        f.title = SafeText::new(&"a".repeat(9000));
        d.findings = vec![f];
        assert!(
            Evidence::new(d)
                .unwrap()
                .warnings()
                .contains(&Warning::TextTruncated)
        );
    }
}
