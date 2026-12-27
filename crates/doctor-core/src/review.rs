use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    assessment::{Assessment, ExpectedScope, UnitResult, UnitState, assess, is_allowed},
    evidence::{Compared, Evidence},
    model::{
        Category, Completeness, Decision, Disposition, Finding, FindingId, KeyStrength, Provenance,
        Reviewed, Revision, RevisionSource, RunId, RunStatus, Severity, SnapshotId, TrustedKeyId,
    },
    policy::{Policy, PolicyRecord, SECURITY_CATEGORIES},
    saved::is_from_another_matcher,
    text::SafeText,
    trust,
    yarn_lock::is_in_range,
};

pub fn check_decision(decision: &Decision) -> Result<()> {
    let needs_reason = matches!(
        decision.disposition,
        Disposition::AcceptedRisk | Disposition::FalsePositive | Disposition::VerifiedFixed
    );
    if needs_reason && decision.rationale.as_str().trim().is_empty() {
        return Err(Error::InvalidRecord("this decision needs a reason"));
    }
    match decision.expires_at {
        None if decision.disposition == Disposition::AcceptedRisk => Err(Error::InvalidRecord(
            "an accepted risk needs an expiry date",
        )),
        Some(expiry) if expiry <= decision.created_at => Err(Error::InvalidRecord(
            "the expiry date must be in the future",
        )),
        _ => Ok(()),
    }
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Change {
    New,
    Reopened,
    Worsened,
    Persistent,
    AbsentFromComparable,
    NoLongerMatched,
    Unverified,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Cause {
    Inventory,
    AdvisoryData,
    Matcher,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum Reason {
    NewCritical,
    ReopenedCritical,
    ReviewRequired,
    SeverityUnknown,
    ExceptionExpired,
    AmbiguousMatch,
    PolicyUnavailable,
    NoEvidence,
    EvidenceNotVerified,
    ExpectedRevisionNotVerified,
    RunFailed,
    CoverageIncomplete,
    RevisionUnknown,
    WrongRevision,
    ObservedTimeUnknown,
    Stale,
    RequiredCategoryMissing,
    ToolMissing,
    ReportsDisagree,
    RulesetChanged,
    RulesetUnknown,
    ExpectedUnitMissing,
    ExpectedUnitIncomplete,
    RequiredCategoryNotDeclared,
    AdvisoryDataStale,
    AdvisoryDataUnknown,
    InventoryIncomplete,
    AdvisoryDataChanged,
    AssessmentNotAllowed,
}

pub fn next_action(code: Reason) -> &'static str {
    match code {
        Reason::NewCritical | Reason::ReopenedCritical => {
            "Fix the issue, run the tool again and import the new report, or record an accepted risk with decide"
        }
        Reason::ReviewRequired => "Look at the finding and record a decision with decide",
        Reason::SeverityUnknown => {
            "Look at the finding, because the tool gave no severity, and record a decision with decide"
        }
        Reason::ExceptionExpired => "Fix the issue or record a new decision with decide",
        Reason::AmbiguousMatch => {
            "Look at the finding in both reports, because it cannot be matched with certainty, and record a decision with decide"
        }
        Reason::PolicyUnavailable => {
            "Use a policy that this version of Forktail Doctor supports, or update it"
        }
        Reason::NoEvidence => "Import a report that this policy covers",
        Reason::EvidenceNotVerified => {
            "Import the report with a signed statement from a key you added with trust add"
        }
        Reason::ExpectedRevisionNotVerified => "Use --revision-from-ci inside the CI job",
        Reason::RunFailed => "Fix the tool error, run the tool again and import the new report",
        Reason::CoverageIncomplete => {
            "Check what the tool skipped or did not confirm, then run it again or state what you know when importing"
        }
        Reason::RevisionUnknown => "Import the report again with --revision",
        Reason::WrongRevision => "Run the tool on the expected revision and import that report",
        Reason::ObservedTimeUnknown => {
            "Import the report again with --observed-at and the time the tool ran"
        }
        Reason::Stale => "Run the tool again and import the new report",
        Reason::RequiredCategoryMissing => "Run a tool for this category and import its report",
        Reason::ToolMissing => {
            "Run the tool that the baseline used and import its report, or choose a new baseline"
        }
        Reason::ReportsDisagree => {
            "Compare the reports. If they cover different parts, import each one with its own --scope"
        }
        Reason::RulesetChanged => {
            "Review the new results, then choose a new baseline made with the same rules"
        }
        Reason::RulesetUnknown => "Import the reports with --ruleset so they can be compared",
        Reason::ExpectedUnitMissing => {
            "Import a report for this scope, or exclude it with a reason in scope set"
        }
        Reason::ExpectedUnitIncomplete => {
            "Run the tool again for this scope until it finishes without gaps, then import the report"
        }
        Reason::InventoryIncomplete => {
            "Review the manifest and lockfile for missing or unsupported dependencies, then import a report with a complete inventory"
        }
        Reason::AdvisoryDataStale => {
            "Obtain a new report based on current advisory data. Importing the old report again does not renew it"
        }
        Reason::AdvisoryDataChanged => {
            "Nothing to fix here, but do not record this as a fix. The advisory data changed while the affected version stayed installed"
        }
        Reason::AssessmentNotAllowed => {
            "Import a report from an audit tool, or allow assessments by Doctor for this scope with scope set --allow-assessment"
        }
        Reason::AdvisoryDataUnknown => {
            "Check the advisory revision, publication and acquisition times against the report observation time"
        }
        Reason::RequiredCategoryNotDeclared => {
            "Add a part of this category with scope set --unit, together with the parts declared now, or use a policy that does not require it"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedFinding {
    pub change: Change,
    pub run_id: RunId,
    pub tool: SafeText,
    pub scope: SafeText,
    pub finding: Finding,
    pub ambiguous: bool,
    pub reason: Option<Reason>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<Cause>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diff {
    pub findings: Vec<ChangedFinding>,
}

pub(crate) type Slot<'a> = (&'a str, &'a str);

pub(crate) fn slot(evidence: &Evidence) -> Slot<'_> {
    (
        evidence.run().producer.name.as_str(),
        evidence.run().scope.as_str(),
    )
}

fn by_key(evidence: &Evidence) -> BTreeMap<&str, Vec<&Finding>> {
    let mut keys: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for finding in evidence.findings() {
        keys.entry(finding.key.value.as_str())
            .or_default()
            .push(finding);
    }
    keys
}

impl Reviewed {
    pub fn of(evidence: &Evidence, key: &str) -> Option<Self> {
        let group: Vec<_> = evidence
            .findings()
            .iter()
            .filter(|finding| finding.key.value == key)
            .collect();
        Some(Self {
            severity: group.iter().map(|finding| finding.severity).min()?,
            instances: group.len(),
            lines: lines(&group).collect(),
        })
    }

    fn covers(&self, finding: &Finding, group: &[&Finding]) -> bool {
        let no_worse = finding.severity == self.severity
            || (finding.severity > self.severity && finding.severity != Severity::Unknown);
        let same_place = finding.key.strength == KeyStrength::Strong
            || lines(group).all(|line| self.lines.contains(&line));
        no_worse && group.len() <= self.instances && same_place
    }
}

fn lines(group: &[&Finding]) -> impl Iterator<Item = u32> {
    group
        .iter()
        .filter_map(|finding| finding.location.as_ref()?.line)
}

pub fn open_findings<'a>(
    evidence: &'a Evidence,
    decisions: &HashMap<String, Decision>,
    now: Timestamp,
) -> Vec<&'a Finding> {
    let mut open = Vec::new();
    for (key, group) in by_key(evidence) {
        let decision = decisions.get(key).filter(|decision| {
            matches!(
                decision.disposition,
                Disposition::AcceptedRisk | Disposition::FalsePositive
            ) && decision.expires_at.is_none_or(|expiry| expiry > now)
        });
        let reviewed = decision.and_then(|decision| decision.reviewed.as_ref());
        open.extend(group.iter().copied().filter(|finding| {
            !finding.suppressed_by_tool
                && !reviewed.is_some_and(|reviewed| reviewed.covers(finding, &group))
        }));
    }
    open
}

struct Pairs<'a> {
    kept: Vec<(&'a Finding, Option<&'a Finding>)>,
    gone: Vec<&'a Finding>,
    certain: bool,
}

fn pair<'a>(
    head: &[&'a Finding],
    base: &[&'a Finding],
    can_replace: impl Fn(&Finding, &Finding) -> bool,
) -> Pairs<'a> {
    let mut left: Vec<_> = base.to_vec();
    let mut kept: Vec<(&Finding, Option<&Finding>)> = Vec::new();
    let mut unmatched = Vec::new();
    for finding in head {
        let same = finding.installed_version.as_ref().and_then(|version| {
            left.iter()
                .position(|other| other.installed_version.as_ref() == Some(version))
        });
        match same {
            Some(index) => kept.push((finding, Some(left.remove(index)))),
            None => unmatched.push(*finding),
        }
    }
    let single = head.len() <= 1 && base.len() <= 1;
    let is_apart = |finding: &&Finding| {
        !base.is_empty() && !base.iter().any(|before| can_replace(finding, before))
    };
    let certain = single || unmatched.iter().all(is_apart) && !head.is_empty();
    for finding in unmatched {
        let before = left.iter().position(|before| can_replace(finding, before));
        kept.push((finding, before.map(|index| left.remove(index))));
    }
    Pairs {
        kept,
        gone: left,
        certain,
    }
}

fn is_worse(finding: &Finding, before: &Finding) -> bool {
    finding.severity < before.severity
        && matches!(finding.severity, Severity::Critical | Severity::High)
}

fn why_incomparable(base: &Evidence, head: Option<&Evidence>) -> Option<Reason> {
    let Some(head) = head else {
        return Some(Reason::ToolMissing);
    };
    match head.run().status {
        RunStatus::Failed => Some(Reason::RunFailed),
        RunStatus::Partial => Some(Reason::CoverageIncomplete),
        RunStatus::Complete => ruleset_change(base, head).or_else(|| data_loss(base, head)),
    }
}

fn package_of(finding: &Finding) -> Option<String> {
    let component = finding.component.as_ref()?.as_str();
    let name = component.strip_prefix("pkg:npm/")?;
    Some(name.replacen("%40", "@", 1))
}

fn is_still_affected(finding: &Finding, reported: &[&Finding], head: &Evidence) -> Option<bool> {
    let Some(name) = package_of(finding) else {
        return head.compared().map(|_| true);
    };
    let range = finding.affected_range.as_ref();
    let range = range.filter(|range| !range.is_truncated());
    let versions = head.versions_of(&name)?;
    Some(versions.into_iter().any(|version| {
        let Some(version) = version else {
            return true;
        };
        let is_reported = reported.iter().any(|other| {
            let other = other.installed_version.as_ref();
            other.is_some_and(|other| other.as_str() == version)
        });
        !is_reported
            && range.is_none_or(|range| is_in_range(range.as_str(), version) != Some(false))
    }))
}

fn is_unresolved(finding: &Finding, head: &Compared) -> bool {
    let name = package_of(finding);
    head.unresolved.iter().any(|(other, _)| *other == name)
}

fn is_explained_by_data(
    finding: &Finding,
    reported: &[&Finding],
    base: &Evidence,
    head: &Evidence,
) -> bool {
    if ruleset_change(base, head).is_some() || head.run().status == RunStatus::Failed {
        return false;
    }
    if let (Some(_), Some(compared)) = (base.compared(), head.compared()) {
        return is_still_affected(finding, reported, head) == Some(true)
            && !is_unresolved(finding, compared);
    }
    let digests = [base, head].map(|run| run.run().lockfile_digest.as_ref());
    let is_same_lockfile = digests[0].is_some() && digests[0] == digests[1];
    let is_dependency = finding.category == Category::Dependencies;
    head.run().status == RunStatus::Complete
        && (is_same_lockfile
            || is_dependency && is_still_affected(finding, reported, head) == Some(true))
}

pub(crate) fn stays_installed(key: &str, base: &Evidence, head: &Evidence) -> bool {
    let digests = [base, head].map(|run| run.run().lockfile_digest.as_ref());
    let is_same_lockfile = digests[0].is_some() && digests[0] == digests[1];
    let is_dependency =
        |finding: &&Finding| finding.key.value == key && finding.category == Category::Dependencies;
    let mut findings = base.findings().iter().filter(is_dependency);
    findings.any(|finding| is_same_lockfile || is_still_affected(finding, &[], head) == Some(true))
}

fn can_replace(after: &Finding, before: &Finding, base: &Evidence, head: &Evidence) -> bool {
    let is_listed = |finding: &Finding, run: &Evidence| {
        let name = package_of(finding)?;
        let version = finding.installed_version.as_ref()?.as_str();
        Some(run.versions_of(&name)?.contains(&Some(version)))
    };
    is_listed(after, base) != Some(true) && is_listed(before, head) != Some(true)
}

fn causes(
    change: Change,
    finding: &Finding,
    before: Option<&Finding>,
    base: &Evidence,
    head: &Evidence,
) -> Vec<Cause> {
    let (Some(known), Some(_)) = (base.compared(), head.compared()) else {
        return match change {
            Change::NoLongerMatched => vec![Cause::AdvisoryData],
            _ => Vec::new(),
        };
    };
    let revision = |run: &Evidence| {
        let data = run.run().data.as_ref();
        data.map(|data| (data.source.clone(), data.revision.clone()))
    };
    let from_data = revision(base) != revision(head);
    let from_matcher = base.run().ruleset != head.run().ruleset;
    let from_inventory = match change {
        Change::New | Change::Reopened => {
            let version = finding.installed_version.as_ref().map(SafeText::as_str);
            let name = package_of(finding).unwrap_or_default();
            known
                .inventory
                .versions_of(&name)
                .all(|other| other != version)
        }
        Change::Persistent | Change::Worsened => {
            before.is_some_and(|before| before.installed_version != finding.installed_version)
        }
        Change::AbsentFromComparable => return vec![Cause::Inventory],
        Change::NoLongerMatched => return vec![Cause::AdvisoryData],
        Change::Unverified => return from_matcher.then_some(Cause::Matcher).into_iter().collect(),
    };
    let is_installed_since = before.is_none() && from_inventory;
    let has_new_facts = before.is_none_or(|before| {
        (
            before.severity,
            &before.affected_range,
            &before.reported_fixes,
        ) != (
            finding.severity,
            &finding.affected_range,
            &finding.reported_fixes,
        )
    });
    [
        (from_inventory, Cause::Inventory),
        (
            from_data && has_new_facts && !is_installed_since,
            Cause::AdvisoryData,
        ),
        (
            from_matcher && has_new_facts && !is_installed_since,
            Cause::Matcher,
        ),
    ]
    .into_iter()
    .filter_map(|(applies, cause)| applies.then_some(cause))
    .collect()
}

pub fn diff(base: &[Evidence], head: &[Evidence], seen_before: &HashSet<String>) -> Diff {
    let base_runs: HashMap<_, _> = base.iter().map(|run| (slot(run), run)).collect();
    let head_runs: HashMap<_, _> = head.iter().map(|run| (slot(run), run)).collect();
    let mut findings = Vec::new();
    let mut add = |change, run: &Evidence, finding: &Finding, ambiguous, reason, causes| {
        findings.push(ChangedFinding {
            change,
            run_id: run.run().id.clone(),
            tool: run.run().producer.name.clone(),
            scope: run.run().scope.clone(),
            finding: finding.clone(),
            ambiguous,
            reason,
            causes,
        });
    };
    for run in head {
        let earlier = base_runs.get(&slot(run)).copied();
        let before = earlier.map(by_key);
        for (key, group) in by_key(run) {
            let known = before.as_ref().and_then(|keys| keys.get(key));
            let known = known.map_or(&[][..], Vec::as_slice);
            let pairs = pair(&group, known, |after, before| {
                earlier.is_none_or(|base| can_replace(after, before, base, run))
            });
            for (finding, before) in pairs.kept {
                let change = match before {
                    Some(before) if is_worse(finding, before) => Change::Worsened,
                    Some(_) => Change::Persistent,
                    None if known.is_empty() && seen_before.contains(key) => Change::Reopened,
                    None => Change::New,
                };
                let causes = earlier.map(|base| causes(change, finding, before, base, run));
                let causes = causes.unwrap_or_default();
                add(change, run, finding, !pairs.certain, None, causes);
            }
        }
    }
    for run in base {
        let after = head_runs.get(&slot(run)).copied();
        let incomparable = why_incomparable(run, after);
        let keys = after.map(by_key).unwrap_or_default();
        for (key, group) in by_key(run) {
            let remaining = keys.get(key).map_or(&[][..], Vec::as_slice);
            let pairs = pair(remaining, &group, |later, before| {
                after.is_none_or(|head| can_replace(later, before, run, head))
            });
            let ambiguous = !pairs.certain && !remaining.is_empty();
            for finding in pairs.gone {
                let reason = incomparable.or(ambiguous.then_some(Reason::AmbiguousMatch));
                let by_data =
                    after.is_some_and(|after| is_explained_by_data(finding, remaining, run, after));
                let (change, reason) = match reason {
                    _ if by_data => (Change::NoLongerMatched, Some(Reason::AdvisoryDataChanged)),
                    Some(reason) => (Change::Unverified, Some(reason)),
                    None => (Change::AbsentFromComparable, None),
                };
                let causes = after.map(|after| causes(change, finding, None, run, after));
                let causes = causes.unwrap_or_default();
                add(change, run, finding, ambiguous, reason, causes);
            }
        }
    }
    findings.sort_by(|a, b| {
        (a.change, a.finding.severity, &a.run_id, &a.finding.id).cmp(&(
            b.change,
            b.finding.severity,
            &b.run_id,
            &b.finding.id,
        ))
    });
    Diff { findings }
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Block,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GateReason {
    pub code: Reason,
    pub run_id: Option<RunId>,
    pub finding_id: Option<FindingId>,
    pub rule_id: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub category: Category,
    pub tool: SafeText,
    pub scope: SafeText,
    pub run_id: RunId,
    pub provenance: Provenance,
    pub usable: bool,
    #[serde(default)]
    pub origin: crate::model::Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<crate::inventory::InventorySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<crate::model::AdvisoryData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_freshness: Option<crate::assessment::Freshness>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    pub verdict: Verdict,
    pub policy: Option<PolicyRecord>,
    pub evaluated_at: Timestamp,
    pub expected_revision: String,
    #[serde(default = "user_stated")]
    pub expected_revision_source: RevisionSource,
    #[serde(default)]
    pub checks: Vec<Check>,
    #[serde(default)]
    pub not_covered: Vec<Category>,
    pub snapshot: SnapshotId,
    pub baseline: Option<SnapshotId>,
    pub evidence: Vec<RunId>,
    pub violations: Vec<GateReason>,
    pub gaps: Vec<GateReason>,
    #[serde(default)]
    pub notes: Vec<GateReason>,
    #[serde(default)]
    pub assessment: Option<Assessment>,
}

fn user_stated() -> RevisionSource {
    RevisionSource::UserStated
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedRevision {
    pub revision: Revision,
    pub source: RevisionSource,
}

pub struct GateInput<'a> {
    pub snapshot: SnapshotId,
    pub baseline: Option<SnapshotId>,
    pub head: &'a [Evidence],
    pub base: &'a [Evidence],
    pub rivals: &'a [Evidence],
    pub seen_before: &'a HashSet<String>,
    pub decisions: &'a HashMap<String, Decision>,
    pub trusted_keys: &'a BTreeSet<TrustedKeyId>,
    pub expected: &'a ExpectedRevision,
    pub now: Timestamp,
    pub policy: Option<&'a Policy>,
    pub scope: Option<&'a ExpectedScope>,
}

fn category(evidence: &Evidence) -> Category {
    evidence
        .coverage()
        .first()
        .map_or(Category::Unknown, |row| row.category)
}

pub fn gate(input: &GateInput<'_>) -> GateReport {
    let mut violations = Vec::new();
    let mut gaps = Vec::new();
    let mut checks = Vec::new();
    let mut notes = Vec::new();
    let mut assessment = None;
    let allowed = |runs: &[Evidence]| -> Vec<Evidence> {
        let runs = runs.iter().filter(|run| is_allowed(run, input.scope));
        runs.cloned().collect()
    };
    let (head, base) = (allowed(input.head), allowed(input.base));
    let rivals = allowed(input.rivals);
    match input.policy {
        Some(policy) if policy.is_supported() => {
            let left_out = input
                .head
                .iter()
                .filter(|run| !is_allowed(run, input.scope));
            notes.extend(left_out.map(|run| {
                let run = run.run();
                run_reason(
                    Reason::AssessmentNotAllowed,
                    Some(&run.id),
                    Some(run.scope.to_string()),
                )
            }));
            let input = &GateInput {
                snapshot: input.snapshot.clone(),
                baseline: input.baseline.clone(),
                head: &head,
                base: &base,
                rivals: &rivals,
                ..*input
            };
            evaluate(
                input,
                policy,
                &mut checks,
                &mut violations,
                &mut gaps,
                &mut notes,
            );
            let coverage = crate::assessment::CoverageInput {
                head: input.head,
                expected: Some(input.expected.revision.id()),
                trusted_keys: input.trusted_keys,
                now: input.now,
            };
            let found = assess(input.scope, &coverage, policy);
            gaps.extend(
                found
                    .units
                    .iter()
                    .filter_map(|unit| unit_gap(unit, input.head)),
            );
            if input.scope.is_some() {
                let undeclared = policy
                    .required_categories
                    .iter()
                    .filter(|category| !found.expects(category));
                gaps.extend(undeclared.map(|category| {
                    run_reason(
                        Reason::RequiredCategoryNotDeclared,
                        None,
                        Some(format!(
                            "{} is required, but the declared scope has no part of it to check",
                            category.name()
                        )),
                    )
                }));
            }
            assessment = Some(found);
        }
        policy => gaps.push(run_reason(
            Reason::PolicyUnavailable,
            None,
            policy.map(|policy| format!("{} version {}", policy.name, policy.version)),
        )),
    }
    for list in [&mut violations, &mut gaps, &mut notes] {
        list.sort();
        list.dedup();
    }
    let verdict = if !violations.is_empty() {
        Verdict::Block
    } else if !gaps.is_empty() {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    };
    let covered = |category: &Category| {
        checks
            .iter()
            .any(|check: &Check| check.usable && check.category == *category)
    };
    GateReport {
        verdict,
        policy: input.policy.cloned().map(PolicyRecord::Effective),
        evaluated_at: input.now,
        expected_revision: input.expected.revision.id().to_string(),
        expected_revision_source: input.expected.source,
        not_covered: SECURITY_CATEGORIES
            .into_iter()
            .filter(|category| !covered(category))
            .collect(),
        checks,
        snapshot: input.snapshot.clone(),
        baseline: input.baseline.clone(),
        evidence: input.head.iter().map(|e| e.run().id.clone()).collect(),
        violations,
        gaps,
        notes,
        assessment,
    }
}

fn unit_gap(unit: &UnitResult, head: &[Evidence]) -> Option<GateReason> {
    let code = match unit.state {
        UnitState::Completed | UnitState::Excluded | UnitState::NotEvaluated => return None,
        UnitState::Missing => Reason::ExpectedUnitMissing,
        _ => Reason::ExpectedUnitIncomplete,
    };
    let mut detail = format!("{} in scope {}", unit.category.name(), unit.scope);
    if let Some(note) = &unit.note {
        detail = format!("{detail}. {note}");
    }
    let known: BTreeSet<_> = head
        .iter()
        .flat_map(Evidence::coverage)
        .filter(|row| row.category == unit.category && row.scope != unit.scope)
        .map(|row| row.scope.as_str())
        .collect();
    if unit.state == UnitState::Missing && !known.is_empty() {
        let known: Vec<_> = known.into_iter().collect();
        detail = format!(
            "{detail}. Reports of this category use the scopes {}",
            known.join(", ")
        );
    }
    Some(run_reason(code, unit.runs.first(), Some(detail)))
}

fn evaluate(
    input: &GateInput<'_>,
    policy: &Policy,
    checks: &mut Vec<Check>,
    violations: &mut Vec<GateReason>,
    gaps: &mut Vec<GateReason>,
    notes: &mut Vec<GateReason>,
) {
    let considered = |runs: &[Evidence]| -> Vec<Evidence> {
        runs.iter()
            .filter(|run| policy.considers(category(run)))
            .cloned()
            .collect()
    };
    let head = considered(input.head);
    let base = considered(input.base);
    let mut current = HashSet::new();
    if head.is_empty() {
        gaps.push(run_reason(Reason::NoEvidence, None, None));
    }
    if policy.enforced && input.expected.source != RevisionSource::CiContext {
        gaps.push(run_reason(Reason::ExpectedRevisionNotVerified, None, None));
    }
    for evidence in &head {
        let run = evidence.run();
        let provenance = trust::provenance(run, input.trusted_keys);
        let problems = evidence_problems(evidence, input, policy);
        let is_current = problems
            .iter()
            .all(|(code, _)| matches!(code, Reason::CoverageIncomplete));
        if is_current {
            current.insert(run.id.clone());
        }
        if policy.enforced && provenance != Provenance::Verified {
            gaps.push(run_reason(
                Reason::EvidenceNotVerified,
                Some(&run.id),
                Some(run.producer.name.to_string()),
            ));
        }
        let data_gaps = dependency_gaps(run, input.now, policy);
        for code in data_gaps.into_iter().flatten() {
            gaps.push(run_reason(code, Some(&run.id), Some(run.scope.to_string())));
        }
        let is_trusted = !policy.enforced || provenance == Provenance::Verified;
        for row in evidence.coverage() {
            checks.push(Check {
                category: row.category,
                tool: run.producer.name.clone(),
                scope: row.scope.clone(),
                run_id: run.id.clone(),
                provenance,
                origin: run.origin,
                inventory: run.inventory.clone(),
                data: run.data.clone(),
                data_freshness: run
                    .data
                    .as_ref()
                    .map(|d| d.freshness(input.now, run.observed_at, policy.max_age())),
                usable: is_trusted
                    && data_gaps.iter().all(Option::is_none)
                    && problems.is_empty()
                    && row.completeness == Completeness::Complete,
            });
        }
        gaps.extend(
            problems
                .into_iter()
                .map(|(code, detail)| run_reason(code, Some(&run.id), detail)),
        );
    }
    for category in &policy.required_categories {
        if !checks.iter().any(|check| check.category == *category) {
            gaps.push(run_reason(
                Reason::RequiredCategoryMissing,
                None,
                Some(category.name().into()),
            ));
        }
    }
    let head_slots: HashSet<_> = head.iter().map(slot).collect();
    for run in base.iter().filter(|run| !head_slots.contains(&slot(run))) {
        gaps.push(run_reason(
            Reason::ToolMissing,
            Some(&run.run().id),
            Some(run.run().producer.name.to_string()),
        ));
    }
    for run in &base {
        let after = head.iter().find(|other| slot(other) == slot(run));
        let detail = Some(run.run().producer.name.to_string());
        match after.and_then(|after| ruleset_change(run, after)) {
            Some(code @ Reason::RulesetChanged) => {
                gaps.push(run_reason(code, Some(&run.run().id), detail));
            }
            Some(code) => notes.push(run_reason(code, Some(&run.run().id), detail)),
            None => {}
        }
    }
    let groups: HashMap<_, _> = head
        .iter()
        .flat_map(|run| {
            by_key(run)
                .into_iter()
                .map(|(key, group)| ((slot(run), key), group))
        })
        .collect();
    let group = |tool: &SafeText, scope: &SafeText, key: &str| -> Vec<&Finding> {
        groups
            .get(&((tool.as_str(), scope.as_str()), key))
            .cloned()
            .unwrap_or_default()
    };
    for rival in input
        .rivals
        .iter()
        .filter(|run| policy.considers(category(run)))
    {
        let run = rival.run();
        let before = base.iter().find(|other| slot(other) == slot(rival));
        let known: HashSet<_> = before.map(by_key).unwrap_or_default().into_keys().collect();
        for (key, missing) in by_key(rival) {
            let is_serious = missing.iter().any(|finding| {
                matches!(
                    finding.severity,
                    Severity::Critical | Severity::High | Severity::Unknown
                )
            });
            let is_listed = !group(&run.producer.name, &run.scope, key).is_empty();
            if is_serious
                && !is_listed
                && !known.contains(key)
                && !is_settled(key, &[], Some(run.ordered_at()), input)
            {
                gaps.push(GateReason {
                    code: Reason::ReportsDisagree,
                    run_id: Some(run.id.clone()),
                    finding_id: Some(missing[0].id.clone()),
                    rule_id: Some(missing[0].rule_id.to_string()),
                    detail: Some("another report for the same revision and scope lists it".into()),
                });
            }
        }
    }
    for changed in diff(&base, &head, input.seen_before).findings {
        if !policy.considers(changed.finding.category) {
            continue;
        }
        if changed.change == Change::Unverified {
            let code = changed.reason.unwrap_or(Reason::AmbiguousMatch);
            let key = changed.finding.key.value.as_str();
            let settled = code == Reason::AmbiguousMatch
                && is_settled(key, &group(&changed.tool, &changed.scope, key), None, input);
            let is_reported = matches!(
                code,
                Reason::ToolMissing
                    | Reason::RunFailed
                    | Reason::CoverageIncomplete
                    | Reason::RulesetChanged
            );
            if !is_reported && !settled {
                gaps.push(finding_reason(code, &changed));
            }
            continue;
        }
        if changed.change == Change::NoLongerMatched {
            notes.push(finding_reason(Reason::AdvisoryDataChanged, &changed));
            continue;
        }
        if changed.change == Change::AbsentFromComparable || !current.contains(&changed.run_id) {
            continue;
        }
        let group = group(&changed.tool, &changed.scope, &changed.finding.key.value);
        match judge(&changed, &group, input, policy) {
            Some(code @ (Reason::NewCritical | Reason::ReopenedCritical)) => {
                violations.push(finding_reason(code, &changed));
            }
            Some(code) => gaps.push(finding_reason(code, &changed)),
            None => {}
        }
    }
}

pub fn dependency_gaps(
    run: &crate::model::Run,
    now: Timestamp,
    policy: &Policy,
) -> [Option<Reason>; 3] {
    use crate::assessment::Freshness;
    let Some(data) = &run.data else {
        return [None, None, None];
    };
    let age = match data.freshness(now, run.observed_at, policy.max_age()) {
        Freshness::Current => None,
        Freshness::Unknown => Some(Reason::AdvisoryDataUnknown),
        Freshness::Stale => Some(Reason::AdvisoryDataStale),
    };
    let incomplete = run
        .inventory
        .as_ref()
        .is_some_and(|i| i.components == 0 || i.unresolved > 0 || i.workspace || i.missing_edges);
    let is_outdated = run.status == RunStatus::Complete && is_from_another_matcher(run);
    [
        age,
        incomplete.then_some(Reason::InventoryIncomplete),
        is_outdated.then_some(Reason::CoverageIncomplete),
    ]
}

fn evidence_problems(
    evidence: &Evidence,
    input: &GateInput<'_>,
    policy: &Policy,
) -> Vec<(Reason, Option<String>)> {
    let run = evidence.run();
    let mut problems = Vec::new();
    match run.status {
        RunStatus::Failed => problems.push((Reason::RunFailed, None)),
        RunStatus::Partial => {
            let why: Vec<_> = evidence
                .coverage()
                .iter()
                .flat_map(|row| &row.reasons)
                .map(SafeText::to_string)
                .collect();
            problems.push((
                Reason::CoverageIncomplete,
                (!why.is_empty()).then(|| why.join(". ")),
            ));
        }
        _ => {}
    }
    match &run.revision {
        None => problems.push((Reason::RevisionUnknown, None)),
        Some(revision) if revision.id() != input.expected.revision.id() => {
            problems.push((Reason::WrongRevision, Some(revision.id().to_string())));
        }
        Some(_) => {}
    }
    match run.age_at(input.now) {
        None => problems.push((Reason::ObservedTimeUnknown, None)),
        Some(age) if age > policy.max_age() => {
            problems.push((Reason::Stale, Some(format!("{} hours old", age.as_hours()))));
        }
        Some(_) => {}
    }
    problems
}

fn ruleset_change(before: &Evidence, after: &Evidence) -> Option<Reason> {
    match (&before.run().ruleset, &after.run().ruleset) {
        (Some(before), Some(after)) if before == after => None,
        (Some(_), Some(_)) => Some(Reason::RulesetChanged),
        _ => Some(Reason::RulesetUnknown),
    }
}

fn data_loss(before: &Evidence, after: &Evidence) -> Option<Reason> {
    let before = before.run().data.as_ref()?;
    let after = after.run().data.as_ref();
    let Some(after) = after.filter(|after| after.source == before.source) else {
        return Some(Reason::AdvisoryDataUnknown);
    };
    match (before.published_at, after.published_at) {
        (Some(before), Some(after)) if after < before => Some(Reason::AdvisoryDataStale),
        (Some(_), None) => Some(Reason::AdvisoryDataUnknown),
        _ => None,
    }
}

fn is_settled(
    key: &str,
    group: &[&Finding],
    listed_at: Option<Timestamp>,
    input: &GateInput<'_>,
) -> bool {
    input.decisions.get(key).is_some_and(|decision| {
        let is_proven = !decision.confirmed_by.is_empty()
            && listed_at.is_some_and(|listed_at| listed_at <= decision.created_at);
        decision.disposition != Disposition::Open
            && (decision.disposition != Disposition::VerifiedFixed || is_proven)
            && decision.expires_at.is_none_or(|expiry| expiry > input.now)
            && decision
                .reviewed
                .as_ref()
                .is_some_and(|reviewed| group.iter().all(|f| reviewed.covers(f, group)))
    })
}

fn judge(
    changed: &ChangedFinding,
    group: &[&Finding],
    input: &GateInput<'_>,
    policy: &Policy,
) -> Option<Reason> {
    let is_change = matches!(
        changed.change,
        Change::New | Change::Reopened | Change::Worsened
    );
    let decision = input
        .decisions
        .get(&changed.finding.key.value)
        .filter(|decision| {
            decision.disposition == Disposition::VerifiedFixed
                || decision
                    .reviewed
                    .as_ref()
                    .is_none_or(|reviewed| reviewed.covers(&changed.finding, group))
        });
    let expired = decision
        .and_then(|decision| decision.expires_at)
        .is_some_and(|expiry| expiry <= input.now);
    let disposition = decision
        .filter(|_| !expired)
        .map_or(Disposition::Open, |decision| decision.disposition);
    if policy.exceptions.contains(&disposition) {
        let is_unclear = changed.ambiguous && decision?.reviewed.is_none();
        return is_unclear.then_some(Reason::AmbiguousMatch);
    }
    let came_back = changed.change == Change::Reopened || disposition == Disposition::VerifiedFixed;
    match changed.finding.severity {
        Severity::Critical if came_back => Some(Reason::ReopenedCritical),
        Severity::Critical if is_change => Some(Reason::NewCritical),
        Severity::Critical | Severity::High if expired => Some(Reason::ExceptionExpired),
        Severity::High if (is_change || came_back) && disposition != Disposition::Acknowledged => {
            Some(Reason::ReviewRequired)
        }
        Severity::Unknown if is_change && disposition != Disposition::Acknowledged => {
            Some(Reason::SeverityUnknown)
        }
        _ => None,
    }
}

fn run_reason(code: Reason, run: Option<&RunId>, detail: Option<String>) -> GateReason {
    GateReason {
        code,
        run_id: run.cloned(),
        finding_id: None,
        rule_id: None,
        detail,
    }
}

fn finding_reason(code: Reason, changed: &ChangedFinding) -> GateReason {
    let weak = changed.finding.key.strength == KeyStrength::Weak;
    let notes: Vec<_> = [
        (changed.change == Change::Worsened).then_some("its severity went up"),
        weak.then_some("matched by rule and file, because the tool gives no fingerprint"),
    ]
    .into_iter()
    .flatten()
    .collect();
    GateReason {
        code,
        run_id: Some(changed.run_id.clone()),
        finding_id: Some(changed.finding.id.clone()),
        rule_id: Some(changed.finding.rule_id.to_string()),
        detail: (!notes.is_empty()).then(|| notes.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        import::{ImportOptions, ReportFormat, import_text},
        model::{DecisionId, ProjectId, RevisionConfidence},
    };

    const NOW: &str = "2026-06-01T12:00:00Z";

    fn revision(letter: &str) -> String {
        letter.repeat(40)
    }

    struct Report<'a> {
        tool: &'a str,
        revision: &'a str,
        rules: &'a str,
        ended: &'a str,
        success: bool,
        findings: &'a [(&'a str, &'a str)],
    }

    const CLEAN: Report<'static> = Report {
        tool: "Semgrep",
        revision: "a",
        rules: "r1",
        ended: "2026-06-01T10:00:00Z",
        success: true,
        findings: &[],
    };

    fn run(report: Report<'_>) -> Evidence {
        let results: Vec<_> = report
            .findings
            .iter()
            .map(|(name, score)| {
                json!({"ruleId": name, "properties": {"security-severity": score},
                "partialFingerprints": {"primary": name},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.ts"}}}]})
            })
            .collect();
        let text = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": report.tool}}, "results": results,
            "invocations": [{"executionSuccessful": report.success, "endTimeUtc": report.ended}]}]});
        let options = ImportOptions {
            revision: Some(
                Revision::new(&revision(report.revision), RevisionConfidence::UserStated).unwrap(),
            ),
            ruleset: Some(report.rules.into()),
            ..Default::default()
        };
        import_text(&text.to_string(), ReportFormat::Sarif, options)
            .unwrap()
            .remove(0)
    }

    struct Case {
        base: Vec<Evidence>,
        head: Vec<Evidence>,
        seen: HashSet<String>,
        decisions: HashMap<String, Decision>,
        policy: Policy,
        trusted: BTreeSet<TrustedKeyId>,
        rivals: Vec<Evidence>,
        source: RevisionSource,
    }

    impl Case {
        fn new(base: Vec<Evidence>, head: Vec<Evidence>) -> Self {
            Self {
                base,
                head,
                seen: HashSet::new(),
                decisions: HashMap::new(),
                policy: Policy::named("security").unwrap(),
                trusted: BTreeSet::new(),
                rivals: vec![],
                source: RevisionSource::UserStated,
            }
        }

        fn decide(mut self, disposition: Disposition, expires_at: Option<&str>) -> Self {
            for (run, finding) in self
                .head
                .iter()
                .flat_map(|run| run.findings().iter().map(move |finding| (run, finding)))
            {
                let decision = Decision {
                    id: DecisionId::parse("d1").unwrap(),
                    project_id: ProjectId::parse("p1").unwrap(),
                    finding_key: finding.key.value.clone(),
                    disposition,
                    rationale: SafeText::new("because"),
                    actor: SafeText::new("me"),
                    created_at: "2026-05-01T00:00:00Z".parse().unwrap(),
                    expires_at: expires_at.map(|time| time.parse().unwrap()),
                    reviewed: Reviewed::of(run, &finding.key.value),
                    confirmed_by: Vec::new(),
                };
                check_decision(&decision).unwrap();
                self.decisions.insert(finding.key.value.clone(), decision);
            }
            self
        }

        fn report(&self) -> GateReport {
            gate(&GateInput {
                snapshot: SnapshotId::parse("s2").unwrap(),
                baseline: Some(SnapshotId::parse("s1").unwrap()),
                head: &self.head,
                base: &self.base,
                seen_before: &self.seen,
                decisions: &self.decisions,
                trusted_keys: &self.trusted,
                rivals: &self.rivals,
                expected: &ExpectedRevision {
                    revision: Revision::new(&revision("a"), RevisionConfidence::UserStated)
                        .unwrap(),
                    source: self.source,
                },
                now: NOW.parse().unwrap(),
                policy: Some(&self.policy),
                scope: None,
            })
        }

        fn gate(&self) -> (Verdict, Vec<Reason>) {
            let report = self.report();
            let codes = report
                .violations
                .iter()
                .chain(&report.gaps)
                .map(|reason| reason.code);
            (report.verdict, codes.collect())
        }

        fn changes(&self) -> Vec<(Change, Option<Reason>)> {
            diff(&self.base, &self.head, &self.seen)
                .findings
                .iter()
                .map(|f| (f.change, f.reason))
                .collect()
        }
    }

    fn with(findings: &'static [(&'static str, &'static str)]) -> Evidence {
        run(Report { findings, ..CLEAN })
    }

    #[test]
    fn passes_only_current_complete_evidence() {
        assert_eq!(
            Case::new(vec![with(&[])], vec![with(&[])]).gate(),
            (Verdict::Pass, vec![])
        );
        for (report, reason) in [
            (
                Report {
                    revision: "b",
                    ..CLEAN
                },
                Reason::WrongRevision,
            ),
            (
                Report {
                    ended: "2026-05-30T10:00:00Z",
                    ..CLEAN
                },
                Reason::Stale,
            ),
            (
                Report {
                    ended: "2027-05-30T10:00:00Z",
                    ..CLEAN
                },
                Reason::ObservedTimeUnknown,
            ),
            (
                Report {
                    success: false,
                    ..CLEAN
                },
                Reason::RunFailed,
            ),
        ] {
            let case = Case::new(vec![with(&[])], vec![run(report)]);
            assert_eq!(case.gate(), (Verdict::Inconclusive, vec![reason]));
        }
        assert_eq!(
            Case::new(vec![], vec![]).gate(),
            (
                Verdict::Inconclusive,
                vec![Reason::NoEvidence, Reason::RequiredCategoryMissing]
            )
        );
    }

    #[test]
    fn blocks_new_critical_even_with_other_gaps() {
        let case = Case::new(
            vec![
                with(&[]),
                run(Report {
                    tool: "gosec",
                    ..CLEAN
                }),
            ],
            vec![with(&[("A", "9.5")])],
        );
        assert_eq!(
            case.gate(),
            (
                Verdict::Block,
                vec![Reason::NewCritical, Reason::ToolMissing]
            )
        );
    }

    #[test]
    fn a_critical_from_another_revision_is_not_a_confirmed_violation() {
        let head = run(Report {
            revision: "b",
            findings: &[("A", "9.5")],
            ..CLEAN
        });
        assert_eq!(
            Case::new(vec![], vec![head]).gate(),
            (Verdict::Inconclusive, vec![Reason::WrongRevision])
        );
    }

    #[test]
    fn existing_critical_stays_visible_without_blocking() {
        let case = Case::new(vec![with(&[("A", "9.5")])], vec![with(&[("A", "9.5")])]);
        assert_eq!(case.changes(), [(Change::Persistent, None)]);
        assert_eq!(case.gate().0, Verdict::Pass);
    }

    #[test]
    fn new_high_and_unknown_wait_for_a_decision() {
        let case = || Case::new(vec![with(&[])], vec![with(&[("A", "8"), ("B", "?")])]);
        assert_eq!(
            case().gate(),
            (
                Verdict::Inconclusive,
                vec![Reason::ReviewRequired, Reason::SeverityUnknown]
            )
        );
        assert_eq!(
            case().decide(Disposition::Acknowledged, None).gate().0,
            Verdict::Pass
        );
    }

    #[test]
    fn exceptions_hold_until_they_expire() {
        let case = |expiry| {
            Case::new(vec![with(&[])], vec![with(&[("A", "9.5")])])
                .decide(Disposition::AcceptedRisk, Some(expiry))
        };
        assert_eq!(case("2026-07-01T00:00:00Z").gate().0, Verdict::Pass);
        assert_eq!(
            case("2026-05-30T00:00:00Z").gate(),
            (Verdict::Block, vec![Reason::NewCritical])
        );
        let old = Case::new(vec![with(&[("A", "9.5")])], vec![with(&[("A", "9.5")])])
            .decide(Disposition::AcceptedRisk, Some("2026-05-30T00:00:00Z"));
        assert_eq!(
            old.gate(),
            (Verdict::Inconclusive, vec![Reason::ExceptionExpired])
        );
        let acknowledged = Case::new(vec![with(&[])], vec![with(&[("A", "9.5")])])
            .decide(Disposition::Acknowledged, None);
        assert_eq!(acknowledged.gate().0, Verdict::Block);
    }

    #[test]
    fn a_finding_that_returns_is_reopened() {
        let mut case = Case::new(vec![with(&[])], vec![with(&[("A", "9.5")])]);
        case.seen
            .insert(case.head[0].findings()[0].key.value.clone());
        assert_eq!(case.changes(), [(Change::Reopened, None)]);
        assert_eq!(
            case.gate(),
            (Verdict::Block, vec![Reason::ReopenedCritical])
        );
        let fixed = Case::new(vec![with(&[("A", "9.5")])], vec![with(&[("A", "9.5")])])
            .decide(Disposition::VerifiedFixed, None);
        assert_eq!(
            fixed.gate(),
            (Verdict::Block, vec![Reason::ReopenedCritical])
        );
    }

    #[test]
    fn only_a_comparable_report_can_close_a_finding() {
        let base = || vec![with(&[("A", "8")])];
        assert_eq!(
            Case::new(base(), vec![with(&[])]).changes(),
            [(Change::AbsentFromComparable, None)]
        );
        for (head, reason) in [
            (vec![], Reason::ToolMissing),
            (
                vec![run(Report {
                    success: false,
                    ..CLEAN
                })],
                Reason::RunFailed,
            ),
            (
                vec![run(Report {
                    rules: "r2",
                    ..CLEAN
                })],
                Reason::RulesetChanged,
            ),
        ] {
            let case = Case::new(base(), head);
            assert_eq!(case.changes(), [(Change::Unverified, Some(reason))]);
            assert_eq!(case.gate().0, Verdict::Inconclusive);
        }
    }

    #[test]
    fn older_advisory_data_cannot_close_a_finding() {
        let audit = |report: Value, published: Option<&str>| {
            let options = ImportOptions {
                revision: Some(
                    Revision::new(&revision("a"), RevisionConfidence::UserStated).unwrap(),
                ),
                ruleset: Some("r1".into()),
                confirm_complete: true,
                observed_at: Some("2026-06-01T10:00:00Z".parse().unwrap()),
                data: published.map(|published| crate::model::AdvisoryData {
                    metadata: Provenance::UserStated,
                    source: SafeText::new("synthetic"),
                    revision: Some(SafeText::new(published)),
                    published_at: Some(published.parse().unwrap()),
                    acquired_at: Some("2026-06-01T10:00:00Z".parse().unwrap()),
                }),
                ..Default::default()
            };
            import_text(&report.to_string(), ReportFormat::BunAudit, options).unwrap()
        };
        let found = json!({"left": [{"id": 1, "title": "Synthetic", "severity": "high",
            "url": "https://github.com/advisories/GHSA-aaaa-bbbb-0001", "vulnerable_versions": "<2.0.0"}]});
        let (old, new) = ("2026-06-01T07:00:00Z", "2026-06-01T08:00:00Z");
        for (before, after, reason) in [
            (Some(new), Some(new), None),
            (Some(old), Some(new), None),
            (None, Some(new), None),
            (Some(new), Some(old), Some(Reason::AdvisoryDataStale)),
            (Some(new), None, Some(Reason::AdvisoryDataUnknown)),
        ] {
            let mut case = Case::new(audit(found.clone(), before), audit(json!({}), after));
            case.policy = Policy::named("dependencies").unwrap();
            let change = match reason {
                Some(_) => Change::Unverified,
                None => Change::AbsentFromComparable,
            };
            assert_eq!(case.changes(), [(change, reason)]);
            assert_eq!(case.gate().1, Vec::from_iter(reason));
        }
    }

    #[test]
    fn repeated_keys_need_a_person() {
        let twice = with(&[("A", "8"), ("A", "8")]);
        let once = with(&[("A", "8")]);
        let gone = Case::new(vec![twice.clone()], vec![once.clone()]);
        assert_eq!(
            gone.changes(),
            [
                (Change::Persistent, None),
                (Change::Unverified, Some(Reason::AmbiguousMatch))
            ]
        );
        let mut accepted =
            Case::new(vec![once], vec![twice]).decide(Disposition::FalsePositive, None);
        assert_eq!(accepted.gate(), (Verdict::Pass, vec![]));
        for decision in accepted.decisions.values_mut() {
            decision.reviewed = None;
        }
        assert_eq!(
            accepted.gate(),
            (Verdict::Inconclusive, vec![Reason::AmbiguousMatch; 2])
        );
    }

    #[test]
    fn quality_reports_never_answer_a_security_question() {
        let eslint = |findings| {
            run(Report {
                tool: "ESLint",
                findings,
                ..CLEAN
            })
        };
        let missing = (
            Verdict::Inconclusive,
            vec![Reason::NoEvidence, Reason::RequiredCategoryMissing],
        );
        let mut case = Case::new(vec![], vec![eslint(&[])]);
        assert_eq!(case.gate(), missing);
        case.policy = Policy::named("quality").unwrap();
        assert_eq!(case.gate(), (Verdict::Pass, vec![]));
        assert_eq!(case.report().not_covered, SECURITY_CATEGORIES);
        let mut stale = Case::new(
            vec![eslint(&[])],
            vec![
                with(&[]),
                run(Report {
                    tool: "ESLint",
                    success: false,
                    ..CLEAN
                }),
            ],
        );
        assert_eq!(stale.gate(), (Verdict::Pass, vec![]));
        stale.policy = Policy::named("quality").unwrap();
        assert_eq!(
            stale.gate(),
            (Verdict::Inconclusive, vec![Reason::RunFailed])
        );
    }

    #[test]
    fn a_missing_category_is_named_beside_a_violation() {
        let mut case = Case::new(vec![], vec![with(&[("A", "9.5")])]);
        case.policy.required_categories.insert(Category::Secrets);
        let report = case.report();
        assert_eq!(report.verdict, Verdict::Block);
        assert_eq!(report.violations[0].code, Reason::NewCritical);
        assert_eq!(report.gaps[0].detail.as_deref(), Some("secrets"));
    }

    #[test]
    fn an_unusable_policy_decides_nothing() {
        let mut case = Case::new(vec![], vec![with(&[])]);
        case.policy.version = 99;
        assert_eq!(
            case.gate(),
            (Verdict::Inconclusive, vec![Reason::PolicyUnavailable])
        );
        case.policy = Policy::named("security").unwrap();
        case.policy.required_categories.clear();
        assert_eq!(case.gate().0, Verdict::Inconclusive);
    }

    #[test]
    fn enforcement_accepts_only_verified_evidence() {
        let key = TrustedKeyId::parse("key-1").unwrap();
        let evidence = |key_name: &str| {
            let mut value = serde_json::to_value(with(&[])).unwrap();
            value["run"]["attestation"] = json!({"key_id": "key-1",
                "key_name": {"text": key_name}, "statement_sha256": "0"});
            serde_json::from_value::<Evidence>(value).unwrap()
        };
        let mut case = Case::new(vec![], vec![evidence("CI")]);
        case.policy.enforced = true;
        case.source = RevisionSource::CiContext;
        assert_eq!(
            case.gate(),
            (Verdict::Inconclusive, vec![Reason::EvidenceNotVerified])
        );
        case.trusted.insert(key);
        assert_eq!(case.gate(), (Verdict::Pass, vec![]));
        case.source = RevisionSource::UserStated;
        assert_eq!(
            case.gate(),
            (
                Verdict::Inconclusive,
                vec![Reason::ExpectedRevisionNotVerified]
            )
        );
        let mut renamed = serde_json::to_value(with(&[])).unwrap();
        renamed["run"]["producer"]["name"]["text"] = "key-1".into();
        case.source = RevisionSource::CiContext;
        case.head = vec![serde_json::from_value(renamed).unwrap()];
        assert_eq!(
            case.gate().1,
            [Reason::EvidenceNotVerified, Reason::RequiredCategoryMissing][..1]
        );
    }

    #[test]
    fn reads_reports_from_before_policies_were_stored() {
        let mut old = serde_json::to_value(Case::new(vec![], vec![with(&[])]).report()).unwrap();
        old["policy"] = "default-1".into();
        for name in ["expected_revision_source", "checks", "not_covered"] {
            old.as_object_mut().unwrap().remove(name);
        }
        let old: GateReport = serde_json::from_value(old).unwrap();
        assert_eq!(old.policy, Some(PolicyRecord::NameOnly("default-1".into())));
        assert_eq!(old.expected_revision_source, RevisionSource::UserStated);
        assert!(old.checks.is_empty());
    }

    #[test]
    fn decisions_need_reasons_and_dates() {
        let mut decision = Case::new(vec![], vec![with(&[("A", "8")])])
            .decide(Disposition::AcceptedRisk, Some("2026-07-01T00:00:00Z"))
            .decisions
            .into_values()
            .next()
            .unwrap();
        decision.expires_at = None;
        assert!(check_decision(&decision).is_err());
        decision.expires_at = Some("2026-04-01T00:00:00Z".parse().unwrap());
        assert!(check_decision(&decision).is_err());
        decision.disposition = Disposition::FalsePositive;
        decision.expires_at = None;
        assert!(check_decision(&decision).is_ok());
        decision.rationale = SafeText::new(" ");
        assert!(check_decision(&decision).is_err());
    }

    fn place(line: u32, score: &str) -> Value {
        json!({"ruleId": "A", "properties": {"security-severity": score}, "locations": [{"physicalLocation":
            {"artifactLocation": {"uri": "a.ts"}, "region": {"startLine": line}}}]})
    }

    fn placed(findings: &[(u32, &str)]) -> Evidence {
        let results: Vec<_> = findings
            .iter()
            .map(|(line, score)| place(*line, score))
            .collect();
        let text = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": results,
            "invocations": [{"executionSuccessful": true, "endTimeUtc": CLEAN.ended}]}]});
        let options = ImportOptions {
            revision: Some(Revision::new(&revision("a"), RevisionConfidence::UserStated).unwrap()),
            ruleset: Some("r1".into()),
            ..Default::default()
        };
        import_text(&text.to_string(), ReportFormat::Sarif, options)
            .unwrap()
            .remove(0)
    }

    #[test]
    fn a_decision_covers_only_what_was_reviewed() {
        let after = |disposition, reviewed: &[(u32, &str)], now: &[(u32, &str)]| {
            let expiry =
                (disposition == Disposition::AcceptedRisk).then_some("2026-07-01T00:00:00Z");
            let mut case = Case::new(vec![], vec![placed(reviewed)]).decide(disposition, expiry);
            assert_eq!(case.gate().0, Verdict::Pass);
            case.head = vec![placed(now)];
            case.gate()
        };
        assert_eq!(
            after(
                Disposition::Acknowledged,
                &[(5, "8")],
                &[(5, "8"), (9, "8"), (12, "8")]
            ),
            (Verdict::Inconclusive, vec![Reason::ReviewRequired; 3])
        );
        assert_eq!(
            after(Disposition::FalsePositive, &[(5, "9.5")], &[(300, "9.5")]),
            (Verdict::Block, vec![Reason::NewCritical])
        );
        assert_eq!(
            after(Disposition::AcceptedRisk, &[(5, "5")], &[(5, "9.9")]),
            (Verdict::Block, vec![Reason::NewCritical])
        );
        assert_eq!(
            after(
                Disposition::FalsePositive,
                &[(5, "8"), (9, "8")],
                &[(5, "8"), (9, "8")]
            ),
            (Verdict::Pass, vec![])
        );
    }

    #[test]
    fn a_rise_in_severity_is_a_new_finding() {
        let case = Case::new(vec![placed(&[(5, "5")])], vec![placed(&[(5, "9.9")])]);
        assert_eq!(case.changes(), [(Change::Worsened, None)]);
        assert_eq!(case.gate(), (Verdict::Block, vec![Reason::NewCritical]));
        let eased = Case::new(vec![placed(&[(5, "9.9")])], vec![placed(&[(5, "5")])]);
        assert_eq!(eased.gate(), (Verdict::Pass, vec![]));
    }

    #[test]
    fn a_person_or_a_version_can_settle_repeated_keys() {
        let twice = [(5, "8"), (9, "8")];
        let mut case = Case::new(vec![placed(&twice)], vec![placed(&twice[..1])]);
        assert_eq!(
            case.gate(),
            (Verdict::Inconclusive, vec![Reason::AmbiguousMatch])
        );
        case = case.decide(Disposition::Acknowledged, None);
        assert_eq!(case.gate(), (Verdict::Pass, vec![]));

        let bom = |versions: &[&str]| {
            let components: Vec<_> = versions
                .iter()
                .map(|v| json!({"type": "library", "name": "left", "version": v, "bom-ref": v, "purl": format!("pkg:npm/left@{v}")}))
                .collect();
            let affects: Vec<_> = versions.iter().map(|v| json!({"ref": v})).collect();
            let text = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components,
                "vulnerabilities": [{"id": "V", "affects": affects}]});
            let options = ImportOptions {
                ruleset: Some("r1".into()),
                ..Default::default()
            };
            import_text(&text.to_string(), ReportFormat::CycloneDx, options)
                .unwrap()
                .remove(0)
        };
        let findings = diff(&[bom(&["1", "2"])], &[bom(&["2"])], &HashSet::new()).findings;
        let gone = findings
            .iter()
            .find(|f| f.change != Change::Persistent)
            .unwrap();
        assert_eq!(
            gone.finding.installed_version.as_ref().unwrap().as_str(),
            "1"
        );
        assert_eq!(gone.reason, Some(Reason::CoverageIncomplete));
        assert!(!gone.ambiguous);
    }

    #[test]
    fn another_ruleset_is_not_comparable_even_without_a_lost_finding() {
        let head = run(Report {
            rules: "r2",
            ..CLEAN
        });
        assert_eq!(
            Case::new(vec![with(&[])], vec![head]).gate(),
            (Verdict::Inconclusive, vec![Reason::RulesetChanged])
        );
    }

    #[test]
    fn a_second_report_for_the_same_revision_cannot_hide_the_first() {
        let mut case = Case::new(vec![], vec![with(&[])]);
        case.rivals = vec![with(&[("A", "9.5"), ("B", "5")])];
        assert_eq!(
            case.gate(),
            (Verdict::Inconclusive, vec![Reason::ReportsDisagree])
        );
        case.base = vec![with(&[("A", "9.5")])];
        assert_eq!(case.gate().0, Verdict::Pass);
    }

    #[test]
    fn a_fix_without_evidence_cannot_settle_a_disagreement() {
        let listed = || vec![with(&[("A", "9.5")])];
        let mut case = Case::new(vec![], listed()).decide(Disposition::VerifiedFixed, None);
        case.head = vec![with(&[])];
        case.rivals = listed();
        let open = (Verdict::Inconclusive, vec![Reason::ReportsDisagree]);
        assert_eq!(case.gate(), open);
        let run = case.head[0].run().id.clone();
        let listed_at = case.rivals[0].run().ordered_at();
        for decision in case.decisions.values_mut() {
            decision.confirmed_by = vec![run.clone()];
            decision.created_at = listed_at;
        }
        assert_eq!(case.gate().0, Verdict::Pass);
        for decision in case.decisions.values_mut() {
            decision.created_at = "2020-01-01T00:00:00Z".parse().unwrap();
        }
        assert_eq!(case.gate(), open);
    }
}
