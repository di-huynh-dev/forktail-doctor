use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    evidence::Evidence,
    model::{
        Category, Completeness, Coverage, Origin, Provenance, RunId, RunStatus, ScopeId,
        TrustedKeyId, scope_name,
    },
    policy::Policy,
    review::Reason,
    text::SafeText,
    trust,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedUnit {
    pub category: Category,
    pub scope: SafeText,
    #[serde(default)]
    pub excluded: Option<SafeText>,
    #[serde(default)]
    pub scope_is_exact: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allows_assessment: bool,
}

pub fn is_allowed(evidence: &Evidence, scope: Option<&ExpectedScope>) -> bool {
    let run = evidence.run();
    let mut units = scope.into_iter().flat_map(|scope| &scope.units);
    run.origin != Origin::Doctor
        || units.any(|unit| {
            unit.allows_assessment
                && unit.excluded.is_none()
                && unit.category == Category::Dependencies
                && unit.scope == run.scope
                && is_same_scope(unit, evidence)
        })
}

impl ExpectedUnit {
    pub fn new(category: Category, scope: &str, excluded: Option<SafeText>) -> Result<Self> {
        Ok(Self {
            category,
            scope: scope_name(scope)?,
            excluded,
            scope_is_exact: true,
            allows_assessment: false,
        })
    }
}

const SCOPE_NOT_EXACT: &str = "This name was stored by an older version and may stand for several scopes. Run scope set and import the report again";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedScope {
    pub id: ScopeId,
    pub units: Vec<ExpectedUnit>,
    pub created_at: Timestamp,
}

pub fn check_units(units: &[ExpectedUnit]) -> Result<()> {
    if units.is_empty() {
        return Err(Error::InvalidRecord(
            "a declared scope needs at least one part to check",
        ));
    }
    let is_blank = |text: &SafeText| text.as_str().trim().is_empty();
    let mut seen = BTreeSet::new();
    for unit in units {
        if unit.category == Category::Unknown {
            return Err(Error::InvalidRecord(
                "a declared scope cannot use the category unknown",
            ));
        }
        if is_blank(&unit.scope) {
            return Err(Error::InvalidRecord(
                "every part of a declared scope needs a scope name",
            ));
        }
        if unit.excluded.as_ref().is_some_and(is_blank) {
            return Err(Error::InvalidRecord("an excluded part needs a reason"));
        }
        if unit.allows_assessment
            && (unit.category != Category::Dependencies || unit.excluded.is_some())
        {
            return Err(Error::InvalidRecord(
                "only a dependencies part that is checked can use assessments by Doctor",
            ));
        }
        if !seen.insert((unit.category, unit.scope.as_str())) {
            return Err(Error::InvalidRecord(
                "a declared scope lists the same category and scope twice",
            ));
        }
    }
    Ok(())
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UnitState {
    Completed,
    Partial,
    Indeterminate,
    Failed,
    Missing,
    Excluded,
    NotEvaluated,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Freshness {
    Current,
    Stale,
    Unknown,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScopeCoverage {
    Unknown,
    Incomplete,
    Complete,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitResult {
    pub category: Category,
    pub scope: SafeText,
    pub state: UnitState,
    pub freshness: Option<Freshness>,
    pub provenance: Option<Provenance>,
    #[serde(default)]
    pub origin: Option<crate::model::Origin>,
    #[serde(default)]
    pub data_freshness: Option<Freshness>,
    #[serde(default)]
    pub data_revision: Option<SafeText>,
    pub reasons: Vec<Reason>,
    pub runs: Vec<RunId>,
    pub note: Option<SafeText>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitTotals {
    pub expected: u64,
    pub completed: u64,
    #[serde(default)]
    pub usable: u64,
    pub excluded: u64,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub scope: Option<ScopeId>,
    pub coverage: ScopeCoverage,
    #[serde(default)]
    pub declared_later: bool,
    pub totals: BTreeMap<Category, UnitTotals>,
    pub units: Vec<UnitResult>,
}

impl Assessment {
    pub(crate) fn expects(&self, category: &Category) -> bool {
        has_part(&self.totals, category)
    }
}

fn has_part(totals: &BTreeMap<Category, UnitTotals>, category: &Category) -> bool {
    totals.get(category).is_some_and(|total| total.expected > 0)
}

struct Candidate<'a> {
    evidence: &'a Evidence,
    state: UnitState,
}

pub struct CoverageInput<'a> {
    pub head: &'a [Evidence],
    pub expected: Option<&'a str>,
    pub trusted_keys: &'a BTreeSet<TrustedKeyId>,
    pub now: Timestamp,
}

pub fn assess(
    scope: Option<&ExpectedScope>,
    input: &CoverageInput<'_>,
    policy: &Policy,
) -> Assessment {
    let units: Vec<_> = scope
        .into_iter()
        .flat_map(|scope| &scope.units)
        .map(|unit| assess_unit(unit, input, policy))
        .collect();
    let mut totals: BTreeMap<Category, UnitTotals> = BTreeMap::new();
    for unit in &units {
        match unit.state {
            UnitState::NotEvaluated => {}
            UnitState::Excluded => totals.entry(unit.category).or_default().excluded += 1,
            state => {
                let total = totals.entry(unit.category).or_default();
                total.expected += 1;
                let is_completed = state == UnitState::Completed;
                total.completed += u64::from(is_completed);
                total.usable += u64::from(is_completed && unit.reasons.is_empty());
            }
        }
    }
    let coverage = if totals.values().all(|total| total.expected == 0) {
        ScopeCoverage::Unknown
    } else if policy
        .required_categories
        .iter()
        .all(|category| has_part(&totals, category))
        && totals.values().all(|total| total.usable == total.expected)
    {
        ScopeCoverage::Complete
    } else {
        ScopeCoverage::Incomplete
    };
    Assessment {
        scope: scope.map(|scope| scope.id.clone()),
        coverage,
        declared_later: false,
        totals,
        units,
    }
}

fn assess_unit(unit: &ExpectedUnit, input: &CoverageInput<'_>, policy: &Policy) -> UnitResult {
    let empty = |state, note: Option<SafeText>| UnitResult {
        category: unit.category,
        scope: unit.scope.clone(),
        state,
        freshness: None,
        provenance: None,
        origin: None,
        data_freshness: None,
        data_revision: None,
        reasons: Vec::new(),
        runs: Vec::new(),
        note,
    };
    if !policy.considers(unit.category) {
        return empty(UnitState::NotEvaluated, None);
    }
    if unit.excluded.is_some() {
        return empty(UnitState::Excluded, unit.excluded.clone());
    }
    let matching: Vec<_> = input
        .head
        .iter()
        .flat_map(|evidence| evidence.coverage().iter().map(move |row| (evidence, row)))
        .filter(|(_, row)| row.category == unit.category && row.scope == unit.scope)
        .filter(|(evidence, _)| evidence.run().origin != Origin::Doctor || unit.allows_assessment)
        .collect();
    let (current, other): (Vec<_>, Vec<_>) = matching
        .into_iter()
        .partition(|(evidence, _)| !is_for_another_revision(evidence, input.expected));
    let runs = current
        .iter()
        .map(|(evidence, _)| evidence.run().id.clone())
        .collect();
    let best = current
        .into_iter()
        .map(|(evidence, row)| Candidate {
            evidence,
            state: match state_of(evidence, row) {
                UnitState::Completed if !is_same_scope(unit, evidence) => UnitState::Indeterminate,
                state => state,
            },
        })
        .min_by_key(|found| (found.state, Reverse(found.evidence.run().ordered_at())));
    let Some(Candidate { evidence, state }) = best else {
        return UnitResult {
            reasons: other
                .first()
                .map(|_| Reason::WrongRevision)
                .into_iter()
                .collect(),
            ..empty(UnitState::Missing, None)
        };
    };
    let run = evidence.run();
    let freshness = match run.age_at(input.now) {
        None => Freshness::Unknown,
        Some(age) if age > policy.max_age() => Freshness::Stale,
        Some(_) => Freshness::Current,
    };
    let provenance = trust::provenance(run, input.trusted_keys);
    let reasons = [
        (run.revision.is_none(), Reason::RevisionUnknown),
        (state == UnitState::Failed, Reason::RunFailed),
        (
            state != UnitState::Failed && run.status != RunStatus::Complete,
            Reason::CoverageIncomplete,
        ),
        (freshness == Freshness::Stale, Reason::Stale),
        (freshness == Freshness::Unknown, Reason::ObservedTimeUnknown),
        (
            policy.enforced && provenance != Provenance::Verified,
            Reason::EvidenceNotVerified,
        ),
    ];
    UnitResult {
        freshness: Some(freshness),
        provenance: Some(provenance),
        origin: Some(run.origin),
        data_freshness: run
            .data
            .as_ref()
            .map(|d| d.freshness(input.now, run.observed_at, policy.max_age())),
        data_revision: run.data.as_ref().and_then(|d| d.revision.clone()),
        reasons: reasons
            .into_iter()
            .filter_map(|(applies, reason)| applies.then_some(reason))
            .chain(
                crate::review::dependency_gaps(run, input.now, policy)
                    .into_iter()
                    .flatten(),
            )
            .collect(),
        runs,
        ..empty(
            state,
            (!is_same_scope(unit, evidence)).then(|| SafeText::new(SCOPE_NOT_EXACT)),
        )
    }
}

fn is_same_scope(unit: &ExpectedUnit, evidence: &Evidence) -> bool {
    let both_exact = unit.scope_is_exact && evidence.run().scope_is_exact;
    both_exact || !unit.scope.may_have_changed()
}

fn is_for_another_revision(evidence: &Evidence, expected: Option<&str>) -> bool {
    let revision = evidence.run().revision.as_ref();
    revision
        .zip(expected)
        .is_some_and(|(revision, id)| revision.id() != id)
}

fn state_of(evidence: &Evidence, row: &Coverage) -> UnitState {
    let run = evidence.run();
    match (run.status, row.completeness) {
        (RunStatus::Failed, _) | (_, Completeness::Failed) => UnitState::Failed,
        _ if run.revision.is_none() => UnitState::Indeterminate,
        (RunStatus::Complete, Completeness::Complete) => UnitState::Completed,
        (_, Completeness::Unknown) => UnitState::Indeterminate,
        _ => UnitState::Partial,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(category: Category, scope: &str, excluded: Option<&str>) -> ExpectedUnit {
        ExpectedUnit::new(category, scope, excluded.map(SafeText::new)).unwrap()
    }

    #[test]
    fn a_declaration_must_be_clear() {
        let web = || unit(Category::Dependencies, "web", None);
        let image = unit(Category::Container, "image", Some("No image yet"));
        let same_name = unit(Category::Secrets, "web", None);
        assert_eq!(check_units(&[web(), image, same_name]), Ok(()));
        for units in [
            vec![],
            vec![web(), web()],
            vec![web(), unit(Category::Dependencies, "web", Some("Later"))],
            vec![unit(Category::Unknown, "web", None)],
            vec![ExpectedUnit {
                scope: SafeText::new(" "),
                ..web()
            }],
            vec![unit(Category::Container, "image", Some(" "))],
        ] {
            assert!(check_units(&units).is_err(), "{units:?}");
        }
    }
}
