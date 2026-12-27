use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;

use crate::{
    Result,
    detect::{Gap, State},
    evidence::Evidence,
    inventory::PackageSource,
    model::{Component, ProjectId, RunId, RunStatus},
    osv_scanner::{self, NPM},
    plan::package_name,
    saved::{Outcome, PRODUCER, SavedAssessment},
    store::Store,
    tool_run::ToolRun,
};

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SharedInput {
    Revision,
    Scope,
    AdvisoryData,
    Lockfile,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Alignment {
    pub input: SharedInput,
    pub is_same: Option<bool>,
    pub doctor: Option<String>,
    pub other: Option<String>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DifferenceKind {
    Extraction,
    SourceIdentity,
    AdvisoryInterpretation,
    Grouping,
    MissingData,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Difference {
    pub kind: DifferenceKind,
    pub detail: &'static str,
    pub ids: BTreeSet<String>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ReportedState {
    FindingsReported,
    NoFindingReported,
    NotSettled,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComparedPackage {
    pub name: String,
    pub version: Option<String>,
    pub source: Option<PackageSource>,
    pub is_in_scope: bool,
    pub doctor: Option<State>,
    pub doctor_gaps: Vec<Gap>,
    pub other: Option<ReportedState>,
    pub other_gap: Option<Gap>,
    pub shared: Vec<BTreeSet<String>>,
    pub only_doctor: Vec<BTreeSet<String>>,
    pub only_other: Vec<BTreeSet<String>>,
    pub differences: Vec<Difference>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Identities {
    pub doctor: usize,
    pub other: usize,
    pub shared: usize,
    pub out_of_scope: usize,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Agreement {
    pub shared: usize,
    pub only_doctor: usize,
    pub only_other: usize,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Compared {
    pub run_id: RunId,
    pub tool: String,
    pub version: Option<String>,
    pub status: RunStatus,
    pub reasons: Vec<String>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Crosscheck {
    pub scope: String,
    pub doctor: Compared,
    pub other: Compared,
    pub tool_run: Option<ToolRun>,
    pub alignment: Vec<Alignment>,
    pub is_comparable: bool,
    pub identities: Identities,
    pub agreement: Option<Agreement>,
    pub packages: Vec<ComparedPackage>,
}

fn align(input: SharedInput, doctor: Option<String>, other: Option<String>) -> Alignment {
    Alignment {
        input,
        is_same: doctor.as_ref().zip(other.as_ref()).map(|(a, b)| a == b),
        doctor,
        other,
    }
}

fn alignment(doctor: &Evidence, other: &Evidence) -> Vec<Alignment> {
    let read = |run: &Evidence, input: SharedInput| {
        let run = run.run();
        match input {
            SharedInput::Revision => run.revision.as_ref().map(|revision| revision.id().into()),
            SharedInput::Scope => Some(run.scope.to_string()),
            SharedInput::Lockfile => {
                let inventory = run.inventory.as_ref();
                inventory.map(|inventory| inventory.lockfile_sha256.clone())
            }
            SharedInput::AdvisoryData => {
                let data = run.data.as_ref();
                data.and_then(|data| Some(format!("{} {}", data.source, data.revision.as_ref()?)))
            }
        }
    };
    [
        SharedInput::Revision,
        SharedInput::Scope,
        SharedInput::AdvisoryData,
        SharedInput::Lockfile,
    ]
    .into_iter()
    .map(|input| align(input, read(doctor, input), read(other, input)))
    .collect()
}

fn is_aligned(alignment: &Alignment) -> bool {
    match alignment.input {
        SharedInput::Lockfile => alignment.is_same != Some(false),
        _ => alignment.is_same == Some(true),
    }
}

struct Reported<'a> {
    component: &'a Component,
    groups: Vec<BTreeSet<String>>,
}

fn reported(other: &Evidence) -> Vec<Reported<'_>> {
    let mut groups: HashMap<_, Vec<BTreeSet<String>>> = HashMap::new();
    for finding in other.findings() {
        let ids = finding.advisories.iter().map(ToString::to_string).collect();
        let place = (finding.component.clone(), finding.installed_version.clone());
        groups
            .entry(place.0.zip(Some(place.1)).map(|(name, version)| {
                let version = version.map(|version| version.to_string());
                (name.to_string(), version)
            }))
            .or_default()
            .push(ids);
    }
    let components = other.components().iter();
    components
        .map(|component| {
            let purl = component.purl.as_ref().map(ToString::to_string);
            let version = component.version.as_ref().map(ToString::to_string);
            let groups = groups.get(&purl.map(|purl| (purl, version)));
            let mut groups = groups.cloned().unwrap_or_default();
            groups.sort();
            groups.dedup();
            Reported { component, groups }
        })
        .collect()
}

fn is_npm(component: &Component) -> bool {
    let ecosystem = component.ecosystem.as_ref();
    ecosystem.is_some_and(|ecosystem| ecosystem.as_str() == NPM)
}

fn rank(source: Option<PackageSource>) -> u8 {
    match source {
        Some(PackageSource::Registry) => 0,
        None => 1,
        Some(_) => 2,
    }
}

fn pair<'a>(
    rows: &'a [Outcome],
    others: &'a [Reported<'a>],
) -> Vec<(Option<&'a Outcome>, Option<&'a Reported<'a>>)> {
    let mut left: Vec<_> = others.iter().collect();
    left.sort_by_key(|other| rank(other.component.source));
    let mut rows: Vec<_> = rows.iter().collect();
    rows.sort_by_key(|row| rank(row.source));
    let mut pairs = Vec::new();
    let mut alone = Vec::new();
    let text = |row: &'a Outcome| row.raw_version.as_deref().or(row.version.as_deref());
    for row in rows {
        let same = left.iter().position(|other| {
            let version = other
                .component
                .version
                .as_ref()
                .map(|version| version.as_str());
            is_npm(other.component)
                && row.name.as_deref() == Some(other.component.name.as_str())
                && (version == text(row) || version.is_some() && version == row.version.as_deref())
        });
        match same {
            Some(index) => pairs.push((Some(row), Some(left.remove(index)))),
            None => alone.push(row),
        }
    }
    for row in alone {
        let is_git = row.source == Some(PackageSource::Git);
        let same = left.iter().position(|other| {
            is_git
                && other.component.source == Some(PackageSource::Git)
                && row.name.as_deref() == Some(other.component.name.as_str())
        });
        pairs.push((Some(row), same.map(|index| left.remove(index))));
    }
    pairs.extend(left.into_iter().map(|other| (None, Some(other))));
    pairs
}

struct Groups {
    shared: Vec<BTreeSet<String>>,
    only_doctor: Vec<BTreeSet<String>>,
    only_other: Vec<BTreeSet<String>>,
    regrouped: Vec<BTreeSet<String>>,
}

fn sort_groups(doctor: &[BTreeSet<String>], other: &[BTreeSet<String>]) -> Groups {
    let mut found = Groups {
        shared: Vec::new(),
        only_doctor: Vec::new(),
        only_other: Vec::new(),
        regrouped: Vec::new(),
    };
    for places in crate::detect::groups(doctor.iter().chain(other)) {
        let own = places.iter().filter(|place| **place < doctor.len()).count();
        let ids: BTreeSet<_> = places
            .iter()
            .flat_map(|place| doctor.iter().chain(other).nth(*place))
            .flatten()
            .cloned()
            .collect();
        match (own, places.len() - own) {
            (_, 0) => found.only_doctor.push(ids),
            (0, _) => found.only_other.push(ids),
            (1, 1) => found.shared.push(ids),
            _ => {
                found.regrouped.push(ids.clone());
                found.shared.push(ids);
            }
        }
    }
    found
}

fn compare(
    row: Option<&Outcome>,
    reported: Option<&Reported<'_>>,
    setting: &Setting<'_>,
) -> ComparedPackage {
    let Setting {
        lists_all,
        has_same_data,
        names,
    } = *setting;
    let own: Vec<_> = row
        .iter()
        .flat_map(|row| &row.issues)
        .map(|issue| issue.ids.clone())
        .collect();
    let found = sort_groups(&own, reported.map_or(&[][..], |other| &other.groups));
    let component = reported.map(|other| other.component);
    let source = row.and_then(|row| row.source).or_else(|| component?.source);
    let is_foreign = source.is_some_and(|source| source != PackageSource::Registry)
        || component.is_some_and(|component| !is_npm(component));
    let other_gap = component.and_then(|component| component.gap);
    let mut differences = Vec::new();
    let mut add = |kind, detail, ids: &BTreeSet<String>| {
        differences.push(Difference {
            kind,
            detail,
            ids: ids.clone(),
        });
    };
    let none = BTreeSet::new();
    let name = row
        .and_then(|row| row.name.as_deref())
        .or_else(|| Some(component?.name.as_str()));
    let name = name.unwrap_or("unknown");
    match (row, reported) {
        (Some(_), None) if names.other.contains(name) => add(
            DifferenceKind::SourceIdentity,
            "The other tool lists this name with another version or source",
            &none,
        ),
        (Some(_), None) if lists_all => add(
            DifferenceKind::Extraction,
            "The other tool did not list this package",
            &none,
        ),
        (None, Some(_)) if names.doctor.contains(name) => add(
            DifferenceKind::SourceIdentity,
            "Doctor lists this name with another version or source",
            &none,
        ),
        (None, Some(other)) if is_npm(other.component) => add(
            DifferenceKind::Extraction,
            "Doctor did not list this package",
            &none,
        ),
        _ => {}
    }
    let unread: BTreeSet<_> = row
        .iter()
        .flat_map(|row| &row.unread)
        .flat_map(|unread| unread.ids.iter().cloned())
        .collect();
    let has_own_version = row.is_none_or(|row| row.version.is_some());
    for ids in &found.only_other {
        match row {
            None => {}
            Some(_) if is_foreign => add(
                DifferenceKind::SourceIdentity,
                "The other tool used an advisory of the npm registry for a package from another source",
                ids,
            ),
            Some(_) if !has_own_version => add(
                DifferenceKind::AdvisoryInterpretation,
                "The other tool compared a version that is not valid SemVer. Doctor left it open",
                ids,
            ),
            Some(_) if !ids.is_disjoint(&unread) => add(
                DifferenceKind::AdvisoryInterpretation,
                "Doctor could not read this advisory and left it open. The other tool reported it",
                ids,
            ),
            Some(_) if !has_same_data => add(DifferenceKind::MissingData, OTHER_DATA, ids),
            Some(_) => add(
                DifferenceKind::AdvisoryInterpretation,
                "Doctor read the affected versions and found this version outside them",
                ids,
            ),
        }
    }
    for ids in &found.only_doctor {
        match (component, other_gap) {
            (None, _) if lists_all || names.other.contains(name) => {}
            (_, Some(Gap::DataMissing)) => add(
                DifferenceKind::MissingData,
                "The other tool had no advisory data for this package",
                ids,
            ),
            _ if !has_same_data => add(DifferenceKind::MissingData, OTHER_DATA, ids),
            _ => add(
                DifferenceKind::AdvisoryInterpretation,
                "Doctor found this version inside the affected versions. The other tool did not report it",
                ids,
            ),
        }
    }
    for ids in &found.regrouped {
        add(
            DifferenceKind::Grouping,
            "The tools group the same advisories in different ways",
            ids,
        );
    }
    let is_silent = !unread.is_empty()
        && !found.only_other.iter().any(|ids| !ids.is_disjoint(&unread))
        && component.is_some();
    if is_silent {
        add(
            DifferenceKind::MissingData,
            "Doctor could not read an advisory for this package. The other tool does not mention it",
            &unread,
        );
    }
    if row.is_some() && other_gap == Some(Gap::DataMissing) && found.only_doctor.is_empty() {
        add(
            DifferenceKind::MissingData,
            "The other tool had no advisory data for this package",
            &none,
        );
    }
    ComparedPackage {
        name: name.to_owned(),
        version: row
            .and_then(|row| row.raw_version.clone().or_else(|| row.version.clone()))
            .or_else(|| Some(component?.version.as_ref()?.to_string())),
        source,
        is_in_scope: !is_foreign,
        doctor: row.map(|row| row.state),
        doctor_gaps: row.map_or_else(Vec::new, |row| row.gaps.clone()),
        other: reported.map(|other| match (&other.groups[..], other_gap) {
            ([], None) => ReportedState::NoFindingReported,
            ([], Some(_)) => ReportedState::NotSettled,
            _ => ReportedState::FindingsReported,
        }),
        other_gap,
        shared: found.shared,
        only_doctor: found.only_doctor,
        only_other: found.only_other,
        differences,
    }
}

const OTHER_DATA: &str = "The tools are not known to use the same advisory data";

struct Setting<'a> {
    lists_all: bool,
    has_same_data: bool,
    names: &'a Names<'a>,
}

struct Names<'a> {
    doctor: BTreeSet<&'a str>,
    other: BTreeSet<&'a str>,
}

fn unmatched<'a>(pairs: &[(Option<&'a Outcome>, Option<&'a Reported<'a>>)]) -> Names<'a> {
    let alone = |is_doctor: bool| {
        let pairs = pairs.iter();
        pairs.filter_map(move |(row, other)| match (row, other) {
            (Some(row), None) if is_doctor => row.name.as_deref(),
            (None, Some(other)) if !is_doctor => Some(other.component.name.as_str()),
            _ => None,
        })
    };
    Names {
        doctor: alone(true).collect(),
        other: alone(false).collect(),
    }
}

fn side(run: &Evidence) -> Compared {
    let reasons = run.coverage().iter().flat_map(|row| &row.reasons);
    Compared {
        run_id: run.run().id.clone(),
        tool: run.run().producer.name.to_string(),
        version: run.run().producer.version.as_ref().map(ToString::to_string),
        status: run.run().status,
        reasons: reasons.map(ToString::to_string).collect(),
    }
}

pub fn crosscheck(saved: &SavedAssessment, doctor: &Evidence, other: &Evidence) -> Crosscheck {
    let alignment = alignment(doctor, other);
    let is_comparable = alignment.iter().all(is_aligned);
    let others = reported(other);
    let tool_run = other.run().tool_run.clone();
    let lists_all = tool_run.as_ref().and_then(|run| run.lists_all_packages) == Some(true);
    let pairs = pair(&saved.rows, &others);
    let setting = Setting {
        lists_all,
        has_same_data: alignment
            .iter()
            .any(|input| input.input == SharedInput::AdvisoryData && input.is_same == Some(true)),
        names: &unmatched(&pairs),
    };
    let mut packages: Vec<_> = pairs
        .iter()
        .map(|(row, reported)| compare(*row, *reported, &setting))
        .collect();
    packages.sort_by(|a, b| {
        let place = |package: &ComparedPackage| {
            let is_quiet = package.differences.is_empty();
            (is_quiet, package.name.clone(), package.version.clone())
        };
        place(a).cmp(&place(b))
    });
    let in_scope = || packages.iter().filter(|package| package.is_in_scope);
    let count = |pick: fn(&ComparedPackage) -> usize| in_scope().map(pick).sum();
    let agreement = is_comparable.then(|| Agreement {
        shared: count(|package| package.shared.len()),
        only_doctor: count(|package| package.only_doctor.len()),
        only_other: count(|package| package.only_other.len()),
    });
    Crosscheck {
        scope: doctor.run().scope.to_string(),
        doctor: side(doctor),
        other: side(other),
        tool_run,
        alignment,
        is_comparable,
        identities: Identities {
            doctor: saved.rows.len(),
            other: others.len(),
            shared: pairs
                .iter()
                .filter(|(row, other)| row.is_some() && other.is_some())
                .count(),
            out_of_scope: packages.len() - in_scope().count(),
        },
        agreement,
        packages,
    }
}

impl Store {
    pub fn crosschecks(&self, project: &ProjectId, runs: &[Evidence]) -> Result<Vec<Crosscheck>> {
        let of = |tool: &'static str| {
            let runs = runs.iter();
            runs.filter(move |run| run.run().producer.name.as_str() == tool)
        };
        let doctors: BTreeMap<_, _> = of(PRODUCER)
            .map(|run| (run.run().scope.as_str(), run))
            .collect();
        let mut found = Vec::new();
        for other in of(osv_scanner::PRODUCER) {
            let Some(doctor) = doctors.get(other.run().scope.as_str()) else {
                continue;
            };
            if let Some(saved) = self.assessment(project, &doctor.run().id)? {
                found.push(crosscheck(&saved, doctor, other));
            }
        }
        Ok(found)
    }
}

pub fn review_keys<'a>(
    findings: impl Iterator<Item = (&'a Evidence, &'a crate::model::Finding)>,
) -> Vec<String> {
    let findings: Vec<_> = findings.collect();
    let mut keys: Vec<_> = findings
        .iter()
        .map(|(_, finding)| finding.id.as_str().to_owned())
        .collect();
    let mut places: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for (index, (run, finding)) in findings.iter().enumerate() {
        let version = finding.installed_version.as_ref();
        let Some((component, version)) = finding.component.as_ref().zip(version) else {
            continue;
        };
        let scope = run.run().scope.as_str();
        let place = (scope, package_name(component.as_str()), version.as_str());
        places.entry(place).or_default().push(index);
    }
    for ((scope, name, version), members) in places {
        let ids: Vec<BTreeSet<String>> = members
            .iter()
            .map(|index| {
                let ids = findings[*index].1.advisories.iter();
                ids.map(ToString::to_string).collect()
            })
            .collect();
        for group in crate::detect::groups(ids.iter()) {
            if group.len() < 2 {
                continue;
            }
            let first = group.iter().flat_map(|place| &ids[*place]).min();
            let first = first.map_or("", String::as_str);
            let key = crate::identity::digest_text([scope, &name, version, first]);
            for place in group {
                keys[members[place]] = format!("g-{}", &key[..16]);
            }
        }
    }
    keys
}
