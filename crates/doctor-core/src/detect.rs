use std::collections::{BTreeMap, BTreeSet, HashMap};

use jiff::Timestamp;
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Error, Result,
    cvss::base_score,
    cyclonedx::severity_from_name,
    identity::sha256_hex,
    input::{Limits, ReportBytes, parse_json},
    inventory::{Inventory, InventoryItem, LockEntry, PackageSource},
    model::{DependencyUse, Relationship, Severity, SeveritySource},
    remote::HttpUrl,
    text::SafeText,
};

pub const MATCHER: &str = "yarn_classic/osv/3";

const ECOSYSTEM: &str = "npm";
const SHAPE: Error = Error::InvalidRecord(
    "the advisory file is not a JSON array of OSV records, each with an id and the affected packages",
);

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Affected,
    Unresolved,
    NotAffected,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Gap {
    NameUnreadable,
    OtherSource,
    VersionUnreadable,
    AdvisoryUnreadable,
    VersionMissing,
    DataMissing,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UnreadReason {
    RangeInvalid,
    RangeTypeUnknown,
    VersionListInvalid,
    NoVersions,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadAdvisory {
    pub ids: BTreeSet<String>,
    pub reason: UnreadReason,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixState {
    Available,
    Unavailable,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub rule: String,
    pub ids: BTreeSet<String>,
    pub title: SafeText,
    pub severity: Severity,
    pub severity_label: Option<SafeText>,
    #[serde(default)]
    pub severity_source: Option<SeveritySource>,
    pub affected_range: Option<SafeText>,
    pub fix: FixState,
    pub fixed_in: BTreeSet<String>,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub reference: Option<HttpUrl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assessed {
    pub name: Option<String>,
    pub version: Option<String>,
    pub dependency_use: DependencyUse,
    pub relationship: Relationship,
    pub state: State,
    pub gap: Option<Gap>,
    pub gaps: Vec<Gap>,
    pub is_complete: bool,
    pub instance: Option<String>,
    pub raw_version: Option<String>,
    pub source: Option<PackageSource>,
    pub source_host: Option<String>,
    pub entries: Vec<LockEntry>,
    pub issues: Vec<BTreeSet<String>>,
    pub details: Vec<Issue>,
    pub unread: Vec<UnreadAdvisory>,
    #[serde(skip)]
    pub brought_in_by: Option<String>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Excluded {
    pub withdrawn: usize,
    pub other_ecosystem: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detection {
    pub advisories_sha256: String,
    pub lockfile_sha256: String,
    pub advisories: usize,
    pub excluded: Excluded,
    pub components: usize,
    pub affected: usize,
    pub not_affected: usize,
    pub unresolved: usize,
    pub incomplete: usize,
    pub missing_edges: bool,
    pub workspace: bool,
    pub parser: String,
    pub rows: Vec<Assessed>,
}

impl Detection {
    pub fn has_gap(&self) -> bool {
        self.components == 0 || self.incomplete > 0 || self.missing_edges || self.workspace
    }
}

impl FixState {
    fn of(fixed_in: &BTreeSet<String>) -> Self {
        if fixed_in.is_empty() {
            Self::Unavailable
        } else {
            Self::Available
        }
    }
}

impl Issue {
    pub(crate) fn unknown(id: &str) -> Self {
        Self {
            rule: SafeText::new(id).to_string(),
            ids: BTreeSet::new(),
            title: SafeText::new(id),
            severity: Severity::Unknown,
            severity_label: None,
            severity_source: None,
            affected_range: None,
            fix: FixState::Unavailable,
            fixed_in: BTreeSet::new(),
            reference: None,
        }
    }

    pub(crate) fn joined(parts: Vec<Self>) -> Option<Self> {
        if parts.len() < 2 {
            return parts.into_iter().next();
        }
        let ranges = parts.iter().flat_map(|part| &part.affected_range);
        let ranges: BTreeSet<_> = ranges.map(SafeText::as_str).collect();
        let ranges: Vec<_> = ranges.into_iter().collect();
        let affected_range = Some(SafeText::new(&ranges.join(" || ")));
        let mut ids = BTreeSet::new();
        let mut fixed_in = BTreeSet::new();
        for part in &parts {
            ids.extend(part.ids.iter().cloned());
            fixed_in.extend(part.fixed_in.iter().cloned());
        }
        let worst = parts.into_iter().min_by_key(|part| part.severity)?;
        Some(Self {
            rule: rule_of(&ids),
            fix: FixState::of(&fixed_in),
            ids,
            fixed_in,
            affected_range,
            ..worst
        })
    }
}

pub fn groups<'a>(lists: impl Iterator<Item = &'a BTreeSet<String>>) -> Vec<Vec<usize>> {
    fn root(parents: &mut [usize], mut place: usize) -> usize {
        while parents[place] != place {
            parents[place] = parents[parents[place]];
            place = parents[place];
        }
        place
    }
    let mut parents = Vec::new();
    let mut owners: HashMap<&str, usize> = HashMap::new();
    for (place, ids) in lists.enumerate() {
        parents.push(place);
        for id in ids {
            let owner = *owners.entry(id).or_insert(place);
            let owner = root(&mut parents, owner);
            let own = root(&mut parents, place);
            parents[owner.max(own)] = owner.min(own);
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for place in 0..parents.len() {
        let root = root(&mut parents, place);
        groups.entry(root).or_default().push(place);
    }
    groups.into_values().collect()
}

pub struct AdvisorySet {
    digest: String,
    total: usize,
    excluded: Excluded,
    withdrawn: BTreeSet<String>,
    max_text: usize,
    records: Vec<Record>,
    by_name: HashMap<String, Vec<(usize, Affected)>>,
}

type Rating = (Severity, SafeText, SeveritySource);

struct Record {
    ids: BTreeSet<String>,
    title: SafeText,
    severity: Option<Rating>,
    reference: Option<HttpUrl>,
}

struct Affected {
    versions: Vec<Version>,
    ranges: Vec<Vec<Event>>,
    unread: Option<UnreadReason>,
    severity: Option<Rating>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edge {
    Fixed,
    Introduced,
    LastAffected,
    Limit,
}

struct Event {
    edge: Edge,
    at: Option<Version>,
}

impl Event {
    fn read(event: &Value) -> Option<Self> {
        let (edge, at) = [
            ("introduced", Edge::Introduced),
            ("fixed", Edge::Fixed),
            ("last_affected", Edge::LastAffected),
            ("limit", Edge::Limit),
        ]
        .into_iter()
        .find_map(|(name, edge)| Some((edge, event[name].as_str()?)))?;
        let at = match (&edge, at) {
            (Edge::Introduced, "0") => None,
            _ => Some(Version::parse(at).ok()?),
        };
        Some(Self { edge, at })
    }
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn read_range(range: &Value) -> Option<Vec<Event>> {
    let mut events: Vec<_> = list(&range["events"])
        .iter()
        .map(Event::read)
        .collect::<Option<_>>()?;
    let opens = |event: &Event| matches!(event.edge, Edge::Introduced);
    if !events.iter().any(opens) {
        return None;
    }
    events.sort_by(|a, b| {
        let order = match (&a.at, &b.at) {
            (Some(a), Some(b)) => a.cmp_precedence(b),
            (a, b) => a.is_some().cmp(&b.is_some()),
        };
        order.then(a.edge.cmp(&b.edge))
    });
    Some(events)
}

fn is_inside(events: &[Event], version: &Version) -> bool {
    let mut is_affected = false;
    let mut limits = Vec::new();
    for event in events {
        let order = event.at.as_ref().map(|at| version.cmp_precedence(at));
        match event.edge {
            Edge::Introduced if order.is_none_or(|order| order.is_ge()) => is_affected = true,
            Edge::Fixed if order.is_some_and(|order| order.is_ge()) => is_affected = false,
            Edge::LastAffected if order.is_some_and(|order| order.is_gt()) => is_affected = false,
            Edge::Limit => limits.push(order.is_some_and(|order| order.is_lt())),
            _ => {}
        }
    }
    is_affected && (limits.is_empty() || limits.contains(&true))
}

fn describe_range(events: &[Event]) -> Vec<String> {
    let limits: Vec<_> = events
        .iter()
        .filter(|event| event.edge == Edge::Limit)
        .filter_map(|event| event.at.as_ref())
        .collect();
    let limit = limits.into_iter().max_by(|a, b| a.cmp_precedence(b));
    let mut parts = Vec::new();
    let mut open: Option<Option<&Version>> = None;
    let mut close = |start: Option<&Version>, end: Option<String>| {
        let start = start.map(|start| format!(">={start}"));
        let limit = limit.map(|limit| format!("<{limit}"));
        let words: Vec<_> = [start, end, limit].into_iter().flatten().collect();
        parts.push(if words.is_empty() {
            "*".to_owned()
        } else {
            words.join(" ")
        });
    };
    for event in events {
        match (&event.edge, &event.at, open) {
            (Edge::Introduced, at, None) => open = Some(at.as_ref()),
            (Edge::Fixed, Some(at), Some(start)) => {
                close(start, Some(format!("<{at}")));
                open = None;
            }
            (Edge::LastAffected, Some(at), Some(start)) => {
                close(start, Some(format!("<={at}")));
                open = None;
            }
            _ => {}
        }
    }
    if let Some(start) = open {
        close(start, None);
    }
    parts
}

fn read_severity(record: &Value) -> Option<Rating> {
    let named = record["database_specific"]["severity"].as_str();
    let named = named.map(|name| {
        let source = SeveritySource::AdvisoryDatabase;
        (severity_from_name(name), SafeText::new(name), source)
    });
    let scored = || {
        list(&record["severity"]).iter().find_map(|entry| {
            let vector = entry["score"].as_str()?;
            let score = base_score(vector)?;
            Some((
                Severity::from_score(score),
                SafeText::new(&format!("CVSS {score:.1}")),
                SeveritySource::CvssVector,
            ))
        })
    };
    named
        .filter(|(severity, ..)| *severity != Severity::Unknown)
        .or_else(scored)
}

pub(crate) fn rule_of(ids: &BTreeSet<String>) -> String {
    let rank = |id: &&String| (!id.starts_with("GHSA-"), !id.starts_with("CVE-"));
    ids.iter().min_by_key(rank).cloned().unwrap_or_default()
}

impl Record {
    fn read(record: &Value) -> Result<Self> {
        let id = record["id"].as_str().ok_or(SHAPE)?;
        let aliases = list(&record["aliases"]).iter().filter_map(Value::as_str);
        let ids = aliases.chain([id]);
        Ok(Self {
            title: SafeText::new(record["summary"].as_str().unwrap_or(id)),
            severity: read_severity(record),
            reference: list(&record["references"])
                .iter()
                .find_map(|reference| HttpUrl::parse(reference["url"].as_str()?)),
            ids: ids.map(|id| SafeText::new(id).to_string()).collect(),
        })
    }

    fn issue(&self, entry: Option<&Affected>, version: Option<&Version>) -> Issue {
        let severity = self.severity.as_ref();
        let severity = severity.or_else(|| entry?.severity.as_ref());
        let fixes = entry
            .zip(version)
            .map(|(entry, version)| entry.fixes(version));
        let fixed_in: BTreeSet<_> = fixes.into_iter().flatten().collect();
        let range = entry.filter(|entry| version.is_some() || entry.unread.is_none());
        Issue {
            rule: rule_of(&self.ids),
            ids: self.ids.clone(),
            title: self.title.clone(),
            severity: severity.map_or(Severity::Unknown, |(severity, ..)| *severity),
            severity_label: severity.map(|(_, label, _)| label.clone()),
            severity_source: severity.map(|(.., source)| *source),
            affected_range: range.map(|entry| SafeText::new(&entry.range())),
            fix: FixState::of(&fixed_in),
            fixed_in,
            reference: self.reference.clone(),
        }
    }
}

pub(crate) fn issue_of(
    record: &Value,
    ecosystem: &str,
    name: &str,
    version: Option<&str>,
) -> Option<Issue> {
    let version = version.and_then(|version| Version::parse(version).ok());
    let entries: Vec<_> = list(&record["affected"])
        .iter()
        .filter(|entry| {
            let package = &entry["package"];
            package["name"].as_str() == Some(name)
                && package["ecosystem"].as_str() == Some(ecosystem)
        })
        .map(Affected::read)
        .collect();
    let applied = version
        .as_ref()
        .and_then(|version| entries.iter().find(|entry| entry.applies(version)));
    let entry = applied.or(entries.first());
    let record = Record::read(record).ok()?;
    Some(record.issue(entry, version.as_ref()))
}

impl Affected {
    fn read(affected: &Value) -> Self {
        let listed = list(&affected["versions"]);
        let versions = listed.iter().filter_map(Value::as_str);
        let versions = versions.filter_map(|version| Version::parse(version).ok());
        let versions: Vec<_> = versions.collect();
        let mut ranges = Vec::new();
        let mut unread = None;
        for range in list(&affected["ranges"]) {
            match range["type"].as_str() {
                Some("GIT") => {}
                Some("SEMVER" | "ECOSYSTEM") => match read_range(range) {
                    Some(events) => ranges.push(events),
                    None => unread = Some(UnreadReason::RangeInvalid),
                },
                _ => unread = unread.or(Some(UnreadReason::RangeTypeUnknown)),
            }
        }
        if versions.len() < listed.len() {
            unread = unread.or(Some(UnreadReason::VersionListInvalid));
        } else if ranges.is_empty() && versions.is_empty() {
            unread = unread.or(Some(UnreadReason::NoVersions));
        }
        Self {
            versions,
            ranges,
            unread,
            severity: read_severity(affected),
        }
    }

    fn range(&self) -> String {
        let mut parts: Vec<_> = self.ranges.iter().flat_map(|r| describe_range(r)).collect();
        let is_covered = |version: &Version| self.ranges.iter().any(|r| is_inside(r, version));
        let single = self.versions.iter().filter(|version| !is_covered(version));
        parts.extend(single.map(|version| format!("={version}")));
        parts.join(" || ")
    }

    fn fixes(&self, version: &Version) -> impl Iterator<Item = String> {
        let inside = self
            .ranges
            .iter()
            .filter(move |range| is_inside(range, version));
        inside.filter_map(move |range| {
            range
                .iter()
                .filter(|event| event.edge == Edge::Fixed)
                .filter_map(|event| event.at.as_ref())
                .find(|at| at.cmp_precedence(version).is_gt())
                .map(ToString::to_string)
        })
    }

    fn applies(&self, version: &Version) -> bool {
        let is_listed = self
            .versions
            .iter()
            .any(|listed| listed.cmp_precedence(version).is_eq());
        is_listed || self.ranges.iter().any(|range| is_inside(range, version))
    }
}

impl AdvisorySet {
    pub fn parse(bytes: &ReportBytes, limits: &Limits, now: Timestamp) -> Result<Self> {
        let json = parse_json(bytes.as_slice(), limits)?;
        let records = json.as_array().ok_or(SHAPE)?;
        limits.check_results(records.len())?;
        let mut set = Self {
            digest: sha256_hex(bytes.as_slice()),
            total: records.len(),
            excluded: Excluded::default(),
            withdrawn: BTreeSet::new(),
            max_text: limits.max_expanded_bytes,
            records: Vec::new(),
            by_name: HashMap::new(),
        };
        for record in records {
            let id = record["id"].as_str().ok_or(SHAPE)?;
            let affected = record["affected"].as_array();
            let withdrawn = record["withdrawn"].as_str();
            let withdrawn = withdrawn.and_then(|time| time.parse::<Timestamp>().ok());
            if withdrawn.is_some_and(|time| time <= now) {
                set.excluded.withdrawn += 1;
                set.withdrawn.insert(SafeText::new(id).to_string());
                continue;
            }
            let mut is_other = true;
            for affected in affected.filter(|list| !list.is_empty()).ok_or(SHAPE)? {
                let package = &affected["package"];
                let name = package["name"].as_str().ok_or(SHAPE)?;
                if package["ecosystem"].as_str().ok_or(SHAPE)? == ECOSYSTEM {
                    let known = set.by_name.entry(name.to_owned()).or_default();
                    known.push((set.records.len(), Affected::read(affected)));
                    is_other = false;
                }
            }
            set.excluded.other_ecosystem += usize::from(is_other);
            set.records.push(Record::read(record)?);
        }
        Ok(set)
    }

    pub fn len(&self) -> usize {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub fn is_withdrawn(&self, ids: &[SafeText]) -> bool {
        ids.iter().any(|id| self.withdrawn.contains(id.as_str()))
    }

    pub fn lists(&self, name: &str, ids: &[SafeText]) -> bool {
        let known = self.by_name.get(name).into_iter().flatten();
        let mut known = known.map(|(index, _)| &self.records[*index].ids);
        known.any(|known| ids.iter().any(|id| known.contains(id.as_str())))
    }

    fn judge(&self, name: &str, version: &Version) -> (State, Vec<Issue>, Vec<UnreadAdvisory>) {
        let known = self.by_name.get(name).map_or(&[][..], Vec::as_slice);
        let applied: Vec<_> = known.iter().filter(|(_, e)| e.applies(version)).collect();
        let ids = applied.iter().map(|(index, _)| &self.records[*index].ids);
        let mut issues: Vec<Issue> = groups(ids)
            .into_iter()
            .filter_map(|group| {
                let parts = group.into_iter().map(|place| {
                    let (index, entry) = applied[place];
                    self.records[*index].issue(Some(entry), Some(version))
                });
                Issue::joined(parts.collect())
            })
            .collect();
        issues.sort_by(|a, b| a.ids.cmp(&b.ids));
        let matched: BTreeSet<_> = applied.iter().map(|(index, _)| *index).collect();
        let unread: BTreeMap<_, _> = known
            .iter()
            .filter(|(index, _)| !matched.contains(index))
            .filter_map(|(index, entry)| Some((*index, entry.unread?)))
            .collect();
        let unread: Vec<_> = unread
            .into_iter()
            .map(|(index, reason)| UnreadAdvisory {
                ids: self.records[index].ids.clone(),
                reason,
            })
            .collect();
        let state = if !issues.is_empty() {
            State::Affected
        } else if !unread.is_empty() {
            State::Unresolved
        } else {
            State::NotAffected
        };
        (state, issues, unread)
    }

    fn assess_item(&self, item: &InventoryItem) -> Assessed {
        let version = item.version.as_deref().and_then(|v| Version::parse(v).ok());
        let is_known_missing = item.source.is_some() && item.raw_version.is_none();
        let is_other_source = match item.source {
            Some(source) => source != PackageSource::Registry,
            None => item.unsupported && item.name.is_some() && version.is_some(),
        };
        let mut gaps: Vec<_> = [
            (item.name.is_none(), Gap::NameUnreadable),
            (version.is_none() && is_known_missing, Gap::VersionMissing),
            (
                version.is_none() && !is_known_missing,
                Gap::VersionUnreadable,
            ),
            (is_other_source, Gap::OtherSource),
        ]
        .into_iter()
        .filter_map(|(applies, gap)| applies.then_some(gap))
        .collect();
        let (state, details, unread) = match (&item.name, &version) {
            (Some(name), Some(version)) if gaps.is_empty() => self.judge(name, version),
            _ => (State::Unresolved, Vec::new(), Vec::new()),
        };
        if !unread.is_empty() {
            gaps.push(Gap::AdvisoryUnreadable);
        }
        Assessed {
            name: item.name.clone(),
            version: item.version.clone(),
            dependency_use: item.dependency_use,
            relationship: item.relationship,
            state,
            gap: gaps.first().copied(),
            is_complete: gaps.is_empty(),
            gaps,
            instance: item.instance.clone(),
            raw_version: item.raw_version.clone(),
            source: item.source,
            source_host: item.source_host.clone(),
            entries: item.entries.clone(),
            issues: details.iter().map(|issue| issue.ids.clone()).collect(),
            details,
            unread,
            brought_in_by: item.brought_in_by.clone(),
        }
    }

    pub fn assess(&self, inventory: &Inventory) -> Result<Detection> {
        let mut left = self.max_text;
        let mut rows: Vec<Assessed> = Vec::with_capacity(inventory.components.len());
        for item in &inventory.components {
            let row = self.assess_item(item);
            let unread = row.unread.iter().map(|advisory| &advisory.ids);
            let ids = row.issues.iter().chain(unread).flatten();
            let ids = ids.map(String::len).sum();
            left = left.checked_sub(ids).ok_or(Error::ExpandsTooFar {
                limit_bytes: self.max_text,
            })?;
            rows.push(row);
        }
        rows.sort_by(|a, b| {
            let place = |row: &Assessed| (row.state, row.source);
            (place(a).0, &a.name, &a.version, place(a).1, &a.entries).cmp(&(
                place(b).0,
                &b.name,
                &b.version,
                place(b).1,
                &b.entries,
            ))
        });
        let count = |state| rows.iter().filter(|row| row.state == state).count();
        Ok(Detection {
            advisories_sha256: self.digest.clone(),
            lockfile_sha256: inventory.summary.lockfile_sha256.clone(),
            advisories: self.total,
            excluded: self.excluded,
            components: rows.len(),
            affected: count(State::Affected),
            not_affected: count(State::NotAffected),
            unresolved: count(State::Unresolved),
            incomplete: rows.iter().filter(|row| !row.is_complete).count(),
            missing_edges: inventory.summary.missing_edges,
            workspace: inventory.summary.workspace,
            parser: inventory.summary.parser.clone(),
            rows,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yarn_lock::{YarnLock, input_text, lock_text};
    use serde_json::json;

    fn set(records: &Value) -> Result<AdvisorySet> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("advisories.json");
        std::fs::write(&path, records.to_string()).unwrap();
        let bytes = crate::input::read_report(&path, &Limits::DEFAULT).unwrap();
        let now = "2026-06-01T00:00:00Z".parse().unwrap();
        AdvisorySet::parse(&bytes, &Limits::DEFAULT, now)
    }

    fn advisory(id: &str, name: &str, events: &Value) -> Value {
        json!({"id": id, "affected": [{"package": {"ecosystem": "npm", "name": name},
            "ranges": [{"type": "SEMVER", "events": events}]}]})
    }

    fn state(record: &Value, version: &str) -> State {
        let version = Version::parse(version).unwrap();
        let set = set(&json!([record])).unwrap();
        let (state, issues, _) = set.judge("left", &version);
        let range = issues
            .first()
            .and_then(|issue| issue.affected_range.clone());
        if let Some(range) = range {
            let is_in = crate::yarn_lock::is_in_range(range.as_str(), &version.to_string());
            assert_eq!(is_in, Some(true), "{range} {version}");
        }
        state
    }

    #[test]
    fn a_described_range_holds_the_same_versions_as_its_events() {
        let steps = ["0", "1.0.0-rc.1", "1.0.0", "1.5.0", "2.0.0"];
        let versions = [
            "0.0.0-a",
            "0.9.0",
            "1.0.0-rc.1",
            "1.0.0",
            "1.2.0",
            "1.5.0",
            "1.9.0",
            "2.0.0",
            "3.0.0",
        ];
        let kinds = ["introduced", "fixed", "last_affected", "limit"];
        for first in steps {
            for second in steps {
                for third in steps {
                    for (one, two) in kinds.iter().flat_map(|a| kinds.map(|b| (*a, b))) {
                        let events =
                            json!([{ "introduced": first }, { one: second }, { two: third }]);
                        let Some(events) = read_range(&json!({"events": events})) else {
                            continue;
                        };
                        let text = describe_range(&events).join(" || ");
                        for version in versions {
                            let parsed = Version::parse(version).unwrap();
                            let is_described = !text.is_empty()
                                && crate::yarn_lock::is_in_range(&text, version).unwrap();
                            assert_eq!(
                                is_described,
                                is_inside(&events, &parsed),
                                "{text} {version}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn an_issue_keeps_the_worst_severity_and_says_when_no_fix_is_known() {
        let open = json!([{"introduced": "0"}]);
        let mut scored = advisory("CVE-1", "left", &open);
        scored["severity"] =
            json!([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]);
        let mut named = advisory(
            "GHSA-1",
            "left",
            &json!([{"introduced": "0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"fixed": "2.5.0"}]),
        );
        named["aliases"] = json!(["CVE-1"]);
        named["database_specific"] = json!({"severity": "MODERATE"});
        let alone = advisory("CVE-2", "left", &open);
        let set = set(&json!([scored, named, alone])).unwrap();
        let (_, issues, _) = set.judge("left", &Version::parse("1.0.0").unwrap());
        let shown: Vec<_> = issues
            .iter()
            .map(|i| (i.rule.as_str(), i.severity, i.fix, i.fixed_in.len()))
            .collect();
        assert_eq!(
            shown,
            [
                ("GHSA-1", Severity::Critical, FixState::Available, 1),
                ("CVE-2", Severity::Unknown, FixState::Unavailable, 0)
            ]
        );
        assert!(issues[0].fixed_in.contains("1.5.0"));
        assert_eq!(
            issues[0].severity_label.as_ref().unwrap().as_str(),
            "CVSS 9.8"
        );
    }

    #[test]
    fn a_range_is_read_in_version_order_with_exact_edges() {
        use State::{Affected, NotAffected};
        let fixed = json!([{"introduced": "1.2.0"}, {"fixed": "1.10.0"}]);
        let last = json!([{"introduced": "0"}, {"last_affected": "1.10.0"}]);
        let twice = json!([{"fixed": "3.1.0"}, {"introduced": "3.0.0"}, {"fixed": "1.5.0"}, {"introduced": "0"}]);
        let limited = json!([{"introduced": "0"}, {"limit": "2.0.0"}]);
        let only = json!([{"last_affected": "4.0.0"}, {"introduced": "4.0.0"}]);
        let again = json!([{"introduced": "2.0.0"}, {"fixed": "2.0.0"}, {"introduced": "1.0.0"}]);
        for (events, version, expected) in [
            (&fixed, "1.1.9", NotAffected),
            (&fixed, "1.2.0-rc.1", NotAffected),
            (&fixed, "1.2.0", Affected),
            (&fixed, "1.9.0", Affected),
            (&fixed, "1.10.0-rc.1", Affected),
            (&fixed, "1.10.0", NotAffected),
            (&fixed, "1.10.0+build.7", NotAffected),
            (&last, "0.0.0-alpha", Affected),
            (&last, "1.10.0+build.7", Affected),
            (&last, "1.10.1", NotAffected),
            (&twice, "1.4.9", Affected),
            (&twice, "2.0.0", NotAffected),
            (&twice, "3.0.5", Affected),
            (&twice, "3.1.0", NotAffected),
            (&limited, "1.9.9", Affected),
            (&limited, "2.0.0", NotAffected),
            (&only, "3.9.9", NotAffected),
            (&only, "4.0.0", Affected),
            (&only, "4.0.1", NotAffected),
            (&again, "1.5.0", Affected),
            (&again, "2.0.0", Affected),
        ] {
            let record = advisory("A", "left", events);
            assert_eq!(state(&record, version), expected, "{events} {version}");
        }
    }

    #[test]
    fn data_that_cannot_be_read_never_clears_a_package() {
        let of = |affected: Value| {
            let mut affected = affected;
            affected["package"] = json!({"ecosystem": "npm", "name": "left"});
            state(&json!({"id": "A", "affected": [affected]}), "1.0.0")
        };
        let git = json!({"type": "GIT", "events": [{"introduced": "0"}]});
        let broken = json!({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "next"}]});
        let past = json!({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.9.0"}]});
        assert_eq!(of(json!({})), State::Unresolved);
        assert_eq!(of(json!({"ranges": [git]})), State::Unresolved);
        assert_eq!(of(json!({"ranges": [broken]})), State::Unresolved);
        assert_eq!(of(json!({"ranges": [past, broken]})), State::Unresolved);
        assert_eq!(of(json!({"ranges": [past, git]})), State::NotAffected);
        let listed = json!({"ranges": [broken], "versions": ["1.0.0"]});
        assert_eq!(of(listed), State::Affected);
        assert_eq!(
            of(json!({"ranges": [git], "versions": ["1.0.1"]})),
            State::NotAffected
        );
        for wrong in [
            json!({}),
            json!([{"affected": []}]),
            json!([{"id": "A"}]),
            json!([{"id": "A", "affected": [{}]}]),
        ] {
            assert_eq!(set(&wrong).err(), Some(SHAPE), "{wrong}");
        }
    }

    #[test]
    fn every_component_gets_one_state_and_equal_advisories_are_one_issue() {
        let open = json!([{"introduced": "0"}, {"fixed": "2.0.0"}]);
        let with = |id: &str, name: &str, aliases: Value| {
            let mut record = advisory(id, name, &open);
            record["aliases"] = aliases;
            record
        };
        let mut withdrawn = with("W", "right", json!([]));
        withdrawn["withdrawn"] = json!("2026-01-01T00:00:00Z");
        let mut other = with("O", "right", json!([]));
        other["affected"][0]["package"]["ecosystem"] = json!("PyPI");
        let set = set(&json!([
            with("A", "left", json!(["C-1"])),
            with("D", "left", json!([])),
            with("B", "left", json!(["C-2"])),
            with("E", "left", json!(["C-1", "C-2"])),
            withdrawn,
            other
        ]))
        .unwrap();
        let lock = "left@^1.0.0:\n  version \"1.0.0\"\n\nleft@^2.0.0:\n  version \"2.0.0\"\n\n\"old@npm:left@^1.1.0\":\n  version \"1.1.0\"\n\nright@^1.0.0:\n  version \"1.0.0\"\n\n\"mine@git+https://example.com/mine.git\":\n  version \"1.0.0\"\n";
        let manifest = r#"{"dependencies": {"left": "^1.0.0", "old": "npm:left@^1.1.0", "right": "^1.0.0",
            "mine": "git+https://example.com/mine.git"}, "devDependencies": {"left": "^2.0.0"}}"#;
        let found = set.assess(lock_text(lock, manifest).unwrap().inventory());
        let found = found.unwrap();
        let rows: Vec<_> = found
            .rows
            .iter()
            .map(|row| json!([row.name, row.version, row.state, row.issues]))
            .collect();
        let issues = json!([["A", "B", "C-1", "C-2", "E"], ["D"]]);
        assert_eq!(
            json!(rows),
            json!([
                ["left", "1.0.0", "affected", issues],
                ["left", "1.1.0", "affected", issues],
                ["mine", "1.0.0", "unresolved", []],
                ["left", "2.0.0", "not_affected", []],
                ["right", "1.0.0", "not_affected", []]
            ])
        );
        assert_eq!(
            (found.components, found.affected, found.not_affected),
            (5, 2, 2)
        );
        assert!(found.has_gap());
        let lock = "left@^1.0.0:\n  resolved \"https://registry.example/left.tgz\"\n\nright@^1.0.0:\n  version \"1.0.0\"\n";
        let manifest = r#"{"dependencies": {"left": "^1.0.0", "right": "^1.0.0"}}"#;
        let (lock, manifest) = input_text(lock, manifest);
        let gaps = YarnLock::inventory_with_gaps(&lock, &manifest, &Limits::DEFAULT);
        let found = set.assess(&gaps.unwrap()).unwrap();
        let rows = found.rows.iter();
        let rows: Vec<_> = rows
            .map(|row| (row.version.as_deref(), row.state))
            .collect();
        assert_eq!(
            rows,
            [
                (None, State::Unresolved),
                (Some("1.0.0"), State::NotAffected)
            ]
        );
        assert!(found.has_gap());
        let empty = set.assess(lock_text("", "{}").unwrap().inventory());
        let empty = empty.unwrap();
        assert!(empty.has_gap());
    }

    #[test]
    fn versions_that_cannot_be_read_leave_the_package_undecided() {
        let record = |versions: Value| {
            json!({"id": "A", "affected": [{"package": {"ecosystem": "npm", "name": "left"},
                "versions": versions}]})
        };
        assert_eq!(
            state(&record(json!(["v1.5.0"])), "1.5.0"),
            State::Unresolved
        );
        assert_eq!(
            state(&record(json!(["1.4.0", "=1.5.0"])), "1.5.0"),
            State::Unresolved
        );
        assert_eq!(
            state(&record(json!(["1.4.0"])), "1.5.0"),
            State::NotAffected
        );
        assert_eq!(
            state(&record(json!(["1.5.0", 7])), "1.5.0"),
            State::Affected
        );
        assert_eq!(
            state(&record(json!(["1.4.0", 7])), "1.5.0"),
            State::Unresolved
        );
    }

    #[test]
    fn only_a_past_withdrawal_date_drops_an_advisory() {
        let cases = [
            (json!("2026-01-01T00:00:00Z"), State::NotAffected),
            (json!("2999-01-01T00:00:00Z"), State::Affected),
            (json!(""), State::Affected),
            (json!(false), State::Affected),
            (json!(true), State::Affected),
            (json!(null), State::Affected),
        ];
        for (value, expected) in cases {
            let mut record = advisory("A", "left", &json!([{"introduced": "0"}]));
            record["withdrawn"] = value.clone();
            assert_eq!(state(&record, "1.5.0"), expected, "{value}");
        }
    }

    #[test]
    fn an_advisory_that_names_no_package_is_refused() {
        assert!(set(&json!([{"id": "A", "affected": []}])).is_err());
    }

    #[test]
    fn repeated_ids_cannot_grow_without_a_limit() {
        let mut record = advisory("A", "left", &json!([{"introduced": "0"}]));
        let aliases: Vec<_> = (0..5000).map(|index| format!("{index:0>200}")).collect();
        record["aliases"] = json!(aliases);
        let mut lock = String::new();
        for minor in 0..100 {
            lock.push_str(&format!("left@1.{minor}.0:\n  version \"1.{minor}.0\"\n\n"));
        }
        let lock = lock_text(&lock, "{}").unwrap();
        let found = set(&json!([record])).unwrap().assess(lock.inventory());
        assert!(matches!(found, Err(Error::ExpandsTooFar { .. })));
    }

    #[test]
    fn a_match_and_an_unreadable_advisory_are_reported_together() {
        let good = advisory(
            "A",
            "left",
            &json!([{"introduced": "0"}, {"fixed": "2.0.0"}]),
        );
        let bad = advisory("B", "left", &json!([{"introduced": "0"}, {"fixed": "2.x"}]));
        let mut both = advisory("C", "left", &json!([{"introduced": "0"}]));
        both["affected"][0]["ranges"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "SEMVER", "events": [{"introduced": "x"}]}));
        let lock = "left@^1.0.0:\n  version \"1.0.0\"\n\nright@^1.0.0:\n  version \"1.0.0\"\n";
        let manifest = r#"{"dependencies": {"left": "^1.0.0", "right": "^1.0.0"}}"#;
        let lock = lock_text(lock, manifest).unwrap();
        let found = set(&json!([good, bad, both])).unwrap();
        let found = found.assess(lock.inventory()).unwrap();
        let left = &found.rows[0];
        assert_eq!((left.state, left.is_complete), (State::Affected, false));
        assert_eq!(left.issues.len(), 2);
        assert_eq!(left.gaps, [Gap::AdvisoryUnreadable]);
        assert_eq!(left.unread.len(), 1);
        assert!(left.unread[0].ids.contains("B"));
        assert_eq!(left.unread[0].reason, UnreadReason::RangeInvalid);
        assert_eq!(
            (found.affected, found.unresolved, found.incomplete),
            (1, 0, 1)
        );
        assert!(found.has_gap());
        assert!(found.rows[1].is_complete);
    }

    #[test]
    fn a_registry_match_does_not_reach_a_local_copy_of_the_same_version() {
        let record = advisory("A", "left", &json!([{"introduced": "0"}]));
        let lock = "left@^1.0.0:\n  version \"1.0.0\"\n\n\"left@file:../private/left\":\n  version \"1.0.0\"\n";
        let manifest = r#"{"dependencies": {"left": "^1.0.0"}}"#;
        let lock = lock_text(lock, manifest).unwrap();
        let found = set(&json!([record])).unwrap();
        let found = found.assess(lock.inventory()).unwrap();
        let rows: Vec<_> = found
            .rows
            .iter()
            .map(|row| (row.state, row.source, row.issues.len(), row.gaps.clone()))
            .collect();
        assert_eq!(
            rows,
            [
                (State::Affected, Some(PackageSource::Registry), 1, vec![]),
                (
                    State::Unresolved,
                    Some(PackageSource::File),
                    0,
                    vec![Gap::OtherSource]
                )
            ]
        );
        assert_ne!(found.rows[0].instance, found.rows[1].instance);
        assert!(!serde_json::to_string(&found).unwrap().contains("private"));
    }

    #[test]
    fn missing_and_invalid_versions_stay_apart_and_readable() {
        let lock = "a@1:\n  version \"1.2\"\n\nb@1:\n  version \"1.02.3\"\n\nc@1:\n  resolved \"https://registry.example/c.tgz\"\n\nd@1:\n  version \"1.0.0\"\n";
        let manifest = r#"{"dependencies": {"a": "1", "b": "1", "c": "1", "d": "1"}}"#;
        let (lock, manifest) = input_text(lock, manifest);
        let gaps = YarnLock::inventory_with_gaps(&lock, &manifest, &Limits::DEFAULT);
        let found = set(&json!([])).unwrap().assess(&gaps.unwrap()).unwrap();
        let mut rows: Vec<_> = found
            .rows
            .iter()
            .map(|row| {
                (
                    row.name.as_deref().unwrap(),
                    row.version.as_deref(),
                    row.raw_version.as_deref(),
                    row.gap,
                )
            })
            .collect();
        rows.sort_by_key(|row| row.0);
        assert_eq!(
            rows,
            [
                ("a", None, Some("1.2"), Some(Gap::VersionUnreadable)),
                ("b", None, Some("1.02.3"), Some(Gap::VersionUnreadable)),
                ("c", None, None, Some(Gap::VersionMissing)),
                ("d", Some("1.0.0"), Some("1.0.0"), None)
            ]
        );
    }
}
