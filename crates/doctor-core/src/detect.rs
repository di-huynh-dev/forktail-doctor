use std::collections::{BTreeMap, BTreeSet, HashMap};

use semver::Version;
use serde::Serialize;
use serde_json::Value;

use crate::{
    Error, Result,
    identity::sha256_hex,
    input::{Limits, ReportBytes, parse_json},
    inventory::Inventory,
    model::DependencyUse,
    text::SafeText,
};

const ECOSYSTEM: &str = "npm";
const SHAPE: Error = Error::InvalidRecord(
    "the advisory file is not a JSON array of OSV records, each with an id and the affected packages",
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Affected,
    Unresolved,
    NotAffected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assessed {
    pub name: Option<String>,
    pub version: Option<String>,
    pub dependency_use: DependencyUse,
    pub state: State,
    pub issues: Vec<BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detection {
    pub advisories_sha256: String,
    pub lockfile_sha256: String,
    pub advisories: usize,
    pub components: usize,
    pub affected: usize,
    pub not_affected: usize,
    pub unresolved: usize,
    pub missing_edges: bool,
    pub workspace: bool,
    pub rows: Vec<Assessed>,
}

impl Detection {
    pub fn has_gap(&self) -> bool {
        self.components == 0 || self.unresolved > 0 || self.missing_edges || self.workspace
    }
}

pub struct AdvisorySet {
    digest: String,
    total: usize,
    ids: Vec<BTreeSet<String>>,
    by_name: HashMap<String, Vec<(usize, Affected)>>,
}

struct Affected {
    versions: Vec<String>,
    ranges: Vec<Vec<Event>>,
    is_unreadable: bool,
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

impl Affected {
    fn read(affected: &Value) -> Self {
        let versions = list(&affected["versions"]).iter();
        let versions: Vec<_> = versions
            .filter_map(|version| version.as_str().map(str::to_owned))
            .collect();
        let mut ranges = Vec::new();
        let mut is_unreadable = false;
        for range in list(&affected["ranges"]) {
            match range["type"].as_str() {
                Some("GIT") => {}
                Some("SEMVER" | "ECOSYSTEM") => match read_range(range) {
                    Some(events) => ranges.push(events),
                    None => is_unreadable = true,
                },
                _ => is_unreadable = true,
            }
        }
        is_unreadable |= ranges.is_empty() && versions.is_empty();
        Self {
            versions,
            ranges,
            is_unreadable,
        }
    }

    fn applies(&self, version: &Version) -> bool {
        let is_listed = self.versions.iter().any(|listed| {
            Version::parse(listed).is_ok_and(|listed| listed.cmp_precedence(version).is_eq())
        });
        is_listed || self.ranges.iter().any(|range| is_inside(range, version))
    }
}

impl AdvisorySet {
    pub fn parse(bytes: &ReportBytes, limits: &Limits) -> Result<Self> {
        let json = parse_json(bytes.as_slice(), limits)?;
        let records = json.as_array().ok_or(SHAPE)?;
        limits.check_results(records.len())?;
        let mut set = Self {
            digest: sha256_hex(bytes.as_slice()),
            total: records.len(),
            ids: Vec::new(),
            by_name: HashMap::new(),
        };
        for record in records {
            let id = record["id"].as_str().ok_or(SHAPE)?;
            let affected = record["affected"].as_array();
            if !record["withdrawn"].is_null() {
                continue;
            }
            let aliases = list(&record["aliases"]).iter().filter_map(Value::as_str);
            let ids = aliases.chain([id]);
            let ids = ids.map(|id| SafeText::new(id).to_string()).collect();
            for affected in affected.ok_or(SHAPE)? {
                let package = &affected["package"];
                let name = package["name"].as_str().ok_or(SHAPE)?;
                if package["ecosystem"].as_str().ok_or(SHAPE)? == ECOSYSTEM {
                    let known = set.by_name.entry(name.to_owned()).or_default();
                    known.push((set.ids.len(), Affected::read(affected)));
                }
            }
            set.ids.push(ids);
        }
        Ok(set)
    }

    fn judge(&self, name: &str, version: &Version) -> (State, Vec<BTreeSet<String>>) {
        let known = self.by_name.get(name).map_or(&[][..], Vec::as_slice);
        let mut issues: Vec<BTreeSet<String>> = Vec::new();
        for (index, _) in known.iter().filter(|(_, entry)| entry.applies(version)) {
            let mut issue = self.ids[*index].clone();
            issues.retain(|other| {
                let is_same = !other.is_disjoint(&issue);
                if is_same {
                    issue.extend(other.iter().cloned());
                }
                !is_same
            });
            issues.push(issue);
        }
        issues.sort();
        let state = if !issues.is_empty() {
            State::Affected
        } else if known.iter().any(|(_, entry)| entry.is_unreadable) {
            State::Unresolved
        } else {
            State::NotAffected
        };
        (state, issues)
    }

    pub fn assess(&self, inventory: &Inventory) -> Detection {
        let mut rows: BTreeMap<_, Assessed> = BTreeMap::new();
        for item in &inventory.components {
            let version = item.version.as_deref().and_then(|v| Version::parse(v).ok());
            let (state, issues) = match (&item.name, &version) {
                (Some(name), Some(version)) if !item.unsupported => self.judge(name, version),
                _ => (State::Unresolved, Vec::new()),
            };
            let row = Assessed {
                name: item.name.clone(),
                version: item.version.clone(),
                dependency_use: item.dependency_use,
                state,
                issues,
            };
            let key = (item.name.clone(), item.version.clone());
            let known = rows.entry(key).or_insert_with(|| row.clone());
            if row.state < known.state {
                *known = row;
            }
        }
        let mut rows: Vec<_> = rows.into_values().collect();
        rows.sort_by(|a, b| (a.state, &a.name, &a.version).cmp(&(b.state, &b.name, &b.version)));
        let count = |state| rows.iter().filter(|row| row.state == state).count();
        Detection {
            advisories_sha256: self.digest.clone(),
            lockfile_sha256: inventory.summary.lockfile_sha256.clone(),
            advisories: self.total,
            components: rows.len(),
            affected: count(State::Affected),
            not_affected: count(State::NotAffected),
            unresolved: count(State::Unresolved),
            missing_edges: inventory.summary.missing_edges,
            workspace: inventory.summary.workspace,
            rows,
        }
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
        AdvisorySet::parse(&bytes, &Limits::DEFAULT)
    }

    fn advisory(id: &str, name: &str, events: &Value) -> Value {
        json!({"id": id, "affected": [{"package": {"ecosystem": "npm", "name": name},
            "ranges": [{"type": "SEMVER", "events": events}]}]})
    }

    fn state(record: &Value, version: &str) -> State {
        let version = Version::parse(version).unwrap();
        set(&json!([record])).unwrap().judge("left", &version).0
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
        let found = set.assess(&gaps.unwrap());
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
        assert!(empty.has_gap());
    }
}
