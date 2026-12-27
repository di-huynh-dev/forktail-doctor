use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::Arc,
};

use semver::Version;
use serde_json::Value;

use crate::{
    Error, Result,
    identity::{digest, digest_text, sha256_hex},
    input::{Limits, ReportBytes, parse_json},
    installed::{Installed, Package},
    inventory::{Inventory, InventoryItem, InventorySummary, LockEntry, PackageSource},
    model::{DependencyUse, Relationship},
    text::SafeText,
};

pub(crate) const LOOKUP_COST: usize = 16;
pub const PARSER: &str = "yarn_classic/2";
const HEADER: &str = "# yarn lockfile v1";
const DAMAGED: Error = Error::InvalidRecord(
    "the lockfile is not a readable yarn.lock from Yarn 1. Run yarn install and try again",
);
const BAD_MANIFEST: Error =
    Error::InvalidRecord("the manifest is not a package.json with readable dependency lists");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YarnLock {
    inventory: Inventory,
    installed: Installed,
}

#[derive(Default, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    patterns: Vec<String>,
    version: Option<String>,
    has_fields: bool,
    needs: Vec<(String, String)>,
    resolved: Option<String>,
    line: u32,
}

#[derive(Default)]
struct Reached {
    roots: HashMap<usize, Arc<str>>,
    has_gap: bool,
    direct: BTreeSet<usize>,
    inferred: bool,
}

struct Graph<'a> {
    entries: &'a [Entry],
    by_pattern: HashMap<&'a str, usize>,
    by_name: &'a BTreeMap<String, Vec<usize>>,
}

impl YarnLock {
    pub fn parse(lock: &ReportBytes, manifest: &ReportBytes, limits: &Limits) -> Result<Self> {
        let lock = Self::read(lock, manifest, limits)?;
        let mut packages = lock.installed.packages.iter();
        if packages.any(|package| package.version.is_empty()) {
            return Err(DAMAGED);
        }
        Ok(lock)
    }

    pub fn inventory_with_gaps(
        lock: &ReportBytes,
        manifest: &ReportBytes,
        limits: &Limits,
    ) -> Result<Inventory> {
        Ok(Self::read(lock, manifest, limits)?.inventory)
    }

    fn read(lock: &ReportBytes, manifest: &ReportBytes, limits: &Limits) -> Result<Self> {
        let text = std::str::from_utf8(lock.as_slice()).map_err(|_| Error::NotUtf8)?;
        let mut entries = parse_entries(text)?;
        entries.sort();
        entries.dedup_by(|a, b| {
            let line = std::mem::replace(&mut a.line, b.line);
            let is_same = a == b;
            a.line = line;
            is_same
        });
        let manifest_json = parse_json(manifest.as_slice(), limits)?;
        if !manifest_json.is_object() {
            return Err(BAD_MANIFEST);
        }
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (index, entry) in entries.iter().enumerate() {
            let names: BTreeSet<_> = entry.patterns.iter().flat_map(|p| names_of(p)).collect();
            for name in names {
                by_name.entry(name.to_string()).or_default().push(index);
            }
        }
        let graph = Graph {
            entries: &entries,
            by_pattern: entries
                .iter()
                .enumerate()
                .flat_map(|(index, entry)| entry.patterns.iter().map(move |p| (p.as_str(), index)))
                .collect(),
            by_name: &by_name,
        };
        if graph.by_pattern.len() != entries.iter().map(|e| e.patterns.len()).sum::<usize>() {
            return Err(DAMAGED);
        }
        let mut runtime = graph.reach(
            [
                dependencies(&manifest_json, "dependencies")?,
                dependencies(&manifest_json, "optionalDependencies")?,
            ]
            .concat(),
        );
        let peers = graph.reach(dependencies(&manifest_json, "peerDependencies")?);
        runtime.direct.extend(peers.direct);
        for (index, root) in peers.roots {
            runtime.roots.entry(index).or_insert(root);
        }
        let development = graph.reach(dependencies(&manifest_json, "devDependencies")?);
        let explains_all = (0..entries.len()).all(|index| {
            runtime.roots.contains_key(&index) || development.roots.contains_key(&index)
        });
        let is_whole = explains_all && !runtime.has_gap && manifest_json["workspaces"].is_null();
        let packages: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let runtime_root = runtime.roots.get(&index);
                let root = runtime_root.or_else(|| development.roots.get(&index));
                Package {
                    version: entry.version.clone().unwrap_or_default(),
                    dependency_use: match (runtime_root, root) {
                        (Some(_), _) => DependencyUse::Runtime,
                        (None, Some(_)) if is_whole => DependencyUse::Development,
                        _ => DependencyUse::Unknown,
                    },
                    brought_in_by: root.cloned(),
                }
            })
            .collect();
        let workspace = !manifest_json["workspaces"].is_null();
        let missing_edges = [&runtime, &development]
            .iter()
            .any(|r| r.has_gap || r.inferred)
            || peers.has_gap
            || peers.inferred;
        let mut components: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let direct = runtime.direct.contains(&index) || development.direct.contains(&index);
                let package = &packages[index];
                let relationship = if direct {
                    Relationship::Direct
                } else if package.brought_in_by.is_some() && !workspace {
                    Relationship::Transitive
                } else {
                    Relationship::Unknown
                };
                let name = entry.name();
                let version = Version::parse(&package.version).ok().map(|v| v.to_string());
                let raw_version = Some(SafeText::new(&package.version).to_string());
                let (source, source_host) = entry.source();
                let unsupported =
                    source != PackageSource::Registry || name.is_none() || version.is_none();
                InventoryItem {
                    instance: Some(entry.instance()),
                    raw_version: raw_version.filter(|version| !version.is_empty()),
                    source: Some(source),
                    source_host,
                    entries: entry.references(source),
                    name,
                    version,
                    dependency_use: package.dependency_use,
                    relationship,
                    unsupported,
                    brought_in_by: package.brought_in_by.as_deref().map(str::to_owned),
                }
            })
            .collect();
        components.sort_by(|a, b| {
            let place = |item: &InventoryItem| (item.unsupported, item.dependency_use);
            (&a.name, &a.version, place(a), a).cmp(&(&b.name, &b.version, place(b), b))
        });
        components.dedup_by(|a, b| {
            if a.unsupported || b.unsupported || a.name != b.name || a.version != b.version {
                return false;
            }
            b.relationship = b.relationship.min(a.relationship);
            b.entries.append(&mut a.entries);
            b.entries.sort_by_key(|entry| entry.line);
            b.instance = b.instance.take().min(a.instance.take());
            b.dependency_use = match (a.dependency_use, b.dependency_use) {
                (DependencyUse::Runtime, _) | (_, DependencyUse::Runtime) => DependencyUse::Runtime,
                (DependencyUse::Development, DependencyUse::Development) => {
                    DependencyUse::Development
                }
                _ => DependencyUse::Unknown,
            };
            true
        });
        let summary = InventorySummary {
            parser: PARSER.into(),
            lockfile_sha256: sha256_hex(lock.as_slice()),
            manifest_sha256: sha256_hex(manifest.as_slice()),
            components: components.len(),
            unresolved: components
                .iter()
                .filter(|c| {
                    c.unsupported
                        || c.dependency_use == DependencyUse::Unknown
                        || c.relationship == Relationship::Unknown
                })
                .count(),
            workspace,
            missing_edges,
        };
        let unchecked = entries.iter().filter(|entry| entry.is_special()).count();
        Ok(Self {
            installed: Installed {
                digest: digest([lock.as_slice(), manifest.as_slice()]),
                summary: Some(summary.clone()),
                packages,
                by_name,
                unchecked: unchecked as u64,
            },
            inventory: Inventory {
                summary,
                components,
            },
        })
    }

    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    pub fn into_installed(self) -> Installed {
        self.installed
    }
}

impl Entry {
    fn name(&self) -> Option<String> {
        let (first, _) = real_pattern(self.patterns.first()?)?;
        let is_same = |pattern: &String| real_pattern(pattern).is_some_and(|(n, _)| n == first);
        (is_package_name(first) && self.patterns.iter().all(is_same)).then(|| first.to_owned())
    }

    fn source(&self) -> (PackageSource, Option<String>) {
        let ranges = self.patterns.iter().map(|pattern| {
            let range = real_pattern(pattern).map(|(_, range)| range);
            range.map_or((PackageSource::Other, None), source_of)
        });
        let resolved = self.resolved.iter().map(|place| match source_of(place) {
            (PackageSource::Url, Some(host)) if host == ARCHIVES => {
                (PackageSource::Git, Some(host))
            }
            (PackageSource::Url, _) => (PackageSource::Registry, None),
            _ if is_mirrored(place) => (PackageSource::Registry, None),
            other => other,
        });
        ranges
            .chain(resolved)
            .find(|(source, _)| *source != PackageSource::Registry)
            .unwrap_or((PackageSource::Registry, None))
    }

    fn instance(&self) -> String {
        let patterns: BTreeSet<_> = self.patterns.iter().map(String::as_str).collect();
        format!("i-{}", &digest_text(patterns)[..16])
    }

    fn references(&self, source: PackageSource) -> Vec<LockEntry> {
        let patterns = self.patterns.iter().map(|pattern| {
            let is_plain = real_pattern(pattern)
                .is_some_and(|(_, range)| source_of(range).0 == PackageSource::Registry);
            if is_plain {
                return SafeText::new(pattern).to_string();
            }
            let name = split_pattern(pattern).map(|(name, _)| name);
            let name = name
                .filter(|name| is_package_name(name))
                .unwrap_or("unknown");
            format!("{name} ({})", source.label())
        });
        patterns
            .map(|pattern| LockEntry {
                pattern,
                line: self.line,
            })
            .collect()
    }

    fn is_special(&self) -> bool {
        self.patterns
            .iter()
            .filter_map(|pattern| split_pattern(pattern))
            .any(|(_, range)| range.contains([':', '/']))
    }
}

impl Graph<'_> {
    fn find(&self, name: &str, range: &str, reached: &mut Reached) -> Option<usize> {
        let exact = self.by_pattern.get(format!("{name}@{range}").as_str());
        exact
            .copied()
            .or_else(|| match self.by_name.get(name)?[..] {
                [only] => {
                    reached.inferred = true;
                    Some(only)
                }
                _ => None,
            })
    }

    fn reach(&self, direct: Vec<(String, String)>) -> Reached {
        let mut reached = Reached::default();
        let mut queue = VecDeque::<(usize, Arc<str>)>::new();
        for (name, range) in direct {
            match self.find(&name, &range, &mut reached) {
                Some(index) => {
                    reached.direct.insert(index);
                    queue.push_back((index, Arc::from(name)));
                }
                None => reached.has_gap = true,
            }
        }
        while let Some((index, root)) = queue.pop_front() {
            if reached.roots.contains_key(&index) {
                continue;
            }
            for (name, range) in &self.entries[index].needs {
                match self.find(name, range, &mut reached) {
                    Some(next) => queue.push_back((next, root.clone())),
                    None => reached.has_gap = true,
                }
            }
            reached.roots.insert(index, root);
        }
        reached
    }
}

pub(crate) fn source_of(range: &str) -> (PackageSource, Option<String>) {
    let hosted = [
        ("github:", "github.com"),
        ("gitlab:", "gitlab.com"),
        ("bitbucket:", "bitbucket.org"),
        ("gist:", "gist.github.com"),
    ];
    let known = hosted.iter().find(|(prefix, _)| range.starts_with(prefix));
    if let Some((_, host)) = known {
        return (PackageSource::Git, Some((*host).to_owned()));
    }
    let is_path = ["./", "../", "/", "~/"]
        .iter()
        .any(|start| range.starts_with(start));
    if is_path || range.starts_with("file:") {
        return (PackageSource::File, None);
    }
    if range.starts_with("link:") {
        return (PackageSource::Link, None);
    }
    if let Some((scheme, rest)) = range.split_once("://") {
        let place = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let is_git = scheme.starts_with("git") || scheme == "ssh" || {
            let path = range.split(['?', '#']).next().unwrap_or_default();
            path.ends_with(".git")
        };
        let source = match (is_git, scheme) {
            (true, _) => PackageSource::Git,
            (false, "http" | "https") => PackageSource::Url,
            _ => PackageSource::Other,
        };
        return (source, host_of(place));
    }
    if let Some((_, place)) = range
        .split_once('@')
        .filter(|(user, _)| !user.contains(' '))
    {
        return match place.split_once(':') {
            Some((host, _)) => (PackageSource::Git, host_of(host)),
            None => (PackageSource::Other, None),
        };
    }
    match (range.contains(':'), range.split('/').count()) {
        (false, 1) => (PackageSource::Registry, None),
        (false, 2) => (PackageSource::Git, Some("github.com".to_owned())),
        _ => (PackageSource::Other, None),
    }
}

fn is_mirrored(place: &str) -> bool {
    let file = place.split('#').next().unwrap_or_default();
    file.ends_with(".tgz") && !file.contains(['/', '\\', ':'])
}

const ARCHIVES: &str = "codeload.github.com";
const PUBLIC_HOSTS: [&str; 6] = [
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "gist.github.com",
    ARCHIVES,
    "registry.npmjs.org",
];

pub(crate) fn host_of(place: &str) -> Option<String> {
    let host = place.rsplit('@').next()?.split(':').next()?;
    PUBLIC_HOSTS
        .iter()
        .find(|known| host.eq_ignore_ascii_case(known))
        .map(|known| (*known).to_owned())
}

fn dependencies(manifest: &Value, list: &str) -> Result<Vec<(String, String)>> {
    match &manifest[list] {
        Value::Null => Ok(Vec::new()),
        Value::Object(entries) => entries
            .iter()
            .map(|(name, range)| {
                let range = range.as_str().ok_or(BAD_MANIFEST)?;
                Ok((name.clone(), range.to_string()))
            })
            .collect(),
        _ => Err(BAD_MANIFEST),
    }
}

pub(crate) fn is_package_name(name: &str) -> bool {
    let is_part = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
    };
    let is_valid = match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, name)| is_part(scope) && is_part(name)),
        None => is_part(name),
    };
    is_valid && name.len() <= 214
}

pub(crate) fn split_pattern(pattern: &str) -> Option<(&str, &str)> {
    let at = pattern.get(1..)?.find('@')? + 1;
    Some((&pattern[..at], &pattern[at + 1..]))
}

fn real_pattern(pattern: &str) -> Option<(&str, &str)> {
    let (name, range) = split_pattern(pattern)?;
    Some(match range.strip_prefix("npm:") {
        Some(target) => split_pattern(target).unwrap_or((target, "")),
        None => (name, range),
    })
}

fn names_of(pattern: &str) -> Vec<&str> {
    let Some((name, range)) = split_pattern(pattern) else {
        return vec![pattern];
    };
    match range.strip_prefix("npm:") {
        Some(target) => vec![name, split_pattern(target).map_or(target, |(real, _)| real)],
        None => vec![name],
    }
}

fn parse_entries(text: &str) -> Result<Vec<Entry>> {
    if text.lines().any(|line| line.starts_with("__metadata:")) {
        return Err(Error::UnsupportedFormat(
            "this yarn.lock was written by Yarn 2 or later. Only lockfiles from Yarn 1 are supported",
        ));
    }
    if !text.lines().take(10).any(|line| line.trim() == HEADER) {
        return Err(DAMAGED);
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut in_needs = false;
    for (number, line) in (1..).zip(text.lines().map(str::trim_end)) {
        let body = line.trim_start();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        match line.len() - body.len() {
            0 => {
                let keys = body.strip_suffix(':').ok_or(DAMAGED)?;
                entries.push(Entry {
                    patterns: parse_patterns(keys)?,
                    line: number,
                    ..Entry::default()
                });
                in_needs = false;
            }
            2 => {
                let entry = entries.last_mut().ok_or(DAMAGED)?;
                entry.has_fields = true;
                in_needs = matches!(body, "dependencies:" | "optionalDependencies:");
                if let Some(rest) = body.strip_prefix("version ") {
                    entry.version = Some(take_token(rest)?.0);
                } else if let Some(rest) = body.strip_prefix("resolved ") {
                    entry.resolved = Some(take_token(rest)?.0);
                }
            }
            4 => {
                let entry = entries.last_mut().ok_or(DAMAGED)?;
                if in_needs {
                    let (name, rest) = take_token(body)?;
                    let (range, _) = take_token(rest.trim_start())?;
                    entry.needs.push((name, range));
                }
            }
            _ => return Err(DAMAGED),
        }
    }
    if !entries.iter().all(|entry| entry.has_fields) {
        return Err(DAMAGED);
    }
    Ok(entries)
}

fn parse_patterns(keys: &str) -> Result<Vec<String>> {
    let mut patterns = Vec::new();
    let mut rest = keys;
    loop {
        let (pattern, after) = take_token(rest)?;
        patterns.push(pattern);
        rest = match after.strip_prefix(',') {
            Some(more) => more.trim_start(),
            None if after.is_empty() => return Ok(patterns),
            None => return Err(DAMAGED),
        };
    }
}

fn take_token(text: &str) -> Result<(String, &str)> {
    let end = if text.starts_with('"') {
        let mut escaped = false;
        let close = text.char_indices().skip(1).find(|(_, c)| {
            let closes = *c == '"' && !escaped;
            escaped = *c == '\\' && !escaped;
            closes
        });
        close.ok_or(DAMAGED)?.0 + 1
    } else {
        text.find([',', ' ']).unwrap_or(text.len())
    };
    let (token, rest) = text.split_at(end);
    let token = if token.starts_with('"') {
        serde_json::from_str(token).map_err(|_| DAMAGED)?
    } else {
        token.to_string()
    };
    if token.is_empty() && !text.starts_with('"') {
        return Err(DAMAGED);
    }
    Ok((token, rest))
}

pub(crate) fn is_in_range(range: &str, version: &str) -> Option<bool> {
    let version = Version::parse(version).ok()?;
    let mut any = false;
    for part in range.split("||") {
        any |= is_in_set(part, &version)?;
    }
    Some(any)
}

fn is_in_set(set: &str, version: &Version) -> Option<bool> {
    let mut all = true;
    let mut words = set.split_whitespace();
    while let Some(word) = words.next() {
        let bare = word.trim_start_matches(['<', '>', '=']);
        let operator = &word[..word.len() - bare.len()];
        if operator.is_empty() && bare == "*" {
            continue;
        }
        let bound = if bare.is_empty() { words.next()? } else { bare };
        let order = version.cmp_precedence(&Version::parse(bound).ok()?);
        all &= match operator {
            "<" => order.is_lt(),
            "<=" => order.is_le(),
            ">" => order.is_gt(),
            ">=" => order.is_ge(),
            "=" | "" => order.is_eq(),
            _ => return None,
        };
    }
    Some(all)
}

#[cfg(test)]
pub(crate) fn lock_text(lock: &str, manifest: &str) -> Result<YarnLock> {
    let (lock, manifest) = input_text(lock, manifest);
    YarnLock::parse(&lock, &manifest, &Limits::DEFAULT)
}

#[cfg(test)]
pub(crate) fn input_text(lock: &str, manifest: &str) -> (ReportBytes, ReportBytes) {
    let dir = tempfile::tempdir().unwrap();
    let read = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        crate::input::read_report(&path, &Limits::DEFAULT).unwrap()
    };
    (
        read("yarn.lock", &format!("{HEADER}\n\n{lock}")),
        read("package.json", manifest),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARED: &str = "app@^1.0.0:\n  version \"1.2.0\"\n  dependencies:\n    \"@acme/core\" \"^3.0.0\"\n    cycle \"*\"\n\n\"@acme/core@^3.0.0\":\n  version \"3.1.0\"\n\ncycle@*:\n  version \"1.0.0\"\n  optionalDependencies:\n    app \"^1.0.0\"\n\nlint@8.0.0:\n  version \"8.0.0\"\n  dependencies:\n    \"@acme/core\" \"^3.0.0\"\n    glob \">= 1 < 3\"\n\n\"glob@>= 1 < 3\", glob@^2.0.0:\n  version \"2.5.0\"\n";

    fn uses(lock: &YarnLock, name: &str) -> Vec<(String, DependencyUse, Option<String>)> {
        lock.installed
            .find(name)
            .into_iter()
            .map(|p| {
                (
                    p.version.clone(),
                    p.dependency_use,
                    p.brought_in_by.as_deref().map(String::from),
                )
            })
            .collect()
    }

    #[test]
    fn a_package_shared_with_runtime_code_is_not_development_only() {
        let manifest =
            r#"{"dependencies": {"app": "^1.0.0"}, "devDependencies": {"lint": "8.0.0"}}"#;
        let lock = lock_text(SHARED, manifest).unwrap();
        let expect = |name, version: &str, dependency_use, root: &str| {
            assert_eq!(
                uses(&lock, name),
                [(version.into(), dependency_use, Some(root.into()))]
            );
        };
        expect("@acme/core", "3.1.0", DependencyUse::Runtime, "app");
        expect("cycle", "1.0.0", DependencyUse::Runtime, "app");
        expect("glob", "2.5.0", DependencyUse::Development, "lint");
        assert_eq!((lock.installed.len(), lock.installed.unchecked), (5, 0));
        assert!(lock.installed.find("absent").is_empty());
        let windows = lock_text(&SHARED.replace('\n', "\r\n"), manifest).unwrap();
        assert_eq!(uses(&windows, "glob"), uses(&lock, "glob"));
    }

    #[test]
    fn development_is_never_claimed_when_runtime_packages_may_be_missing() {
        for manifest in [
            r#"{"dependencies": {"local": "link:../local"}, "devDependencies": {"lint": "8.0.0"}}"#,
            r#"{"workspaces": ["packages/*"], "devDependencies": {"lint": "8.0.0"}}"#,
            r#"{"devDependencies": {"lint": "8.0.0"}}"#,
        ] {
            let lock = lock_text(SHARED, manifest).unwrap();
            assert_eq!(uses(&lock, "glob")[0].1, DependencyUse::Unknown);
            assert_eq!(uses(&lock, "app")[0].1, DependencyUse::Unknown);
        }
        let peer = r#"{"dependencies": {"app": "^1.0.0"}, "peerDependencies": {"glob": "2"}, "devDependencies": {"lint": "8.0.0"}}"#;
        let lock = lock_text(SHARED, peer).unwrap();
        assert_eq!(uses(&lock, "glob")[0].1, DependencyUse::Runtime);
        assert_eq!(uses(&lock, "lint")[0].1, DependencyUse::Development);
    }

    #[test]
    fn optional_packages_of_runtime_code_are_runtime() {
        let lock = "app@1:\n  version \"1.0.0\"\n  optionalDependencies:\n    native \"1\"\n\nnative@1:\n  version \"1.0.0\"\n";
        let manifest =
            r#"{"optionalDependencies": {"app": "1"}, "devDependencies": {"native": "1"}}"#;
        let lock = lock_text(lock, manifest).unwrap();
        assert_eq!(uses(&lock, "native")[0].1, DependencyUse::Runtime);
    }

    #[test]
    fn aliases_are_found_by_both_names_and_counted_as_unchecked() {
        let lock = "\"old@npm:@acme/left@1.0.0\":\n  version \"1.0.0\"\n\n\"mine@git+https://example.com/mine.git\":\n  version \"2.0.0\"\n\n\"@acme/left@^2.0.0\":\n  version \"2.0.0\"\n";
        let manifest = r#"{"dependencies": {"old": "npm:@acme/left@1.0.0", "@acme/left": "^2.0.0",
            "mine": "git+https://example.com/mine.git"}}"#;
        let lock = lock_text(lock, manifest).unwrap();
        let versions = |name| lock.installed.find(name).len();
        assert_eq!((versions("old"), versions("@acme/left")), (1, 2));
        assert_eq!(lock.installed.unchecked, 2);
    }

    #[test]
    fn packages_share_the_name_of_what_brought_them_in() {
        let lock = "app@1:\n  version \"1.0.0\"\n  dependencies:\n    left \"1\"\n    right \"1\"\n\nleft@1:\n  version \"1.0.0\"\n\nright@1:\n  version \"1.0.0\"\n";
        let lock = lock_text(lock, r#"{"dependencies": {"app": "1"}}"#).unwrap();
        let root = |name| lock.installed.find(name)[0].brought_in_by.clone().unwrap();
        assert!(std::sync::Arc::ptr_eq(&root("left"), &root("right")));
    }

    #[test]
    fn rejects_files_it_cannot_read_in_full() {
        let manifest = "{}";
        for lock in [
            "left@1:\n",
            "left@1\n  version \"1\"\n",
            "  version \"1\"\n",
            "\"left@1:\n  version \"1\"\n",
            "left@1:\n  version \"1\"\n<<<<<<< HEAD\n",
            "left@1,:\n  version \"1\"\n",
            "left@1:\n   version \"1\"\n",
        ] {
            assert_eq!(lock_text(lock, manifest).err(), Some(DAMAGED), "{lock}");
        }
        let modern = lock_text("__metadata:\n  version: 8\n", manifest);
        assert!(matches!(modern, Err(Error::UnsupportedFormat(_))));
        for manifest in [
            "[]",
            r#"{"dependencies": []}"#,
            r#"{"dependencies": {"a": 1}}"#,
        ] {
            assert_eq!(lock_text("", manifest).err(), Some(BAD_MANIFEST));
        }
        assert_eq!(lock_text("", "{}").unwrap().installed.len(), 0);
    }

    #[test]
    fn only_an_inventory_with_gaps_lists_a_package_without_a_version() {
        for version in ["", "  version \"\"\n"] {
            let lock = format!(
                "left@1:\n{version}  resolved \"https://registry.example/left.tgz\"\n\nright@1:\n  version \"1.0.0\"\n"
            );
            let manifest = r#"{"dependencies": {"left": "1", "right": "1"}}"#;
            assert_eq!(lock_text(&lock, manifest).err(), Some(DAMAGED));
            let (lock, manifest) = input_text(&lock, manifest);
            let found = YarnLock::inventory_with_gaps(&lock, &manifest, &Limits::DEFAULT).unwrap();
            let left = &found.components[0];
            assert_eq!((left.name.as_deref(), &left.version), (Some("left"), &None));
            assert!(left.unsupported);
            assert_eq!((found.summary.components, found.summary.unresolved), (2, 1));
        }
        let (lock, manifest) = input_text("left@1:\n", "{}");
        let cut = YarnLock::inventory_with_gaps(&lock, &manifest, &Limits::DEFAULT);
        assert_eq!(cut.err(), Some(DAMAGED));
    }

    #[test]
    fn compares_versions_with_registry_ranges() {
        for (range, version, expected) in [
            (">=1.0.0 <1.15.2", "1.9.0", Some(true)),
            (">=1.0.0 <1.15.2", "1.15.2", Some(false)),
            ("<=1.1.11 || >=2.0.0 <=2.0.1", "2.0.1", Some(true)),
            ("<=1.1.11 || >=2.0.0 <=2.0.1", "1.1.12", Some(false)),
            ("< 1.0.10", "1.0.9", Some(true)),
            ("=1.0.0", "1.0.0", Some(true)),
            ("<2.0.0", "2.0.0-beta.1", Some(true)),
            ("*", "9.9.9", Some(true)),
            ("", "9.9.9", Some(true)),
            ("^1.0.0", "1.1.0", None),
            ("1.x", "1.1.0", None),
            ("<1.0.0", "not a version", None),
            ("<", "1.0.0", None),
        ] {
            assert_eq!(is_in_range(range, version), expected, "{range} {version}");
        }
    }

    #[test]
    fn a_source_is_named_without_its_address_or_secrets() {
        use PackageSource::{File, Git, Link, Other, Registry, Url};
        for (range, source, host) in [
            ("^1.0.0", Registry, None),
            (">= 1 < 3", Registry, None),
            ("latest", Registry, None),
            ("acme/left#main", Git, Some("github.com")),
            ("github:acme/left", Git, Some("github.com")),
            ("git@git.example.com:acme/left.git", Git, None),
            (
                "git+https://me:s3cret@Git.example.com:8443/left.git#abc",
                Git,
                None,
            ),
            (
                "https://s3cret@files.example.com/left.tgz?token=s3cret",
                Url,
                None,
            ),
            ("https://example.com/left.git", Git, None),
            ("file:../left", File, None),
            ("../left", File, None),
            ("link:../left", Link, None),
            (
                "git+https://me:s3cret@GitHub.com:443/acme/left.git",
                Git,
                Some("github.com"),
            ),
            ("workspace:*", Other, None),
        ] {
            assert_eq!(
                source_of(range),
                (source, host.map(String::from)),
                "{range}"
            );
        }
        let lock = "\"left@git+https://me:s3cret@git.example.com/acme/left.git\":\n  version \"1.0.0\"\n  resolved \"git+https://me:s3cret@git.example.com/acme/left.git#abc\"\n";
        let lock = lock_text(lock, "{}").unwrap();
        let text = serde_json::to_string(lock.inventory()).unwrap();
        assert!(!text.contains("s3cret") && !text.contains("acme"), "{text}");
        let item = &lock.inventory().components[0];
        assert_eq!(item.entries[0].pattern, "left (Git)");
        assert_eq!(item.entries[0].line, 3);
    }

    #[test]
    fn a_plain_range_that_resolves_to_git_is_not_a_registry_package() {
        let lock = "left@^1.0.0:\n  version \"1.0.0\"\n  resolved \"git+ssh://git@example.com/left.git#abc\"\n";
        let lock = lock_text(lock, r#"{"dependencies": {"left": "^1.0.0"}}"#).unwrap();
        let item = &lock.inventory().components[0];
        assert_eq!(
            (item.source, item.unsupported),
            (Some(PackageSource::Git), true)
        );
    }

    #[test]
    fn the_resolved_line_tells_a_mirrored_archive_from_a_git_archive() {
        for (name, resolved, source) in [
            (
                "@acme/left",
                "@acme-left-1.0.0.tgz#abc",
                PackageSource::Registry,
            ),
            ("left", "left-1.0.0.tgz#abc", PackageSource::Registry),
            (
                "left",
                "https://npm.example/left/-/left-1.0.0.tgz",
                PackageSource::Registry,
            ),
            (
                "left",
                "https://codeload.github.com/acme/left/tar.gz/abc",
                PackageSource::Git,
            ),
            ("left", "../mirror/left-1.0.0.tgz", PackageSource::File),
            ("left", "git@git.example:acme/left.tgz", PackageSource::Git),
        ] {
            let lock =
                format!("\"{name}@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"{resolved}\"\n");
            let lock = lock_text(&lock, "{}").unwrap();
            assert_eq!(
                lock.inventory().components[0].source,
                Some(source),
                "{resolved}"
            );
        }
    }
}
