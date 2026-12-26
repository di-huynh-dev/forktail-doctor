use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::Arc,
};

use semver::Version;
use serde_json::{Map, Value, json};

use crate::{
    Error, Result,
    identity::digest,
    input::{Limits, ReportBytes, parse_json},
    installed::{Installed, Package},
    model::DependencyUse,
    yaml::parse_documents,
    yarn_lock::{is_package_name, split_pattern},
};

const RUNTIME: [&str; 3] = ["dependencies", "optionalDependencies", "peerDependencies"];
const DEVELOPMENT: [&str; 3] = [
    "devDependencies",
    "configDependencies",
    "packageManagerDependencies",
];
const FOLDER: &str = "node_modules/";
const NPM_DAMAGED: Error = Error::InvalidRecord(
    "the lockfile is not a readable package-lock.json. Run npm install and try again",
);
const NPM_VERSION: Error =
    Error::UnsupportedFormat("only npm lockfiles of version 1, 2 and 3 are supported");
const PNPM_DAMAGED: Error = Error::InvalidRecord(
    "the lockfile is not a readable pnpm-lock.yaml. Run pnpm install and try again",
);
const PNPM_VERSION: Error = Error::UnsupportedFormat(
    "only pnpm lockfiles of version 6 and 9 are supported. Run pnpm install with pnpm 8 or later",
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Url(String),
    ConfiguredRegistry,
    BundledWith(usize),
    Unstated,
    Elsewhere,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePackage {
    pub name: String,
    pub version: String,
    pub source: Source,
    needs: Vec<usize>,
}

pub type Importers = BTreeMap<String, BTreeSet<(String, Option<String>)>>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeLock {
    digest: String,
    packages: Vec<NodePackage>,
    importers: Importers,
    runtime: Vec<(String, usize)>,
    development: Vec<(String, usize)>,
    has_gap: bool,
}

type Reached = HashMap<usize, Arc<str>>;

impl NodeLock {
    pub fn parse_npm(
        lock: &ReportBytes,
        manifest: Option<&ReportBytes>,
        limits: &Limits,
    ) -> Result<Self> {
        let json = parse_json(lock.as_slice(), limits)?;
        let parsed = match json["lockfileVersion"].as_u64() {
            Some(1) => {
                let manifest = manifest
                    .map(|bytes| parse_json(bytes.as_slice(), limits))
                    .transpose()?
                    .unwrap_or_default();
                let mut places = Map::new();
                flatten(&json["dependencies"], "", &mut places)?;
                places.insert(String::new(), manifest);
                read_npm(&places)?
            }
            Some(2 | 3) => read_npm(json["packages"].as_object().ok_or(NPM_DAMAGED)?)?,
            _ => return Err(NPM_VERSION),
        };
        Ok(parsed.with_digest(lock))
    }

    pub fn parse_pnpm(lock: &ReportBytes) -> Result<Self> {
        let text = std::str::from_utf8(lock.as_slice()).map_err(|_| Error::NotUtf8)?;
        let documents = parse_documents(text).ok_or(PNPM_DAMAGED)?;
        if documents.is_empty() {
            return Err(PNPM_DAMAGED);
        }
        let mut parsed = Self::default();
        for document in &documents {
            read_pnpm(document, &mut parsed)?;
        }
        Ok(parsed.with_digest(lock))
    }

    fn with_digest(mut self, lock: &ReportBytes) -> Self {
        self.digest = digest([lock.as_slice()]);
        self
    }

    pub fn packages(&self) -> &[NodePackage] {
        &self.packages
    }

    pub fn importers(&self) -> &Importers {
        &self.importers
    }

    pub fn published<'a>(&'a self, package: &'a NodePackage) -> &'a NodePackage {
        let mut package = package;
        while let Source::BundledWith(index) = package.source {
            package = &self.packages[index];
        }
        package
    }

    pub fn installed(&self, is_kept: impl Fn(&NodePackage) -> bool) -> Installed {
        let runtime = self.reach(&self.runtime);
        let development = self.reach(&self.development);
        let is_whole = !self.has_gap
            && (0..self.packages.len())
                .all(|index| runtime.contains_key(&index) || development.contains_key(&index));
        let mut kept: BTreeMap<(&str, &str), Package> = BTreeMap::new();
        let mut left_out = BTreeSet::new();
        for (index, package) in self.packages.iter().enumerate() {
            let id = (package.name.as_str(), package.version.as_str());
            if !is_kept(package) {
                left_out.insert(id);
                continue;
            }
            let runtime_root = runtime.get(&index);
            let found = Package {
                version: package.version.clone(),
                dependency_use: match runtime_root {
                    Some(_) => DependencyUse::Runtime,
                    None if is_whole => DependencyUse::Development,
                    None => DependencyUse::Unknown,
                },
                brought_in_by: runtime_root.or_else(|| development.get(&index)).cloned(),
            };
            let known = kept.entry(id).or_insert_with(|| found.clone());
            let is_better = known.dependency_use != DependencyUse::Runtime
                && (runtime_root.is_some() || known.brought_in_by.is_none());
            if is_better {
                *known = found;
            }
        }
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (index, (name, _)) in kept.keys().enumerate() {
            by_name.entry(name.to_string()).or_default().push(index);
        }
        Installed {
            digest: self.digest.clone(),
            summary: None,
            packages: kept.into_values().collect(),
            by_name,
            unchecked: left_out.len() as u64,
        }
    }

    fn reach(&self, direct: &[(String, usize)]) -> Reached {
        let mut reached = Reached::new();
        let mut queue: VecDeque<(usize, Arc<str>)> = direct
            .iter()
            .map(|(name, index)| (*index, Arc::from(name.as_str())))
            .collect();
        while let Some((index, root)) = queue.pop_front() {
            if reached.contains_key(&index) {
                continue;
            }
            let needs = &self.packages[index].needs;
            queue.extend(needs.iter().map(|next| (*next, root.clone())));
            reached.insert(index, root);
        }
        reached
    }

    fn add_direct(&mut self, list: &str, name: &str, index: usize) {
        let direct = if DEVELOPMENT.contains(&list) {
            &mut self.development
        } else {
            &mut self.runtime
        };
        direct.push((name.to_string(), index));
    }
}

fn source_or(name: &str, version: &str, source: Source) -> Source {
    if is_package_name(name) && Version::parse(version).is_ok() {
        source
    } else {
        Source::Elsewhere
    }
}

fn entries<'a>(value: &'a Value, list: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    value[list].as_object().into_iter().flatten()
}

fn flatten(nested: &Value, inside: &str, places: &mut Map<String, Value>) -> Result<()> {
    let nested = match nested {
        Value::Null => return Ok(()),
        nested => nested.as_object().ok_or(NPM_DAMAGED)?,
    };
    for (name, entry) in nested {
        let place = format!("{inside}{FOLDER}{name}");
        let version = entry["version"].as_str().ok_or(NPM_DAMAGED)?;
        let alias = version.strip_prefix("npm:").and_then(split_pattern);
        let (name, version) = alias.unwrap_or((name, version));
        let mut converted = json!({"name": name, "version": version, "inBundle": entry["bundled"]});
        for (from, to) in [("resolved", "resolved"), ("requires", "dependencies")] {
            if !entry[from].is_null() {
                converted[to] = entry[from].clone();
            }
        }
        flatten(&entry["dependencies"], &format!("{place}/"), places)?;
        places.insert(place, converted);
    }
    Ok(())
}

fn name_in(place: &str) -> Option<&str> {
    let start = place.rfind(FOLDER)?;
    let is_folder = start == 0 || place[..start].ends_with('/');
    is_folder.then(|| &place[start + FOLDER.len()..])
}

fn read_npm(places: &Map<String, Value>) -> Result<NodeLock> {
    let is_link = |entry: &Value| entry["link"] == true;
    let mut lock = NodeLock::default();
    let mut index_of: HashMap<&str, usize> = HashMap::new();
    let mut entries_of = Vec::new();
    for (place, entry) in places {
        if !entry.is_object() && !place.is_empty() {
            return Err(NPM_DAMAGED);
        }
        if let Some(name) = name_in(place)
            && !is_link(entry)
        {
            index_of.insert(place, entries_of.len());
            entries_of.push((place.as_str(), name, entry));
        }
    }
    for (place, name, entry) in &entries_of {
        let name = entry["name"].as_str().unwrap_or(name);
        let version = entry["version"].as_str().unwrap_or_default();
        let holder = place
            .rfind(&format!("/{FOLDER}"))
            .and_then(|end| index_of.get(&place[..end]));
        let source = match entry["resolved"].as_str() {
            Some(url) if url.starts_with("https://") => Source::Url(url.to_string()),
            Some(_) => Source::Elsewhere,
            None => match holder {
                Some(holder) if entry["inBundle"] == true => Source::BundledWith(*holder),
                _ => Source::Unstated,
            },
        };
        lock.packages.push(NodePackage {
            source: source_or(name, version, source),
            name: name.to_string(),
            version: version.to_string(),
            needs: Vec::new(),
        });
    }
    let find = |from: &str, name: &str| -> Option<Option<usize>> {
        let mut folder = Some(from);
        while let Some(inside) = folder {
            let place = match inside {
                "" => format!("{FOLDER}{name}"),
                inside => format!("{inside}/{FOLDER}{name}"),
            };
            if let Some(entry) = places.get(&place) {
                return Some(if is_link(entry) {
                    None
                } else {
                    index_of.get(place.as_str()).copied()
                });
            }
            folder = match inside {
                "" => None,
                inside => Some(inside.rfind('/').map_or("", |end| &inside[..end])),
            };
        }
        None
    };
    for (index, (place, _, entry)) in entries_of.iter().enumerate() {
        for list in RUNTIME {
            for (name, _) in entries(entry, list) {
                match find(place, name) {
                    Some(found) => lock.packages[index].needs.extend(found),
                    None => lock.has_gap |= list == "dependencies",
                }
            }
        }
    }
    for (place, entry) in places {
        if name_in(place).is_some() || is_link(entry) {
            continue;
        }
        let mut names = BTreeSet::new();
        for list in RUNTIME.into_iter().chain(["devDependencies"]) {
            for (name, range) in entries(entry, list) {
                let Some(found) = find(place, name) else {
                    lock.has_gap |= list == "dependencies";
                    continue;
                };
                names.insert((name.clone(), range.as_str().map(str::to_string)));
                if let Some(index) = found {
                    lock.add_direct(list, name, index);
                }
            }
        }
        lock.importers.insert(place.clone(), names);
    }
    Ok(lock)
}

fn read_pnpm(document: &Value, lock: &mut NodeLock) -> Result<()> {
    let version = document["lockfileVersion"].as_str().unwrap_or_default();
    let has_snapshots = match version.split('.').next() {
        Some("9") => true,
        Some("6") => false,
        _ => return Err(PNPM_VERSION),
    };
    let object = |name: &str| match &document[name] {
        Value::Null => Ok(Map::new()),
        Value::Object(entries) => Ok(entries.clone()),
        _ => Err(PNPM_DAMAGED),
    };
    let packages = object("packages")?;
    let mut nodes = if has_snapshots {
        object("snapshots")?
    } else {
        packages.clone()
    };
    let used: BTreeSet<_> = nodes
        .keys()
        .map(|key| without_peers(key).to_string())
        .collect();
    let unused = packages.keys().filter(|key| !used.contains(*key));
    let unused: Vec<_> = unused
        .filter(|key| !nodes.contains_key(*key))
        .cloned()
        .collect();
    nodes.extend(unused.into_iter().map(|key| (key, Value::Null)));

    let first = lock.packages.len();
    let index_of: HashMap<&str, usize> = nodes
        .keys()
        .enumerate()
        .map(|(index, key)| (key.as_str(), first + index))
        .collect();
    for key in nodes.keys() {
        let base = without_peers(key);
        let known = packages.get(key).or_else(|| packages.get(base));
        let id = split_pattern(base.strip_prefix('/').unwrap_or(base));
        let (name, version) = id.unwrap_or((base, ""));
        let source = source_or(name, version, Source::ConfiguredRegistry);
        let source = match (source, known) {
            (Source::Elsewhere, _) => Source::Elsewhere,
            (_, None) => return Err(PNPM_DAMAGED),
            (source, Some(entry)) => read_resolution(&entry["resolution"], source)?,
        };
        lock.packages.push(NodePackage {
            name: name.to_string(),
            version: version.to_string(),
            source,
            needs: Vec::new(),
        });
    }
    let find = |name: &str, target: &Value| -> Result<Option<Option<usize>>> {
        let target = target.as_str().ok_or(PNPM_DAMAGED)?;
        if target.starts_with("link:") {
            return Ok(Some(None));
        }
        let slash = if has_snapshots { "" } else { "/" };
        let own = format!("{slash}{name}@{target}");
        let found = index_of.get(own.as_str()).or_else(|| index_of.get(target));
        Ok(found.map(|index| Some(*index)))
    };
    for (key, entry) in &nodes {
        for list in RUNTIME {
            for (name, target) in entries(entry, list).filter(|_| list != "peerDependencies") {
                match find(name, target)? {
                    Some(found) => lock.packages[index_of[key.as_str()]].needs.extend(found),
                    None => lock.has_gap = true,
                }
            }
        }
    }
    let own = Map::from_iter([(".".to_string(), document.clone())]);
    let importers = if document["importers"].is_null() {
        own
    } else {
        object("importers")?
    };
    for (folder, importer) in importers {
        let folder = if folder == "." { "" } else { &folder };
        let names = lock.importers.entry(folder.to_string()).or_default();
        let mut direct = Vec::new();
        for list in RUNTIME.into_iter().chain(DEVELOPMENT) {
            for (name, entry) in entries(&importer, list) {
                match find(name, &entry["version"])? {
                    Some(found) => {
                        names.insert((name.clone(), None));
                        direct.extend(found.map(|index| (list, name.clone(), index)));
                    }
                    None => lock.has_gap = true,
                }
            }
        }
        for (list, name, index) in direct {
            lock.add_direct(list, &name, index);
        }
    }
    Ok(())
}

fn without_peers(key: &str) -> &str {
    key.find('(').map_or(key, |end| &key[..end])
}

fn read_resolution(resolution: &Value, source: Source) -> Result<Source> {
    let fields = resolution.as_object().ok_or(PNPM_DAMAGED)?;
    if let Some(url) = fields.get("tarball") {
        let url = url.as_str().ok_or(PNPM_DAMAGED)?;
        return Ok(if url.starts_with("https://") {
            Source::Url(url.to_string())
        } else {
            Source::Elsewhere
        });
    }
    let is_plain = fields.contains_key("integrity") && fields.len() == 1;
    Ok(if is_plain { source } else { Source::Elsewhere })
}

#[cfg(test)]
fn bytes(text: &str) -> ReportBytes {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lock");
    std::fs::write(&path, text).unwrap();
    crate::input::read_report(&path, &Limits::DEFAULT).unwrap()
}

#[cfg(test)]
pub(crate) fn lock_of(json: &Value) -> Result<NodeLock> {
    NodeLock::parse_npm(&bytes(&json.to_string()), None, &Limits::DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Shown = (String, String, DependencyUse, Option<String>);

    fn shown(lock: &Installed) -> Vec<Shown> {
        lock.by_name
            .keys()
            .flat_map(|name| lock.find(name).into_iter().map(move |p| (name, p)))
            .map(|(name, p)| {
                (
                    name.clone(),
                    p.version.clone(),
                    p.dependency_use,
                    p.brought_in_by.as_deref().map(str::to_string),
                )
            })
            .collect()
    }

    fn row(name: &str, version: &str, dependency_use: DependencyUse, root: &str) -> Shown {
        (
            name.into(),
            version.into(),
            dependency_use,
            Some(root.into()),
        )
    }

    fn url(name: &str) -> String {
        format!("https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz")
    }

    fn pnpm(text: &str) -> Result<NodeLock> {
        NodeLock::parse_pnpm(&bytes(text))
    }

    #[test]
    fn npm_packages_are_resolved_like_node_does() {
        use DependencyUse::{Development, Runtime};
        let lock = lock_of(&json!({"lockfileVersion": 3, "packages": {
            "": {"workspaces": ["apps/*"], "devDependencies": {"lint": "1", "web": "1"}},
            "apps/web": {"name": "web", "version": "1.0.0", "dependencies": {"left": "2"}},
            "node_modules/web": {"resolved": "apps/web", "link": true},
            "node_modules/lint": {"version": "1.0.0", "dependencies": {"left": "1", "deep": "1"},
                "peerDependencies": {"absent": "1"}, "optionalDependencies": {"gone": "1"}},
            "node_modules/left": {"version": "1.0.0"},
            "node_modules/deep": {"version": "1.0.0"},
            "apps/web/node_modules/left": {"version": "2.0.0", "dependencies": {"deep": "1"}}}}))
        .unwrap();
        assert_eq!(
            shown(&lock.installed(|_| true)),
            [
                row("deep", "1.0.0", Runtime, "left"),
                row("left", "1.0.0", Development, "lint"),
                row("left", "2.0.0", Runtime, "left"),
                row("lint", "1.0.0", Development, "lint"),
            ]
        );
        let folders: Vec<_> = lock.importers().keys().collect();
        assert_eq!(folders, ["", "apps/web"]);
        assert!(lock.importers()["apps/web"].contains(&("left".into(), Some("2".into()))));
    }

    #[test]
    fn a_missing_npm_package_makes_the_use_unknown() {
        let lock = lock_of(&json!({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"absent": "1"}, "devDependencies": {"lint": "1"}},
            "node_modules/lint": {"version": "1.0.0"}}}))
        .unwrap();
        let installed = lock.installed(|_| true);
        assert_eq!(
            shown(&installed),
            [row("lint", "1.0.0", DependencyUse::Unknown, "lint")]
        );
        assert_eq!(lock.importers()[""].len(), 1);
    }

    #[test]
    fn the_source_of_every_npm_package_is_known() {
        let lock = lock_of(&json!({"lockfileVersion": 2, "packages": {
            "": {},
            "node_modules/a": {"version": "1.0.0", "resolved": url("a")},
            "node_modules/a/node_modules/b": {"version": "1.0.0", "inBundle": true},
            "node_modules/c": {"version": "1.0.0", "resolved": "git+ssh://git@h.example/c.git#1"},
            "node_modules/d": {"name": "real", "version": "1.0.0", "resolved": url("real")},
            "node_modules/e": {"version": "1.0.0"},
            "node_modules/f": {"resolved": url("f")}}}))
        .unwrap();
        let found: Vec<_> = lock
            .packages()
            .iter()
            .map(|p| (p.name.as_str(), p.source.clone()))
            .collect();
        assert_eq!(
            found,
            [
                ("a", Source::Url(url("a"))),
                ("b", Source::BundledWith(0)),
                ("c", Source::Elsewhere),
                ("real", Source::Url(url("real"))),
                ("e", Source::Unstated),
                ("f", Source::Elsewhere),
            ]
        );
        assert_eq!(lock.published(&lock.packages()[1]).name, "a");
        let public = lock.installed(|p| matches!(lock.published(p).source, Source::Url(_)));
        assert_eq!((public.len(), public.unchecked), (3, 3));
    }

    #[test]
    fn older_npm_lockfiles_are_read_with_the_manifest() {
        use DependencyUse::{Development, Runtime};
        let lock = json!({"lockfileVersion": 1, "dependencies": {
            "app": {"version": "1.0.0", "resolved": url("app"), "requires": {"left": "2"},
                "dependencies": {"left": {"version": "2.0.0", "resolved": url("left")}}},
            "left": {"version": "1.0.0", "resolved": url("left"), "dev": true},
            "other": {"version": "npm:@acme/real@3.0.0", "resolved": url("real")},
            "mine": {"version": "git+ssh://git@h.example/mine.git#1", "from": "mine"}}});
        let manifest = r#"{"dependencies": {"app": "1", "other": "npm:@acme/real@3", "mine": "x"}, "devDependencies": {"left": "1"}}"#;
        let parsed = NodeLock::parse_npm(
            &bytes(&lock.to_string()),
            Some(&bytes(manifest)),
            &Limits::DEFAULT,
        )
        .unwrap();
        let installed = parsed.installed(|p| p.source != Source::Elsewhere);
        assert_eq!(
            shown(&installed),
            [
                row("@acme/real", "3.0.0", Runtime, "other"),
                row("app", "1.0.0", Runtime, "app"),
                row("left", "1.0.0", Development, "left"),
                row("left", "2.0.0", Runtime, "app"),
            ]
        );
        assert_eq!(installed.unchecked, 1);
    }

    const PNPM: &str = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    devDependencies:\n      lint:\n        specifier: ^1\n        version: 1.0.0(left@1.0.0)\n\n  apps/web:\n    dependencies:\n      other:\n        specifier: npm:@acme/real@^3\n        version: '@acme/real@3.0.0'\n      shared:\n        specifier: workspace:*\n        version: link:../shared\n\npackages:\n\n  '@acme/real@3.0.0':\n    resolution: {integrity: sha512-a==}\n\n  left@1.0.0:\n    resolution: {integrity: sha512-a==}\n\n  left@2.0.0:\n    resolution: {integrity: sha512-a==, tarball: https://npm.private.example/left.tgz}\n\n  lint@1.0.0:\n    resolution: {integrity: sha512-a==}\n    peerDependencies:\n      left: '*'\n\n  mine@https://codeload.github.com/a/mine/tar.gz/1:\n    resolution: {tarball: https://codeload.github.com/a/mine/tar.gz/1}\n    version: 1.0.0\n\nsnapshots:\n\n  '@acme/real@3.0.0':\n    dependencies:\n      left: 2.0.0\n      mine: https://codeload.github.com/a/mine/tar.gz/1\n\n  left@1.0.0: {}\n\n  left@2.0.0: {}\n\n  lint@1.0.0(left@1.0.0):\n    dependencies:\n      left: 1.0.0\n\n  mine@https://codeload.github.com/a/mine/tar.gz/1: {}\n";

    #[test]
    fn pnpm_packages_keep_their_use_and_source() {
        use DependencyUse::{Development, Runtime};
        let lock = pnpm(PNPM).unwrap();
        let installed = lock.installed(|p| p.source == Source::ConfiguredRegistry);
        assert_eq!(
            shown(&installed),
            [
                row("@acme/real", "3.0.0", Runtime, "other"),
                row("left", "1.0.0", Development, "lint"),
                row("lint", "1.0.0", Development, "lint"),
            ]
        );
        assert_eq!(installed.unchecked, 2);
        let folders: Vec<_> = lock.importers().keys().collect();
        assert_eq!(folders, ["", "apps/web"]);
        let left = &lock.packages()[2];
        assert_eq!(
            left.source,
            Source::Url("https://npm.private.example/left.tgz".into())
        );
    }

    #[test]
    fn pnpm_8_and_several_documents_are_read() {
        use DependencyUse::{Development, Runtime};
        let eight = "lockfileVersion: '6.0'\n\ndependencies:\n  app:\n    specifier: ^1\n    version: 1.0.0(left@1.0.0)\n\npackages:\n\n  /@acme/real@3.0.0:\n    resolution: {integrity: sha512-a==}\n    dev: false\n\n  /app@1.0.0(left@1.0.0):\n    resolution: {integrity: sha512-a==}\n    peerDependencies:\n      left: '*'\n    dependencies:\n      left: 1.0.0\n      other: /@acme/real@3.0.0\n    dev: false\n\n  /left@1.0.0:\n    resolution: {integrity: sha512-a==}\n    dev: false\n\n  github.com/a/mine/123:\n    resolution: {tarball: https://codeload.github.com/a/mine/tar.gz/123}\n    name: mine\n    version: 1.0.0\n    dev: false\n";
        let lock = pnpm(eight).unwrap();
        let installed = lock.installed(|p| p.source == Source::ConfiguredRegistry);
        assert_eq!((installed.len(), installed.unchecked), (3, 1));
        assert_eq!(
            shown(&installed)[0],
            row("@acme/real", "3.0.0", Runtime, "app")
        );

        let first = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: 11.0.0\n        version: 11.0.0\n\npackages:\n\n  pnpm@11.0.0:\n    resolution: {integrity: sha512-a==}\n\nsnapshots:\n\n  pnpm@11.0.0: {}\n\n---\n";
        let lock = pnpm(&format!("{first}{PNPM}")).unwrap();
        let installed = lock.installed(|_| true);
        assert_eq!(installed.len(), 6);
        assert!(shown(&installed).contains(&row("pnpm", "11.0.0", Development, "pnpm")));
        assert_eq!(lock.importers()[""].len(), 2);
    }

    #[test]
    fn unreadable_lockfiles_are_refused() {
        for (text, expected) in [
            ("{}", NPM_VERSION),
            (r#"{"lockfileVersion": 4, "packages": {}}"#, NPM_VERSION),
            (r#"{"lockfileVersion": 3}"#, NPM_DAMAGED),
            (
                r#"{"lockfileVersion": 3, "packages": {"node_modules/a": 1}}"#,
                NPM_DAMAGED,
            ),
            (
                r#"{"lockfileVersion": 1, "dependencies": {"a": {}}}"#,
                NPM_DAMAGED,
            ),
        ] {
            let outcome = NodeLock::parse_npm(&bytes(text), None, &Limits::DEFAULT);
            assert_eq!(outcome.err(), Some(expected), "{text}");
        }
        for (text, expected) in [
            ("", PNPM_DAMAGED),
            ("lockfileVersion: 5.4\n", PNPM_VERSION),
            ("packages: {}\n", PNPM_VERSION),
            ("lockfileVersion: '9.0'\npackages: 1\n", PNPM_DAMAGED),
            (
                "lockfileVersion: '9.0'\nsnapshots:\n  a@1.0.0: {}\n",
                PNPM_DAMAGED,
            ),
            (
                "lockfileVersion: '9.0'\npackages:\n  a@1.0.0: {}\n",
                PNPM_DAMAGED,
            ),
            ("lockfileVersion: '9.0'\n<<<<<<< HEAD\n", PNPM_DAMAGED),
        ] {
            assert_eq!(pnpm(text).err(), Some(expected), "{text}");
        }
    }

    #[test]
    fn the_lockfile_of_this_repository_is_read_in_full() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../pnpm-lock.yaml");
        let text = std::fs::read_to_string(path).unwrap();
        let lock = pnpm(&text).unwrap();
        let listed = text.matches("resolution: {integrity: ").count() as u64;
        let installed = lock.installed(|p| p.source == Source::ConfiguredRegistry);
        assert!(listed > 100);
        assert_eq!((installed.len(), installed.unchecked), (listed, 0));
        assert!(!lock.has_gap);
    }
}
