use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
};

use doctor_core::{
    input::{Limits, ReportBytes, read_report},
    installed::Installed,
    node_lock::{Importers, NodeLock, NodePackage, Source},
    yarn_lock::YarnLock,
};
use serde_json::{Map, Value, json};

use crate::{
    registry::{PUBLIC_HOSTS, Registries, is_public, is_public_package},
    snapshot::Snapshot,
};

const PACKAGE_LOCK: &str = "package-lock.json";
const SHRINKWRAP: &str = "npm-shrinkwrap.json";
const SETTINGS: [&str; 4] = [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml"];
const JAVASCRIPT: [&str; 6] = [
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    PACKAGE_LOCK,
    SHRINKWRAP,
    "pnpm-lock.yaml",
];
const UNSUPPORTED: [&str; 16] = [
    "bun.lockb",
    "deno.lock",
    "Cargo.lock",
    "go.sum",
    "requirements.txt",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "composer.lock",
    "Gemfile.lock",
    "gradle.lockfile",
    "packages.lock.json",
    "pubspec.lock",
    "mix.lock",
    "Podfile.lock",
    "Package.resolved",
];
const LISTS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];
const PRIVATE: &str = "Some packages do not come from the public registry, or their source is not stated, so no package names were sent";
const MISMATCH: &str =
    "package.json and the lockfile do not match. Run the install command and scan again";
const WORKSPACES: &str = "Projects with workspaces are not covered yet";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Yarn,
    Bun,
    Npm(&'static str),
    Pnpm,
}

pub enum Found {
    Lockfile(Manager, PathBuf),
    Unsupported(PathBuf, String),
}

pub struct Request {
    pub names: usize,
    pub lock: Option<Installed>,
    pub uncovered: Vec<PathBuf>,
    files: [(&'static str, Vec<u8>); 2],
}

pub enum Refusal {
    Empty(Vec<PathBuf>),
    Reason(String),
}

impl From<&str> for Refusal {
    fn from(reason: &str) -> Self {
        Self::Reason(reason.into())
    }
}

pub fn find_lockfiles(snapshot: &Snapshot) -> Vec<Found> {
    let own: Vec<_> = snapshot
        .files
        .iter()
        .filter(|path| !path.iter().any(|part| part == "node_modules"))
        .filter_map(|path| Some((path.parent()?, path.file_name()?.to_str()?)))
        .collect();
    let locked: BTreeSet<_> = own
        .iter()
        .filter(|(_, name)| JAVASCRIPT.contains(name))
        .map(|(folder, _)| *folder)
        .collect();
    let shrinkwrapped: BTreeSet<_> = own
        .iter()
        .filter(|(_, name)| *name == SHRINKWRAP)
        .map(|(folder, _)| *folder)
        .collect();
    let mut found = Vec::new();
    for (folder, name) in own {
        if name == PACKAGE_LOCK && shrinkwrapped.contains(folder) {
            continue;
        }
        let is_unlocked = || {
            !folder.ancestors().any(|folder| locked.contains(folder))
                && has_dependencies(&snapshot.source().join(folder))
        };
        let folder = folder.to_path_buf();
        match name {
            "yarn.lock" => found.push(Found::Lockfile(Manager::Yarn, folder)),
            "bun.lock" => found.push(Found::Lockfile(Manager::Bun, folder)),
            PACKAGE_LOCK => found.push(Found::Lockfile(Manager::Npm(PACKAGE_LOCK), folder)),
            SHRINKWRAP => found.push(Found::Lockfile(Manager::Npm(SHRINKWRAP), folder)),
            "pnpm-lock.yaml" => found.push(Found::Lockfile(Manager::Pnpm, folder)),
            "package.json" if is_unlocked() => found.push(Found::Unsupported(
                folder,
                "package.json lists dependencies, but there is no lockfile".into(),
            )),
            _ if UNSUPPORTED.contains(&name) => {
                found.push(Found::Unsupported(
                    folder,
                    format!("{name} is not covered yet"),
                ));
            }
            _ => {}
        }
    }
    found
}

fn has_dependencies(folder: &Path) -> bool {
    read(folder, "package.json")
        .and_then(|bytes| read_manifest(&bytes))
        .is_ok_and(|manifest| {
            LISTS.iter().any(|list| {
                manifest[*list]
                    .as_object()
                    .is_some_and(|list| !list.is_empty())
            })
        })
}

fn read(folder: &Path, name: &str) -> Result<ReportBytes, Refusal> {
    read_report(&folder.join(name), &Limits::DEFAULT)
        .map_err(|error| Refusal::Reason(format!("{name} cannot be read: {error}")))
}

fn read_manifest(bytes: &ReportBytes) -> Result<Value, Refusal> {
    serde_json::from_slice::<Value>(bytes.as_slice())
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| "package.json is not valid JSON".into())
}

impl Request {
    pub fn prepare(
        manager: Manager,
        snapshot: &Snapshot,
        project: &Path,
        folder: &Path,
    ) -> Result<Self, Refusal> {
        match manager {
            Manager::Yarn => Self::from_manifest(true, &snapshot.source(), project, folder),
            Manager::Bun => Self::from_manifest(false, &snapshot.source(), project, folder),
            Manager::Npm(_) | Manager::Pnpm => {
                Self::from_node_lock(manager, snapshot, project, folder)
            }
        }
    }

    fn from_node_lock(
        manager: Manager,
        snapshot: &Snapshot,
        project: &Path,
        folder: &Path,
    ) -> Result<Self, Refusal> {
        let place = snapshot.source().join(folder);
        let (file, lock) = match manager {
            Manager::Npm(file) => {
                let manifest = place
                    .join("package.json")
                    .is_file()
                    .then(|| read(&place, "package.json"))
                    .transpose()?;
                let lock =
                    NodeLock::parse_npm(&read(&place, file)?, manifest.as_ref(), &Limits::DEFAULT);
                (file, lock)
            }
            _ => {
                let file = "pnpm-lock.yaml";
                (file, NodeLock::parse_pnpm(&read(&place, file)?))
            }
        };
        let lock =
            lock.map_err(|error| Refusal::Reason(format!("{file} was not used: {error}")))?;
        check_manifests(&place, lock.importers())?;
        let uncovered = find_uncovered(snapshot, folder, lock.importers());
        if lock.packages().is_empty() {
            return Err(Refusal::Empty(uncovered));
        }
        let registries = Registries::read(folder.ancestors().map(|folder| project.join(folder)));
        if !registries.is_default_public() {
            return Err(PRIVATE.into());
        }
        let is_sent = |package: &NodePackage| {
            let published = lock.published(package);
            let is_public = match &published.source {
                Source::Url(url) => is_public_package(url, &published.name),
                Source::ConfiguredRegistry => true,
                _ => false,
            };
            is_public && registries.allows(&package.name) && registries.allows(&published.name)
        };
        let sent: BTreeSet<_> = lock
            .packages()
            .iter()
            .filter(|package| is_sent(package))
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        if sent.is_empty() {
            return Err(PRIVATE.into());
        }
        let installed = lock.installed(is_sent);
        let names: BTreeSet<_> = sent.iter().map(|(name, _)| *name).collect();
        let mut packages = Map::from_iter([(String::new(), empty_manifest())]);
        for (index, (name, version)) in sent.iter().enumerate() {
            let entry = json!({"name": name, "version": version});
            packages.insert(format!("node_modules/p{index}"), entry);
        }
        let mut copy = empty_manifest();
        copy["lockfileVersion"] = json!(3);
        copy["requires"] = json!(true);
        copy["packages"] = packages.into();
        Ok(Self {
            names: names.len(),
            lock: Some(installed),
            uncovered,
            files: [
                ("package.json", empty_manifest().to_string().into_bytes()),
                (PACKAGE_LOCK, copy.to_string().into_bytes()),
            ],
        })
    }

    fn from_manifest(
        is_yarn: bool,
        source: &Path,
        project: &Path,
        folder: &Path,
    ) -> Result<Self, Refusal> {
        let place = source.join(folder);
        if !place.join("package.json").is_file() {
            return Err("There is no package.json next to the lockfile".into());
        }
        let manifest_bytes = read(&place, "package.json")?;
        let manifest = read_manifest(&manifest_bytes)?;
        if !manifest["workspaces"].is_null() {
            return Err(WORKSPACES.into());
        }
        let (file, names, patterns, lock, bytes) = match is_yarn {
            true => {
                let bytes = read(&place, "yarn.lock")?;
                let lock = YarnLock::parse(&bytes, &manifest_bytes, &Limits::DEFAULT)
                    .map_err(|error| Refusal::Reason(format!("yarn.lock was not used: {error}")))?;
                let text = String::from_utf8_lossy(bytes.as_slice()).into_owned();
                let (names, patterns) = read_yarn(&text)?;
                (
                    "yarn.lock",
                    names,
                    patterns,
                    Some(lock.into_installed()),
                    text.into_bytes(),
                )
            }
            false => {
                let bytes = read(&place, "bun.lock")?;
                let text = String::from_utf8_lossy(bytes.as_slice()).into_owned();
                let names = read_bun(&text)?;
                ("bun.lock", names, BTreeSet::new(), None, text.into_bytes())
            }
        };
        if names.is_empty() {
            return Err(Refusal::Empty(Vec::new()));
        }
        let folders = folder.ancestors().map(|folder| project.join(folder));
        if folders.into_iter().any(|folder| names_other_host(&folder)) {
            return Err(PRIVATE.into());
        }
        let manifest = reduce(&manifest, &names, &patterns)?;
        Ok(Self {
            names: names.len(),
            lock,
            uncovered: Vec::new(),
            files: [
                ("package.json", manifest.to_string().into_bytes()),
                (file, bytes),
            ],
        })
    }

    pub fn write(&self, folder: &Path) -> std::io::Result<()> {
        fs::create_dir_all(folder)?;
        self.files
            .iter()
            .try_for_each(|(name, bytes)| fs::write(folder.join(name), bytes))
    }
}

fn empty_manifest() -> Value {
    json!({"name": "audit-copy", "version": "0.0.0", "private": true})
}

fn check_manifests(place: &Path, importers: &Importers) -> Result<(), Refusal> {
    for (folder, locked) in importers {
        let folder = Path::new(folder);
        let is_inside = folder
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
        let place = place.join(folder);
        if !is_inside || !place.join("package.json").is_file() {
            continue;
        }
        let manifest = read_manifest(&read(&place, "package.json")?)?;
        for list in ["dependencies", "devDependencies"] {
            for (name, range) in manifest[list].as_object().into_iter().flatten() {
                let is_link = range
                    .as_str()
                    .is_some_and(|range| range.starts_with("link:"));
                let is_locked = is_link
                    || locked.iter().any(|(known, stated)| {
                        known == name && (stated.is_none() || stated.as_deref() == range.as_str())
                    });
                if !is_locked {
                    return Err(MISMATCH.into());
                }
            }
        }
    }
    Ok(())
}

fn find_uncovered(snapshot: &Snapshot, folder: &Path, importers: &Importers) -> Vec<PathBuf> {
    let covered: BTreeSet<_> = importers.keys().map(|name| folder.join(name)).collect();
    let is_lock = |path: &Path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| JAVASCRIPT.contains(&name))
    };
    let locked: BTreeSet<_> = snapshot
        .files
        .iter()
        .filter(|path| is_lock(path))
        .filter_map(|path| path.parent())
        .collect();
    let manifests = snapshot.files.iter().filter(|path| {
        path.file_name().is_some_and(|name| name == "package.json")
            && !path.iter().any(|part| part == "node_modules")
    });
    manifests
        .filter_map(|path| path.parent())
        .filter(|place| {
            place.ancestors().find(|parent| locked.contains(parent)) == Some(folder)
                && !covered.contains(*place)
                && has_dependencies(&snapshot.source().join(place))
        })
        .map(Path::to_path_buf)
        .collect()
}

fn is_plain_range(range: &str) -> bool {
    !range.contains([':', '/'])
}

fn reduce(
    manifest: &Value,
    names: &BTreeSet<String>,
    patterns: &BTreeSet<String>,
) -> Result<Value, Refusal> {
    let mut reduced = empty_manifest();
    for list in LISTS {
        let Some(wanted) = manifest[list].as_object() else {
            continue;
        };
        for (name, range) in wanted {
            let range = range.as_str().ok_or(Refusal::from(MISMATCH))?;
            let is_known = names.contains(name) || patterns.contains(&format!("{name}@{range}"));
            if !is_known
                || (!is_plain_range(range) && !patterns.contains(&format!("{name}@{range}")))
            {
                return Err(MISMATCH.into());
            }
        }
        reduced[list] = manifest[list].clone();
    }
    if let Some(wanted) = manifest["resolutions"].as_object() {
        let kept = wanted.iter().filter(|(path, range)| {
            let is_named = names
                .iter()
                .any(|name| *path == name || path.ends_with(&format!("/{name}")));
            is_named && range.as_str().is_some_and(is_plain_range)
        });
        let kept: Map<_, _> = kept
            .map(|(path, range)| (path.clone(), range.clone()))
            .collect();
        reduced["resolutions"] = kept.into();
    }
    Ok(reduced)
}

fn package_of(pattern: &str) -> Option<&str> {
    let end = pattern.char_indices().skip(1).find(|(_, c)| *c == '@')?.0;
    Some(&pattern[..end])
}

fn read_yarn(text: &str) -> Result<(BTreeSet<String>, BTreeSet<String>), Refusal> {
    let mut names = BTreeSet::new();
    let mut patterns = BTreeSet::new();
    let mut entries = 0;
    let mut public = 0;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            entries += 1;
            for pattern in line.trim_end_matches(':').split(", ") {
                let pattern = pattern.trim_matches('"');
                let (name, range) = package_of(pattern)
                    .map(|name| (name, &pattern[name.len() + 1..]))
                    .ok_or(Refusal::from(PRIVATE))?;
                if !is_plain_range(range) && !range.starts_with("npm:") {
                    return Err(PRIVATE.into());
                }
                names.insert(name.to_string());
                patterns.insert(pattern.to_string());
            }
        } else if let Some(url) = line.strip_prefix("  resolved ") {
            if !is_public(url.trim_matches('"')) {
                return Err(PRIVATE.into());
            }
            public += 1;
        }
    }
    if public != entries {
        return Err(PRIVATE.into());
    }
    Ok((names, patterns))
}

fn read_bun(text: &str) -> Result<BTreeSet<String>, Refusal> {
    let lock: Value = serde_json::from_str(&without_trailing_commas(text))
        .map_err(|_| Refusal::from("bun.lock is not readable"))?;
    let workspaces = lock["workspaces"].as_object();
    if workspaces.is_some_and(|all| all.keys().any(|name| !name.is_empty())) {
        return Err(WORKSPACES.into());
    }
    let Some(packages) = lock["packages"].as_object() else {
        return Ok(BTreeSet::new());
    };
    packages
        .values()
        .map(|entry| {
            let parts = entry.as_array().filter(|parts| parts.len() == 4);
            let id = parts.and_then(|parts| parts[0].as_str());
            let source = parts.and_then(|parts| parts[1].as_str());
            let name = id.and_then(package_of);
            match (id, name, source) {
                (Some(id), Some(name), Some(source))
                    if is_plain_range(&id[name.len()..])
                        && (source.is_empty() || is_public(source)) =>
                {
                    Ok(name.to_string())
                }
                _ => Err(PRIVATE.into()),
            }
        })
        .collect()
}

fn without_trailing_commas(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut in_string = false;
    let mut is_escaped = false;
    let mut comma = None;
    for c in text.chars() {
        if in_string {
            in_string = is_escaped || c != '"';
            is_escaped = !is_escaped && c == '\\';
        } else if !c.is_whitespace() {
            if let Some(place) = comma.take()
                && matches!(c, '}' | ']')
            {
                kept.replace_range(place..place + 1, " ");
            }
            in_string = c == '"';
            comma = (c == ',').then_some(kept.len());
        }
        kept.push(c);
    }
    kept
}

fn names_other_host(folder: &Path) -> bool {
    SETTINGS.iter().any(|name| {
        let path = folder.join(name);
        if fs::symlink_metadata(&path).is_err() {
            return false;
        }
        let Ok(bytes) = read_report(&path, &Limits::DEFAULT) else {
            return true;
        };
        let text = String::from_utf8_lossy(bytes.as_slice());
        text.lines()
            .map(str::trim)
            .filter(|line| !line.starts_with(['#', ';']))
            .flat_map(|line| line.split("//").skip(1))
            .any(|rest| {
                let end = rest.find(['/', ':', '"', '\'', ' ']).unwrap_or(rest.len());
                !PUBLIC_HOSTS.contains(&&rest[..end])
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_trailing_commas_are_removed() {
        let text = r#"{"a": ["x,]", "\",}", 1,], "b": {"c": 2,
        },}"#;
        let value: Value = serde_json::from_str(&without_trailing_commas(text)).unwrap();
        assert_eq!(value, json!({"a": ["x,]", "\",}", 1], "b": {"c": 2}}));
    }

    #[test]
    fn a_lockfile_older_than_package_json_is_not_used() {
        let folder = tempfile::tempdir().unwrap();
        let known = |range: Option<&str>| {
            let left = ("left".to_string(), range.map(str::to_string));
            Importers::from([(String::new(), BTreeSet::from([left]))])
        };
        let accepts = |manifest: Value, importers: &Importers| {
            fs::write(folder.path().join("package.json"), manifest.to_string()).unwrap();
            check_manifests(folder.path(), importers).is_ok()
        };
        let one = json!({"dependencies": {"left": "^1"}});
        let two = json!({"devDependencies": {"left": "^2"}});
        assert!(accepts(one.clone(), &known(Some("^1"))));
        assert!(!accepts(two.clone(), &known(Some("^1"))));
        assert!(accepts(two, &known(None)));
        assert!(!accepts(
            one,
            &Importers::from([(String::new(), BTreeSet::new())])
        ));
        let linked = json!({"dependencies": {"left": "^1", "local": "link:../local"}});
        assert!(accepts(linked, &known(None)));
    }

    #[test]
    fn settings_that_name_another_host_are_noticed() {
        let folder = tempfile::tempdir().unwrap();
        for (text, expected) in [
            ("save-exact=true\n# https://docs.example/\n", false),
            ("registry=https://registry.npmjs.org/\n", false),
            ("//registry.npmjs.org/:_authToken=x\n", false),
            ("@corp:registry=https://npm.private.example\n", true),
        ] {
            fs::write(folder.path().join(".npmrc"), text).unwrap();
            assert_eq!(names_other_host(folder.path()), expected, "{text}");
        }
    }

    #[test]
    fn a_name_that_the_lockfile_lacks_is_not_sent() {
        let names = BTreeSet::from(["left".to_string()]);
        let patterns = BTreeSet::from(["left@^1".to_string()]);
        let reduced = |manifest: Value| reduce(&manifest, &names, &patterns).ok();
        let manifest = json!({"name": "secret", "scripts": {"a": "b"}, "dependencies": {"left": "^1"},
            "resolutions": {"**/left": "1.0.0", "hidden": "1.0.0"}});
        let sent = reduced(manifest).unwrap().to_string();
        assert!(sent.contains("**/left") && !sent.contains("hidden") && !sent.contains("secret"));
        assert!(reduced(json!({"dependencies": {"hidden": "^1"}})).is_none());
        assert!(
            reduced(json!({"dependencies": {"left": "git+ssh://private.example/x"}})).is_none()
        );
    }
}
