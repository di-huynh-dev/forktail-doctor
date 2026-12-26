use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use doctor_core::{
    input::{Limits, ReportBytes, read_report},
    yarn_lock::YarnLock,
};
use serde_json::{Map, Value, json};

use crate::snapshot::Snapshot;

const PUBLIC_HOSTS: [&str; 2] = ["registry.yarnpkg.com", "registry.npmjs.org"];
const SETTINGS: [&str; 4] = [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml"];
const JAVASCRIPT: [&str; 6] = [
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
];
const UNSUPPORTED: [&str; 19] = [
    "bun.lockb",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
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
}

pub enum Found {
    Lockfile(Manager, PathBuf),
    Unsupported(PathBuf, String),
}

pub struct Request {
    pub names: usize,
    pub lock: Option<YarnLock>,
    files: [(&'static str, Vec<u8>); 2],
}

pub enum Refusal {
    Empty,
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
    let mut found = Vec::new();
    for (folder, name) in own {
        let is_unlocked = || {
            !folder.ancestors().any(|folder| locked.contains(folder))
                && has_dependencies(&snapshot.source().join(folder))
        };
        let folder = folder.to_path_buf();
        match name {
            "yarn.lock" => found.push(Found::Lockfile(Manager::Yarn, folder)),
            "bun.lock" => found.push(Found::Lockfile(Manager::Bun, folder)),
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
        let (file, names, patterns, lock, bytes) = match manager {
            Manager::Yarn => {
                let bytes = read(&place, "yarn.lock")?;
                let lock = YarnLock::parse(&bytes, &manifest_bytes, &Limits::DEFAULT)
                    .map_err(|error| Refusal::Reason(format!("yarn.lock was not used: {error}")))?;
                let text = String::from_utf8_lossy(bytes.as_slice()).into_owned();
                let (names, patterns) = read_yarn(&text)?;
                ("yarn.lock", names, patterns, Some(lock), text.into_bytes())
            }
            Manager::Bun => {
                let bytes = read(&place, "bun.lock")?;
                let text = String::from_utf8_lossy(bytes.as_slice()).into_owned();
                let names = read_bun(&text)?;
                ("bun.lock", names, BTreeSet::new(), None, text.into_bytes())
            }
        };
        if names.is_empty() {
            return Err(Refusal::Empty);
        }
        let folders = folder.ancestors().map(|folder| project.join(folder));
        if folders.into_iter().any(|folder| names_other_host(&folder)) {
            return Err(PRIVATE.into());
        }
        let manifest = reduce(&manifest, &names, &patterns)?;
        Ok(Self {
            names: names.len(),
            lock,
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

fn is_plain_range(range: &str) -> bool {
    !range.contains([':', '/'])
}

fn reduce(
    manifest: &Value,
    names: &BTreeSet<String>,
    patterns: &BTreeSet<String>,
) -> Result<Value, Refusal> {
    let mut reduced = Map::from_iter([
        ("name".to_string(), json!("audit-copy")),
        ("version".to_string(), json!("0.0.0")),
        ("private".to_string(), json!(true)),
    ]);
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
        reduced.insert(list.into(), manifest[list].clone());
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
        reduced.insert("resolutions".into(), kept.into());
    }
    Ok(reduced.into())
}

fn package_of(pattern: &str) -> Option<&str> {
    let end = pattern.char_indices().skip(1).find(|(_, c)| *c == '@')?.0;
    Some(&pattern[..end])
}

fn is_public(url: &str) -> bool {
    PUBLIC_HOSTS.iter().any(|host| {
        url.strip_prefix("https://")
            .and_then(|rest| rest.strip_prefix(host))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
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
    fn a_similar_host_is_not_the_public_registry() {
        assert!(is_public("https://registry.npmjs.org/left"));
        assert!(!is_public(
            "https://registry.npmjs.org.private.example/left"
        ));
        assert!(!is_public("http://registry.npmjs.org/left"));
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
