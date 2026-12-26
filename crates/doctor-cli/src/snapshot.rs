use std::{
    fs::{self, File},
    io,
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime},
};

use doctor_core::{
    Error,
    model::{Revision, RevisionConfidence},
};
use tempfile::TempDir;

use crate::{output::Failure, tools::Toolbox};

const PREFIX: &str = "scan-";
const MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_READ_BYTES: u64 = 1024 * 1024;
const LEFTOVER_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const SKIPPED_FOLDERS: [&str; 3] = [".git", "node_modules", "target"];
const GIT: [&str; 4] = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.untrackedCache=false",
];

pub struct Snapshot {
    folder: TempDir,
    pub files: Vec<PathBuf>,
    pub skipped: u64,
    pub revision: Option<Revision>,
    pub has_changes: Option<bool>,
}

fn io_failure(error: io::Error) -> Failure {
    Failure::from(Error::Io(error.kind()))
}

impl Snapshot {
    pub fn take(root: &Path, data: &Path, toolbox: &Toolbox) -> Result<Self, Failure> {
        remove_leftovers(data);
        let folder = tempfile::Builder::new()
            .prefix(PREFIX)
            .tempdir_in(data)
            .map_err(io_failure)?;
        let mut snapshot = Self {
            folder,
            files: Vec::new(),
            skipped: 0,
            revision: None,
            has_changes: None,
        };
        let listed = match snapshot.ask_git(root, toolbox) {
            Some(files) => files,
            None => {
                let mut files = Vec::new();
                walk(root, Path::new(""), &mut files, &mut snapshot.skipped);
                files
            }
        };
        fs::create_dir(snapshot.source()).map_err(io_failure)?;
        for file in listed {
            snapshot.copy(root, file)?;
        }
        snapshot.files.sort();
        Ok(snapshot)
    }

    pub fn source(&self) -> PathBuf {
        self.folder.path().join("source")
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    pub fn text(&self, file: &Path) -> Option<String> {
        let path = self.source().join(file);
        let is_known = self
            .files
            .binary_search_by(|known| known.as_path().cmp(file));
        let size = fs::metadata(&path).ok()?.len();
        (is_known.is_ok() && size <= MAX_READ_BYTES)
            .then(|| fs::read(path).ok())
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn add_rules(&self, rules: &Path) -> Result<(), Failure> {
        let name = rules.to_string_lossy();
        let about = |error: io::Error| Failure::about(&name, Error::Io(error.kind()));
        let folder = self.path("rules");
        fs::create_dir(&folder).map_err(about)?;
        if fs::metadata(rules).map_err(about)?.is_file() {
            let target = folder.join(rules.file_name().unwrap_or_default());
            fs::copy(rules, target).map_err(about)?;
            return Ok(());
        }
        let mut files = Vec::new();
        let mut unreadable = 0;
        walk(rules, Path::new(""), &mut files, &mut unreadable);
        if files.is_empty() || unreadable > 0 {
            return Err(Failure::usage(format!(
                "{name} has no rules, or some of them cannot be read"
            )));
        }
        for file in files {
            let target = folder.join(&file);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(about)?;
            }
            fs::copy(rules.join(&file), target).map_err(about)?;
        }
        Ok(())
    }

    fn ask_git(&mut self, root: &Path, toolbox: &Toolbox) -> Option<Vec<PathBuf>> {
        let git = toolbox.find("git")?;
        let ask = |words: &[&str]| {
            let output = toolbox
                .command(&git, root)
                .env("GIT_OPTIONAL_LOCKS", "0")
                .args(GIT)
                .args(words)
                .stdout(Stdio::piped())
                .output()
                .ok()?;
            output.status.success().then_some(output.stdout)
        };
        let listed = ask(&[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])?;
        let changes = ask(&["status", "--porcelain", "--", "."]);
        self.has_changes = changes.map(|changes| !changes.is_empty());
        self.revision = ask(&["rev-parse", "--verify", "HEAD"]).and_then(|id| {
            let id = String::from_utf8(id).ok()?;
            Revision::new(id.trim(), RevisionConfidence::ProducerReported).ok()
        });
        if listed.is_empty() {
            return None;
        }
        let mut files = Vec::new();
        for name in listed
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
        {
            match std::str::from_utf8(name) {
                Ok(name) => files.push(PathBuf::from(name)),
                Err(_) => self.skipped += 1,
            }
        }
        files.sort();
        files.dedup();
        Some(files)
    }

    fn copy(&mut self, root: &Path, file: PathBuf) -> Result<(), Failure> {
        let is_plain = file
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
        let from = root.join(&file);
        let Ok(metadata) = fs::symlink_metadata(&from) else {
            return Ok(());
        };
        if metadata.is_symlink() {
            return Ok(());
        }
        let is_inside = from.canonicalize().is_ok_and(|real| real.starts_with(root));
        if !is_plain || !is_inside || !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            self.skipped += 1;
            return Ok(());
        }
        let Ok(mut reader) = File::open(&from) else {
            self.skipped += 1;
            return Ok(());
        };
        let to = self.source().join(&file);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(io_failure)?;
        }
        let mut writer = File::create(&to).map_err(io_failure)?;
        io::copy(&mut reader, &mut writer).map_err(io_failure)?;
        self.files.push(file);
        Ok(())
    }
}

fn walk(root: &Path, folder: &Path, files: &mut Vec<PathBuf>, skipped: &mut u64) {
    let Ok(entries) = fs::read_dir(root.join(folder)) else {
        *skipped += 1;
        return;
    };
    for entry in entries {
        let Ok((entry, kind)) = entry.and_then(|entry| entry.file_type().map(|kind| (entry, kind)))
        else {
            *skipped += 1;
            continue;
        };
        let path = folder.join(entry.file_name());
        if kind.is_file() {
            files.push(path);
        } else if kind.is_dir()
            && !SKIPPED_FOLDERS
                .iter()
                .any(|name| entry.file_name() == *name)
        {
            walk(root, &path, files, skipped);
        }
    }
}

fn remove_leftovers(data: &Path) {
    let now = SystemTime::now();
    for entry in fs::read_dir(data).into_iter().flatten().flatten() {
        let is_ours = entry.file_name().to_string_lossy().starts_with(PREFIX)
            && entry.file_type().is_ok_and(|kind| kind.is_dir());
        let age = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|changed| now.duration_since(changed).ok());
        if is_ours && age.is_some_and(|age| age > LEFTOVER_AGE) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}
