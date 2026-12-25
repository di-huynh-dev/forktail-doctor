use std::{
    env, fs,
    path::{Path, PathBuf},
};

use doctor_core::{Error, model::Project, store::Store};
use jiff::Timestamp;

use crate::{args::Args, output::Failure};

pub struct Desk {
    pub store: Store,
    pub project: Project,
    pub now: Timestamp,
}

impl Desk {
    pub fn open(args: &Args) -> Result<Self, Failure> {
        let root = args.path("--project")?.unwrap_or_else(|| ".".into());
        let project = Store::describe_project(&root)
            .map_err(|error| Failure::about(&root.to_string_lossy(), error))?;
        let data = data_dir(args)?;
        if resolve(&data)?.starts_with(&project.approved_root) {
            return Err(Failure::usage(
                "the data folder is inside the project. Choose another folder with --data-dir"
                    .into(),
            ));
        }
        Ok(Self {
            store: Store::open(&data)?,
            project,
            now: Timestamp::now(),
        })
    }
}

pub fn data_dir(args: &Args) -> Result<PathBuf, Failure> {
    if let Some(path) = args.path("--data-dir")? {
        return Ok(path);
    }
    let from_env = |name: &str| {
        env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = if cfg!(windows) {
        from_env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        env::home_dir().map(|home| home.join("Library/Application Support"))
    } else {
        from_env("XDG_DATA_HOME").or_else(|| env::home_dir().map(|home| home.join(".local/share")))
    };
    base.map(|base| base.join("forktail-doctor"))
        .ok_or_else(|| {
            Failure::usage("no user data folder was found. Choose one with --data-dir".into())
        })
}

fn resolve(path: &Path) -> Result<PathBuf, Failure> {
    let absolute =
        std::path::absolute(path).map_err(|error| Failure::from(Error::Io(error.kind())))?;
    let existing = absolute
        .ancestors()
        .find(|ancestor| fs::symlink_metadata(ancestor).is_ok())
        .unwrap_or(&absolute);
    let rest = absolute.strip_prefix(existing).unwrap_or(Path::new(""));
    let existing = existing
        .canonicalize()
        .map_err(|error| Failure::from(Error::Io(error.kind())))?;
    Ok(existing.join(rest))
}
