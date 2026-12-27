//! Local project metadata shared by desktop and CLI clients.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

pub mod advisory;
pub mod assessment;
mod bun_audit;
pub mod context;
pub mod crosscheck;
mod cvss;
mod cyclonedx;
pub mod data_info;
pub mod detect;
pub mod error;
pub mod evidence;
pub mod feed;
pub mod identity;
pub mod impact;
pub mod import;
pub mod input;
pub mod installed;
pub mod inventory;
pub mod location;
pub mod model;
pub mod node_lock;
mod npm_audit;
pub mod osv_scanner;
pub mod package;
pub mod plan;
pub mod policy;
pub mod providers;
pub mod release;
pub mod remote;
pub mod review;
pub mod sarif;
pub mod saved;
pub mod scan;
pub mod schedule;
pub mod schema;
pub mod store;
pub mod text;
pub mod tool_run;
pub mod trust;
mod yaml;
mod yarn_audit;
pub mod yarn_lock;

pub use error::{Error, Result};

use std::{io, path::Path};

const MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "composer.json",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "pubspec.yaml",
    "Gemfile",
    "Package.swift",
    "global.json",
];

#[derive(Debug, PartialEq, Eq)]
pub struct Project {
    pub git_root: bool,
    pub manifests: Vec<&'static str>,
}

/// Inspect only the selected directory. Never load or execute project code.
pub fn inspect(root: &Path) -> io::Result<Project> {
    if !root.metadata()?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let mut manifests = Vec::new();
    for &name in MANIFESTS {
        let path = root.join(name);
        if path.try_exists()? && path.metadata()?.is_file() {
            manifests.push(name);
        }
    }
    Ok(Project {
        git_root: root.join(".git").try_exists()?,
        manifests,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_own_manifest() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(inspect(root).unwrap().manifests, ["Cargo.toml"]);
        assert_eq!(
            inspect(&root.join("Cargo.toml")).unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
    }
}
