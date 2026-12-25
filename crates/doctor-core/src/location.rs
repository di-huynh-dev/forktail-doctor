use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, text::is_unsafe_char};

const MAX_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RelativePath(String);

impl RelativePath {
    pub fn parse(raw: &str) -> Option<Self> {
        let path = raw.replace('\\', "/");
        if path.len() > MAX_PATH_BYTES
            || path.starts_with('/')
            || path.contains(|c| c == ':' || is_unsafe_char(c))
            || path.split('/').any(|segment| segment == "..")
        {
            return None;
        }
        let segments: Vec<_> = path
            .split('/')
            .filter(|segment| !matches!(*segment, "" | "."))
            .collect();
        (!segments.is_empty()).then(|| Self(segments.join("/")))
    }

    pub fn from_report_uri(raw: &str, base: Option<&str>, root: &Path) -> Option<Self> {
        let decoded = percent_decode(raw)?;
        if let Some(absolute) = absolute_path(&decoded) {
            return Self::parse(&under_root(&absolute, root)?);
        }
        let prefix = base
            .and_then(percent_decode)
            .and_then(|base| absolute_path(&base))
            .and_then(|base| under_root(&base, root));
        match prefix {
            Some(prefix) if !prefix.is_empty() => Self::parse(&format!("{prefix}/{decoded}")),
            _ => Self::parse(&decoded),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RelativePath {
    type Error = Error;

    fn try_from(raw: String) -> Result<Self, Error> {
        Self::parse(&raw).ok_or(Error::InvalidRecord(
            "a location is not a safe relative path",
        ))
    }
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escaped = (bytes[index] == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|digits| {
                let high = char::from(digits[0]).to_digit(16)?;
                let low = char::from(digits[1]).to_digit(16)?;
                u8::try_from(high * 16 + low).ok()
            });
        decoded.push(escaped.unwrap_or(bytes[index]));
        index += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8(decoded).ok()
}

fn absolute_path(decoded: &str) -> Option<String> {
    let path = decoded.replace('\\', "/");
    let path = match path.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("file://") => {
            let rest = &path[7..];
            rest[rest.find('/')?..].to_string()
        }
        _ => path,
    };
    let has_drive = |text: &str| {
        let bytes = text.as_bytes();
        bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
    };
    if let Some(rest) = path.strip_prefix('/')
        && has_drive(rest)
    {
        return Some(rest.to_string());
    }
    (path.starts_with('/') || has_drive(&path)).then_some(path)
}

fn under_root(absolute: &str, root: &Path) -> Option<String> {
    let absolute = absolute.trim_end_matches('/');
    [Some(root.to_path_buf()), root.canonicalize().ok()]
        .into_iter()
        .flatten()
        .find_map(|root| {
            let root = root.to_str()?.replace('\\', "/");
            let root = root.trim_start_matches("//?/").trim_end_matches('/');
            let head = absolute.get(..root.len())?;
            let matches = if cfg!(windows) {
                head.eq_ignore_ascii_case(root)
            } else {
                head == root
            };
            let tail = &absolute[root.len()..];
            (matches && !root.is_empty() && (tail.is_empty() || tail.starts_with('/')))
                .then(|| tail.trim_start_matches('/').to_string())
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub path: RelativePath,
    pub line: Option<u32>,
}

pub fn resolve_for_editor(root: &Path, path: &RelativePath) -> Option<PathBuf> {
    let root = root.canonicalize().ok()?;
    let target = root.join(path.as_str()).canonicalize().ok()?;
    (target.starts_with(&root) && target.is_file()).then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_safe_paths() {
        for (raw, expected) in [
            ("src/app.ts", "src/app.ts"),
            ("./src//app.ts", "src/app.ts"),
            (r"src\app.ts", "src/app.ts"),
        ] {
            assert_eq!(RelativePath::parse(raw).unwrap().as_str(), expected);
        }
    }

    #[test]
    fn rejects_unsafe_paths() {
        for raw in [
            "",
            ".",
            "/etc/passwd",
            "../x",
            "src/../../x",
            r"..\x",
            r"C:\app.ts",
            r"\\host\share",
            "file:///etc/passwd",
            "https://example.invalid/x",
            "a\0b",
            "a\u{202e}b",
        ] {
            assert!(RelativePath::parse(raw).is_none(), "{raw:?}");
        }
        assert!(RelativePath::parse(&"a".repeat(4097)).is_none());
    }

    #[test]
    fn resolves_only_existing_files_inside_the_root() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("a.rs"), "").unwrap();
        let inside = RelativePath::parse("a.rs").unwrap();
        assert_eq!(
            resolve_for_editor(root.path(), &inside),
            Some(root.path().canonicalize().unwrap().join("a.rs"))
        );
        assert_eq!(
            resolve_for_editor(root.path(), &RelativePath::parse("missing.rs").unwrap()),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn does_not_resolve_a_symlink_out_of_the_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("a.rs"), "").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
        assert_eq!(
            resolve_for_editor(root.path(), &RelativePath::parse("link/a.rs").unwrap()),
            None
        );
    }

    #[test]
    fn maps_report_uris_into_the_root() {
        let root = tempfile::tempdir().unwrap();
        let absolute = root.path().canonicalize().unwrap();
        let absolute = absolute.to_str().unwrap().replace('\\', "/");
        let absolute = absolute.trim_start_matches("//?/").trim_start_matches('/');
        let map = |raw: &str, base: Option<&str>| {
            RelativePath::from_report_uri(raw, base, root.path()).map(|p| p.as_str().to_string())
        };
        assert_eq!(map("src/a%20b.ts", None).as_deref(), Some("src/a b.ts"));
        assert_eq!(map("100%.ts", None).as_deref(), Some("100%.ts"));
        assert_eq!(
            map(&format!("file:///{absolute}/src/a.ts"), None).as_deref(),
            Some("src/a.ts")
        );
        assert_eq!(
            map("a.ts", Some(&format!("file:///{absolute}/web/"))).as_deref(),
            Some("web/a.ts")
        );
        assert_eq!(
            map("a.ts", Some("file:///home/runner/work/")).as_deref(),
            Some("a.ts")
        );
        for unsafe_uri in [
            "%2e%2e/x",
            "file:///etc/passwd",
            "https://example.invalid/x",
            &format!("file:///{absolute}-other/a.ts"),
            &format!("file:///{absolute}/../a.ts"),
            "%ff",
        ] {
            assert_eq!(map(unsafe_uri, None), None, "{unsafe_uri}");
        }
    }
}
