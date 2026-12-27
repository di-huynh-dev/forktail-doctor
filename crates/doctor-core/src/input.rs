use std::{fmt, fs, io::Read, path::Path};

use crate::{Error, Result};

const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: u64,
    pub max_results: usize,
    pub max_depth: usize,
    pub max_expanded_bytes: usize,
}

impl Limits {
    pub const DEFAULT: Limits = Limits {
        max_bytes: 25 * 1024 * 1024,
        max_results: 50_000,
        max_depth: 64,
        max_expanded_bytes: 64 * 1024 * 1024,
    };

    pub fn check_results(&self, count: usize) -> Result<()> {
        if count > self.max_results {
            return Err(Error::TooManyResults {
                limit: self.max_results,
            });
        }
        Ok(())
    }
}

pub(crate) struct TextBudget {
    left: usize,
    limit: usize,
}

impl TextBudget {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            left: limits.max_expanded_bytes,
            limit: limits.max_expanded_bytes,
        }
    }

    pub(crate) fn spend(&mut self, bytes: usize) -> Result<()> {
        self.left = self.left.checked_sub(bytes).ok_or(Error::ExpandsTooFar {
            limit_bytes: self.limit,
        })?;
        Ok(())
    }
}

pub struct ReportBytes(Vec<u8>);

impl ReportBytes {
    pub(crate) fn stored(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ReportBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReportBytes({} bytes)", self.0.len())
    }
}

pub fn read_report(path: &Path, limits: &Limits) -> Result<ReportBytes> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(Error::NotRegularFile);
    }
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::NotRegularFile);
    }
    let too_large = Error::TooLarge {
        limit_bytes: limits.max_bytes,
    };
    if metadata.len() > limits.max_bytes {
        return Err(too_large);
    }
    let mut bytes = Vec::new();
    file.take(limits.max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limits.max_bytes {
        return Err(too_large);
    }
    Ok(ReportBytes(bytes))
}

pub fn parse_json(bytes: &[u8], limits: &Limits) -> Result<serde_json::Value> {
    let bytes = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| Error::NotUtf8)?;
    check_depth(bytes, limits.max_depth)?;
    serde_json::from_str(text).map_err(|error| Error::MalformedJson {
        line: error.line(),
        column: error.column(),
    })
}

fn check_depth(bytes: &[u8], limit: usize) -> Result<()> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut iter = bytes.iter();
    while let Some(byte) = iter.next() {
        match (in_string, byte) {
            (true, b'\\') => {
                iter.next();
            }
            (_, b'"') => in_string = !in_string,
            (false, b'[' | b'{') => {
                depth += 1;
                if depth > limit {
                    return Err(Error::TooDeep { limit });
                }
            }
            (false, b']' | b'}') => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(depth: usize) -> String {
        "[".repeat(depth) + &"]".repeat(depth)
    }

    #[test]
    fn enforces_the_byte_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        let file = std::fs::File::create(&path).unwrap();
        let limit = 25 * 1024 * 1024;
        file.set_len(limit).unwrap();
        assert_eq!(
            read_report(&path, &Limits::DEFAULT)
                .unwrap()
                .as_slice()
                .len() as u64,
            limit
        );
        file.set_len(limit + 1).unwrap();
        assert_eq!(
            read_report(&path, &Limits::DEFAULT).unwrap_err(),
            Error::TooLarge { limit_bytes: limit }
        );
    }

    #[test]
    fn enforces_the_depth_limit_outside_strings() {
        assert!(parse_json(nested(64).as_bytes(), &Limits::DEFAULT).is_ok());
        assert_eq!(
            parse_json(nested(65).as_bytes(), &Limits::DEFAULT).unwrap_err(),
            Error::TooDeep { limit: 64 }
        );
        let quoted = format!(r#"["\"{}"]"#, "[".repeat(100));
        assert!(parse_json(quoted.as_bytes(), &Limits::DEFAULT).is_ok());
    }

    #[test]
    fn enforces_the_result_limit() {
        assert!(Limits::DEFAULT.check_results(50_000).is_ok());
        assert_eq!(
            Limits::DEFAULT.check_results(50_001).unwrap_err(),
            Error::TooManyResults { limit: 50_000 }
        );
    }

    #[test]
    fn accepts_a_utf8_bom_and_names_other_encodings() {
        assert!(parse_json(b"\xef\xbb\xbf{}", &Limits::DEFAULT).is_ok());
        assert_eq!(
            parse_json(b"\xff\xfe{\0}\0", &Limits::DEFAULT).unwrap_err(),
            Error::NotUtf8
        );
    }

    #[test]
    fn reports_truncated_json_by_position() {
        assert!(matches!(
            parse_json(b"{\"runs\": [", &Limits::DEFAULT),
            Err(Error::MalformedJson { line: 1, .. })
        ));
    }

    #[test]
    fn rejects_directories_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read_report(dir.path(), &Limits::DEFAULT).unwrap_err(),
            Error::NotRegularFile
        );
        assert_eq!(
            read_report(&dir.path().join("absent"), &Limits::DEFAULT).unwrap_err(),
            Error::Io(std::io::ErrorKind::NotFound)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_and_devices() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.json");
        std::fs::write(&target, "{}").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            read_report(&link, &Limits::DEFAULT).unwrap_err(),
            Error::NotRegularFile
        );
        assert_eq!(
            read_report(Path::new("/dev/null"), &Limits::DEFAULT).unwrap_err(),
            Error::NotRegularFile
        );
    }

    #[test]
    fn debug_output_hides_report_content() {
        let bytes = ReportBytes(b"FORKTAIL-FAKE-SECRET-7f3a".to_vec());
        assert_eq!(format!("{bytes:?}"), "ReportBytes(25 bytes)");
    }
}
