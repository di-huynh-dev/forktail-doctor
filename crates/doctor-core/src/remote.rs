use serde::{Deserialize, Serialize};

use crate::{Error, text::is_unsafe_char};

const MAX_URL_BYTES: usize = 2048;
const SCHEMES: &[&str] = &["https", "http", "ssh", "git"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RemoteUrl(String);

impl RemoteUrl {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.contains(is_unsafe_char) {
            return None;
        }
        match raw.split_once("://") {
            Some((scheme, rest)) => clean_url(scheme, rest),
            None => clean_scp(raw),
        }
        .map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RemoteUrl {
    type Error = Error;

    fn try_from(raw: String) -> Result<Self, Error> {
        Self::parse(&raw).ok_or(Error::InvalidRecord(
            "a Git remote is not in a supported form",
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct HttpUrl(String);

impl HttpUrl {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.len() > MAX_URL_BYTES
            || raw.contains(|c: char| c.is_whitespace() || is_unsafe_char(c))
        {
            return None;
        }
        let (scheme, rest) = raw.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "https" | "http") {
            return None;
        }
        let (host, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let (name, port) = host.split_once(':').unwrap_or((host, "0"));
        let valid_host = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'));
        if !valid_host || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let path = &tail[..tail.find('?').unwrap_or(tail.len())];
        Some(Self(format!("{scheme}://{host}{path}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for HttpUrl {
    type Error = Error;

    fn try_from(raw: String) -> Result<Self, Error> {
        Self::parse(&raw).ok_or(Error::InvalidRecord(
            "a reference is not a safe web address",
        ))
    }
}

fn clean_url(scheme: &str, rest: &str) -> Option<String> {
    let scheme = scheme.to_ascii_lowercase();
    if !SCHEMES.contains(&scheme.as_str()) {
        return None;
    }
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if tail.contains('@') {
        return None;
    }
    let host = authority.rsplit('@').next()?;
    if host.is_empty() {
        return None;
    }
    let path = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
    Some(format!("{scheme}://{host}{path}"))
}

fn clean_scp(raw: &str) -> Option<String> {
    let (user, target) = raw.split_once('@')?;
    let (host, path) = target.split_once(':')?;
    if user.is_empty()
        || user.contains([':', '/'])
        || target.contains('@')
        || host.is_empty()
        || host.contains('/')
        || path.is_empty()
    {
        return None;
    }
    Some(target.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_credentials() {
        for (raw, expected) in [
            (
                "https://user:token@example.com/org/repo.git",
                "https://example.com/org/repo.git",
            ),
            (
                "https://example.com/org/repo?access_token=abc#x",
                "https://example.com/org/repo",
            ),
            (
                "ssh://git:pw@example.com:22/org/repo",
                "ssh://example.com:22/org/repo",
            ),
            ("git@example.com:org/repo.git", "example.com:org/repo.git"),
        ] {
            assert_eq!(RemoteUrl::parse(raw).unwrap().as_str(), expected);
        }
    }

    #[test]
    fn drops_remotes_it_cannot_clean() {
        for raw in [
            "https://user:pa/ss@example.com/x",
            "https://user:pa?ss@example.com/x",
            "https://user:pa#ss@example.com/x",
            "user:pw@example.com:org/repo",
            "a@b@example.com:org/repo",
            "https://user@/x",
            "file:///home/me/repo",
            "/home/me/repo",
            "",
        ] {
            assert!(RemoteUrl::parse(raw).is_none(), "{raw:?}");
        }
    }

    #[test]
    fn keeps_only_public_parts_of_web_links() {
        for (raw, expected) in [
            (
                "https://example.com/rules/a?token=x",
                "https://example.com/rules/a",
            ),
            (
                "https://example.com/@acme/rule#why",
                "https://example.com/@acme/rule#why",
            ),
            ("HTTPS://example.com:8443/a", "https://example.com:8443/a"),
        ] {
            assert_eq!(HttpUrl::parse(raw).unwrap().as_str(), expected);
        }
        for raw in [
            "https://user:pw@example.com/a",
            "https://user:pa/ss@example.com",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https:///a",
            "https://exa mple.com",
        ] {
            assert!(HttpUrl::parse(raw).is_none(), "{raw:?}");
        }
    }
}
