use crate::text::{SafeText, is_unsafe_char};

const PUBLIC_QUALIFIERS: &[&str] = &["arch", "classifier", "distro", "epoch", "type"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageUrl {
    identity: String,
    version: Option<String>,
    full: String,
}

impl PackageUrl {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.len() > 2048 || raw.contains(|c: char| c.is_whitespace() || is_unsafe_char(c)) {
            return None;
        }
        let rest = raw.strip_prefix("pkg:")?;
        let rest = rest.split('#').next()?;
        let (path, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
        let name_start = path.rfind('/')? + 1;
        let (path, version) = match path[name_start..].rfind('@') {
            Some(0) | None => (path, None),
            Some(at) => (&path[..name_start + at], Some(&path[name_start + at + 1..])),
        };
        if path.ends_with('/') || path.starts_with('/') || path.contains("://") {
            return None;
        }
        let identity = format!("pkg:{path}");
        let kept: Vec<_> = qualifiers
            .split('&')
            .filter(|pair| {
                pair.split_once('=')
                    .is_some_and(|(name, _)| PUBLIC_QUALIFIERS.contains(&name))
            })
            .collect();
        let mut full = identity.clone();
        if let Some(version) = version {
            full.push('@');
            full.push_str(version);
        }
        if !kept.is_empty() {
            full.push('?');
            full.push_str(&kept.join("&"));
        }
        Some(Self {
            identity,
            version: version.map(str::to_string),
            full,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.full
    }

    pub fn identity(&self) -> String {
        self.identity.clone()
    }

    pub fn version(&self) -> Option<SafeText> {
        self.version.as_deref().map(SafeText::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_identity_from_version_and_drops_private_qualifiers() {
        let purl = PackageUrl::parse(
            "pkg:npm/%40acme/ui@1.2.3?arch=x64&repository_url=https://user:pw@registry.example.com#sub",
        )
        .unwrap();
        assert_eq!(purl.identity(), "pkg:npm/%40acme/ui");
        assert_eq!(purl.version().unwrap().as_str(), "1.2.3");
        assert_eq!(purl.as_str(), "pkg:npm/%40acme/ui@1.2.3?arch=x64");
        assert_eq!(
            PackageUrl::parse("pkg:npm/@acme/ui").unwrap().version(),
            None
        );
        for raw in [
            "left@1",
            "pkg:npm",
            "pkg:npm/",
            "pkg:https://user:pw@host/x",
        ] {
            assert!(PackageUrl::parse(raw).is_none(), "{raw}");
        }
    }
}
