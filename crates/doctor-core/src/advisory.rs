use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Error, Result,
    input::{Limits, parse_json},
    remote::HttpUrl,
    text::SafeText,
};

pub const PROVIDER: &str = "osv";
pub const ENDPOINT: &str = "https://api.osv.dev/v1/vulns/";
const PUBLIC_PREFIXES: &[&str] = &["CVE-", "GHSA-", "GO-", "PYSEC-", "RUSTSEC-"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryRecord {
    pub id: String,
    pub provider: String,
    pub fetched_at: Timestamp,
    pub modified_at: Option<Timestamp>,
    pub withdrawn_at: Option<Timestamp>,
    pub summary: Option<SafeText>,
    pub aliases: BTreeSet<String>,
    pub fixed_versions: BTreeSet<String>,
    pub reference: Option<HttpUrl>,
}

pub enum Answer {
    Found(Vec<u8>),
    Missing,
    Denied,
    RetryLater(Option<i64>),
}

pub trait Fetch {
    fn get(&self, id: &str) -> Answer;
}

pub fn public_id(id: &str) -> bool {
    id.len() <= 64
        && PUBLIC_PREFIXES.iter().any(|prefix| id.starts_with(prefix))
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn read_record(id: &str, body: &[u8], fetched_at: Timestamp) -> Result<AdvisoryRecord> {
    let json = parse_json(body, &Limits::DEFAULT)?;
    if json["id"].as_str().is_none_or(|found| !public_id(found)) {
        return Err(Error::InvalidRecord(
            "the advisory service sent an unexpected answer",
        ));
    }
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let time = |name: &str| json[name].as_str().and_then(|time| time.parse().ok());
    let clean = |text: &str| SafeText::new(text).as_str().to_string();
    let mut fixed_versions = BTreeSet::new();
    for affected in list(&json["affected"]) {
        let package = affected["package"]["name"].as_str().unwrap_or("package");
        for range in list(&affected["ranges"]) {
            if range["type"] == "GIT" {
                continue;
            }
            for event in list(&range["events"]) {
                if let Some(fixed) = event["fixed"].as_str() {
                    fixed_versions.insert(clean(&format!("{package} {fixed}")));
                }
            }
        }
    }
    let own_id = json["id"].as_str().map(str::to_string);
    Ok(AdvisoryRecord {
        id: id.to_string(),
        provider: PROVIDER.into(),
        fetched_at,
        modified_at: time("modified"),
        withdrawn_at: time("withdrawn"),
        summary: json["summary"].as_str().map(SafeText::new),
        aliases: list(&json["aliases"])
            .iter()
            .filter_map(Value::as_str)
            .map(clean)
            .chain(own_id)
            .filter(|alias| alias != id)
            .collect(),
        fixed_versions,
        reference: list(&json["references"])
            .iter()
            .find_map(|reference| HttpUrl::parse(reference["url"].as_str()?)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_ids_may_leave_the_computer() {
        for id in ["GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "RUSTSEC-2024-0001"] {
            assert!(public_id(id));
        }
        for id in [
            "ACME-1",
            "npm-advisory-7",
            "CVE-1/../x",
            "CVE-1?x=y",
            "@acme/ui",
            "",
        ] {
            assert!(!public_id(id), "{id}");
        }
    }

    #[test]
    fn keeps_the_useful_parts_of_an_answer() {
        let body = r#"{"id": "GHSA-1", "summary": "Bad", "modified": "2026-01-02T00:00:00Z", "aliases": ["CVE-1"],
            "affected": [{"package": {"name": "left", "ecosystem": "npm"}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]},
                {"type": "GIT", "events": [{"fixed": "abc"}]}]}],
            "references": [{"type": "WEB", "url": "https://example.com/a"}], "details": "long"}"#;
        let now = "2026-02-01T00:00:00Z".parse().unwrap();
        let record = read_record("GHSA-1", body.as_bytes(), now).unwrap();
        assert_eq!(
            record.fixed_versions,
            BTreeSet::from(["left 1.0.1".to_string()])
        );
        assert_eq!(record.aliases, BTreeSet::from(["CVE-1".to_string()]));
        assert_eq!(record.fetched_at, now);
        assert!(read_record("GHSA-1", b"{}", now).is_err());
        assert!(read_record("GHSA-1", b"<html>", now).is_err());
    }
}
