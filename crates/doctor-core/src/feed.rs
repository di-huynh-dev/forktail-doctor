use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    data_info::identifier,
    detect::AdvisorySet,
    identity::{digest_text, sha256_hex},
    input::{Limits, ReportBytes, parse_json},
    model::{AdvisoryData, Provenance},
    text::SafeText,
};

pub const INFO_VERSION: u64 = 1;
pub const FORMAT: &str = "osv-json";
pub const ECOSYSTEM: &str = "npm";
pub const INFO_LIMITS: Limits = Limits {
    max_bytes: 4096,
    ..Limits::DEFAULT
};

const INVALID: Error = Error::InvalidRecord(
    "the snapshot description needs schema_version 1, source, format osv-json, ecosystem npm, sha256, complete as true or false, and an optional RFC 3339 published_at",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    schema_version: u64,
    source: String,
    format: String,
    ecosystem: String,
    sha256: String,
    complete: bool,
    published_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub source: SafeText,
    pub sha256: String,
    pub is_complete: bool,
    pub published_at: Option<Timestamp>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisorySnapshot {
    pub id: String,
    pub source: SafeText,
    pub format: String,
    pub ecosystem: String,
    pub sha256: String,
    pub is_complete: bool,
    pub advisories: usize,
    #[cfg_attr(feature = "bindings", ts(type = "string | null"))]
    pub published_at: Option<Timestamp>,
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub acquired_at: Timestamp,
    pub metadata: Provenance,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AttemptOutcome {
    Accepted,
    Known,
    Older,
    Rejected,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub source: Option<SafeText>,
    #[cfg_attr(feature = "bindings", ts(type = "string"))]
    pub attempted_at: Timestamp,
    pub outcome: AttemptOutcome,
    pub snapshot_id: Option<String>,
    pub reason: Option<String>,
}

pub fn read_info(bytes: &ReportBytes) -> Result<SnapshotInfo> {
    let json = parse_json(bytes.as_slice(), &INFO_LIMITS)?;
    let info: Description = serde_json::from_value(json).map_err(|_| INVALID)?;
    let is_digest = info.sha256.len() == 64 && info.sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if info.schema_version != INFO_VERSION
        || info.format != FORMAT
        || info.ecosystem != ECOSYSTEM
        || !is_digest
    {
        return Err(INVALID);
    }
    Ok(SnapshotInfo {
        source: identifier(&info.source)?,
        sha256: info.sha256.to_ascii_lowercase(),
        is_complete: info.complete,
        published_at: info.published_at,
    })
}

impl AdvisorySnapshot {
    pub fn check(info: SnapshotInfo, content: &ReportBytes, now: Timestamp) -> Result<Self> {
        if sha256_hex(content.as_slice()) != info.sha256 {
            return Err(Error::Conflict(
                "the advisory file does not match the sha256 in its description, so it was not used",
            ));
        }
        if info.published_at.is_some_and(|published| published > now) {
            return Err(Error::InvalidRecord(
                "the snapshot description gives a publication time in the future",
            ));
        }
        let advisories = AdvisorySet::parse(content, &Limits::DEFAULT)?.len();
        let id = digest_text([info.source.as_str(), &info.sha256]);
        Ok(Self {
            id: format!("adv-{}", &id[..16]),
            source: info.source,
            format: FORMAT.into(),
            ecosystem: ECOSYSTEM.into(),
            sha256: info.sha256,
            is_complete: info.is_complete,
            advisories,
            published_at: info.published_at,
            acquired_at: now,
            metadata: Provenance::UserStated,
        })
    }

    pub fn is_older_than(&self, other: &Self) -> bool {
        match (self.published_at, other.published_at) {
            (Some(own), Some(other)) => own < other,
            _ => self.acquired_at < other.acquired_at,
        }
    }

    pub fn data(&self) -> AdvisoryData {
        AdvisoryData {
            source: self.source.clone(),
            revision: Some(SafeText::new(&format!("sha256:{}", self.sha256))),
            published_at: self.published_at,
            acquired_at: Some(self.acquired_at),
            metadata: self.metadata,
        }
    }
}
