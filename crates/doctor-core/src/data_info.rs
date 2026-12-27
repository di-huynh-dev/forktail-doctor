use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    assessment::Freshness,
    model::{AdvisoryData, Provenance},
    text::SafeText,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    source: String,
    revision: Option<String>,
    published_at: Option<Timestamp>,
    acquired_at: Option<Timestamp>,
}

pub(crate) fn identifier(raw: &str) -> Result<SafeText> {
    if raw.is_empty()
        || raw.len() > 256
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b))
    {
        return Err(Error::InvalidRecord(
            "use a data source or revision identifier of 1 to 256 letters, digits, dots, colons, underscores or hyphens",
        ));
    }
    Ok(SafeText::new(raw))
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataAge {
    pub freshness: Freshness,
    pub reason: &'static str,
    pub limit_hours: i64,
    pub age_hours: Option<i64>,
}

pub fn read_data_info(bytes: &[u8]) -> Result<AdvisoryData> {
    const INVALID: Error = Error::InvalidRecord(
        "use data metadata with a source, optional revision and RFC 3339 published_at and acquired_at times",
    );
    let description: Description = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if let (Some(published), Some(acquired)) = (description.published_at, description.acquired_at)
        && acquired < published
    {
        return Err(Error::InvalidRecord(
            "the data acquisition cannot precede publication",
        ));
    }
    Ok(AdvisoryData {
        source: identifier(&description.source)?,
        revision: description
            .revision
            .as_deref()
            .map(identifier)
            .transpose()?,
        published_at: description.published_at,
        acquired_at: description.acquired_at,
        metadata: Provenance::UserStated,
    })
}

impl AdvisoryData {
    pub fn freshness(
        &self,
        now: Timestamp,
        observed: Option<Timestamp>,
        max_age: SignedDuration,
    ) -> Freshness {
        self.age(now, observed, max_age).freshness
    }

    pub fn age(
        &self,
        now: Timestamp,
        observed: Option<Timestamp>,
        max_age: SignedDuration,
    ) -> DataAge {
        let is_past = |at: &Timestamp| *at <= now;
        let age = self.published_at.filter(is_past);
        let age = age.map(|published| now.duration_since(published));
        let (freshness, reason) = match (self.published_at, self.acquired_at, observed) {
            (None, _, _) => (Freshness::Unknown, "The publication time is unknown"),
            (_, None, _) => (Freshness::Unknown, "The acquisition time is unknown"),
            (_, _, None) => (Freshness::Unknown, "The time of the check is unknown"),
            _ if self.revision.is_none() => (Freshness::Unknown, "The data has no revision"),
            (Some(published), Some(acquired), Some(observed))
                if !(published <= acquired && acquired <= observed && observed <= now) =>
            {
                (
                    Freshness::Unknown,
                    "The publication, acquisition and check times are not in order",
                )
            }
            _ if age.is_some_and(|age| age > max_age) => {
                (Freshness::Stale, "The data is older than the limit")
            }
            _ => (Freshness::Current, "The data is within the limit"),
        };
        DataAge {
            freshness,
            reason,
            limit_hours: max_age.as_hours(),
            age_hours: age.map(|age| age.as_hours()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiving_an_old_snapshot_does_not_refresh_it() {
        let bytes=br#"{"source":"local","revision":"edition-1","published_at":"2026-01-01T00:00:00Z","acquired_at":"2026-01-01T23:59:00Z"}"#;
        let data = read_data_info(bytes).unwrap();
        let day = SignedDuration::from_hours(24);
        let at = data.published_at.unwrap() + day;
        let second = SignedDuration::from_secs(1);
        for now in [at - second, at] {
            assert_eq!(data.freshness(now, Some(now), day), Freshness::Current);
        }
        assert_eq!(data.freshness(at + second, Some(at), day), Freshness::Stale);
        assert_eq!(data.freshness(at, Some(at - day), day), Freshness::Unknown);
        assert_eq!(data.freshness(at, None, day), Freshness::Unknown);
        assert_eq!(data.freshness(at - day, Some(at), day), Freshness::Unknown);
    }

    #[test]
    fn missing_metadata_is_not_a_positive_result() {
        let data = read_data_info(br#"{"source":"offline"}"#).unwrap();
        let at = Timestamp::UNIX_EPOCH;
        assert_eq!(
            data.freshness(at, Some(at), SignedDuration::from_hours(24)),
            Freshness::Unknown
        );
        for invalid in [
            r#"{"source":""}"#,
            r#"{"source":"a","extra":1}"#,
            r#"{"source":"A","revision":""}"#,
            r#"{"source":"A","published_at":"2026-01-02T00:00:00Z","acquired_at":"2026-01-01T00:00:00Z"}"#,
        ] {
            assert!(read_data_info(invalid.as_bytes()).is_err());
        }
    }
}
