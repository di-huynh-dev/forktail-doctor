use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;

use crate::{Error, Result, assessment::Freshness, model::AdvisoryData, text::SafeText};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    source: String,
    revision: Option<String>,
    published_at: Option<Timestamp>,
    acquired_at: Option<Timestamp>,
}

pub fn read_data_info(bytes: &[u8]) -> Result<AdvisoryData> {
    const INVALID: Error = Error::InvalidRecord(
        "use data metadata with a source, optional revision and RFC 3339 published_at and acquired_at times",
    );
    let description: Description = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let identifier = |raw: &str| {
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
    };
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
    })
}

impl AdvisoryData {
    pub fn freshness(
        &self,
        now: Timestamp,
        observed: Option<Timestamp>,
        max_age: SignedDuration,
    ) -> Freshness {
        let (Some(published), Some(acquired), Some(observed), Some(_)) = (
            self.published_at,
            self.acquired_at,
            observed,
            &self.revision,
        ) else {
            return Freshness::Unknown;
        };
        if !(published <= acquired && acquired <= observed && observed <= now) {
            Freshness::Unknown
        } else if now.duration_since(published) > max_age {
            Freshness::Stale
        } else {
            Freshness::Current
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
