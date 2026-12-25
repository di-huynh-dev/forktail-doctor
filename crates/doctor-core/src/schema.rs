use serde::de::DeserializeOwned;

use crate::{
    Error, Result,
    input::{Limits, parse_json},
};

pub const SCHEMA_VERSION: u64 = 1;

pub fn decode<T: DeserializeOwned>(bytes: &[u8], limits: &Limits) -> Result<T> {
    let value = parse_json(bytes, limits)?;
    let found = value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or(Error::MissingSchemaVersion)?;
    if found != SCHEMA_VERSION {
        return Err(Error::UnsupportedSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    serde_json::from_value(value)
        .map_err(|_| Error::InvalidRecord("the report does not match schema version 1"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Evidence;

    #[test]
    fn checks_the_schema_version_first() {
        let decode = |s: &str| decode::<Evidence>(s.as_bytes(), &Limits::DEFAULT);
        assert_eq!(decode("{}").unwrap_err(), Error::MissingSchemaVersion);
        assert_eq!(
            decode(r#"{"schema_version": "1"}"#).unwrap_err(),
            Error::MissingSchemaVersion
        );
        let error = decode(r#"{"schema_version": 2, "run": []}"#).unwrap_err();
        assert_eq!(
            error,
            Error::UnsupportedSchema {
                found: 2,
                supported: 1
            }
        );
        assert!(error.to_string().contains("Update Forktail Doctor"));
    }

    #[test]
    fn errors_do_not_quote_the_input() {
        let input = r#"{"schema_version": 1, "run": "FORKTAIL-FAKE-SECRET-7f3a"}"#;
        let error = decode::<Evidence>(input.as_bytes(), &Limits::DEFAULT).unwrap_err();
        assert!(matches!(error, Error::InvalidRecord(_)));
        assert!(!format!("{error} {error:?}").contains("FAKE-SECRET"));
    }
}
