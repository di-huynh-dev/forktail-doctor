use std::{collections::HashMap, fmt::Write};

use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    model::{FindingId, FindingKey},
};

pub fn digest<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    to_hex(&hasher.finalize())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(&Sha256::digest(bytes))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

pub fn digest_text<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    digest(parts.into_iter().map(str::as_bytes))
}

pub fn random_token() -> Result<String> {
    let mut bytes = [0; 24];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| Error::Storage("this computer gave no random numbers"))?;
    Ok(to_hex(&bytes))
}

#[derive(Default)]
pub(crate) struct FindingIds(HashMap<String, usize>);

impl FindingIds {
    pub(crate) fn next(&mut self, key: &FindingKey) -> Result<FindingId> {
        let ordinal = self.0.entry(key.value.clone()).or_default();
        *ordinal += 1;
        let id = digest_text([key.value.as_str(), &ordinal.to_string()]);
        FindingId::parse(&format!("f-{}", &id[..16]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_parts_before_hashing() {
        assert_ne!(digest_text(["ab", "c"]), digest_text(["a", "bc"]));
        assert_eq!(digest_text(["a"]).len(), 64);
    }
}
